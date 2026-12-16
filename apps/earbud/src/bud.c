/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * The earbud's Bluetooth side: the BASS server (BAP Scan Delegator), PACS,
 * connectable advertising for assistants, PAST and PA sync, BASE/BIGInfo
 * handling and BIG sync (directly via bt_iso_big_sync(), rather than Zephyr's
 * bap_broadcast_sink: its store_base_info() in the PA callback races with
 * bt_bap_broadcast_sink_sync() while sink->big is still NULL, zeroing the
 * channel table and later looping sink->streams in the BT RX thread). The
 * decisions are in logic/src/abisa_bud.c. They run in one thread ("bud"), fed
 * by a queue of events from the Bluetooth callbacks; the thread carries out
 * their operations, which may block on the controller.
 *
 * The callbacks only copy what they need into an event. Terminations the
 * earbud caused itself (reason "local host" or "cancelled by host") are not
 * queued, and BIG events carry a generation counter, so a stale callback can't
 * hit a PA sync or BIG created after it.
 */
#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/bluetooth/iso.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/bluetooth/audio/audio.h>
#include <zephyr/bluetooth/audio/bap.h>
#include <zephyr/bluetooth/audio/pacs.h>

#include "abisa/abisa_bud.h"
#include "earbud.h"

#define MAX_STREAMS   CONFIG_BT_ISO_MAX_CHAN
#define MAX_SRCS      CONFIG_BT_BAP_SCAN_DELEGATOR_RECV_STATE_COUNT
#define MAX_SUBGROUPS CONFIG_BT_BAP_BASS_MAX_SUBGROUPS
#define MAX_BASE_BIS  8
#define TICK_MS       100
#define EVQ_LEN       32

BUILD_ASSERT(CONFIG_ABISA_EB_MAX_BIS <= MAX_STREAMS, "more BISes than ISO channels");

enum ev_kind {
	EV_CONN = 1,
	EV_DISCONN,
	EV_STATE,     /* a receive state changed, or was removed */
	EV_PA_REQ,
	EV_PA_TERM,
	EV_BIS_REQ,
	EV_CODE,
	EV_PA_SYNCED,
	EV_PA_LOST,
	EV_BASE,
	EV_BIGINFO,
	EV_BIG_SYNCED,
	EV_BIG_LOST,
	EV_SCAN_FOUND, /* our scan saw the source's Broadcast ID at another address */
};

struct ev {
	uint8_t kind;
	uint8_t src_id;
	uint8_t sid;
	uint8_t reason;
	bool flag;           /* PAST allowed, synced through PAST, BIG encrypted */
	uint16_t pa_interval;
	uint16_t svc;        /* PAST service data (BASS: Source_ID in the upper octet) */
	uint32_t a;          /* Broadcast ID, BIS request, BASE mask */
	uint32_t b;          /* BASE: the BISes for our location */
	uint32_t gen;        /* PA sync generation (prevents 2-slot pool pointer ABA) */
	bt_addr_le_t addr;
	struct bt_conn *conn; /* a reference, released by the bud thread */
	struct bt_le_per_adv_sync *sync;
};

K_MSGQ_DEFINE(ev_q, sizeof(struct ev), EVQ_LEN, 4);
static atomic_t n_evdrop;
static atomic_t disconn_dropped; /* an EV_CONN or EV_DISCONN overflowed ev_q: recount n_conn */

/* What a PA sync request told about a receive state (bud thread). */
struct src_info {
	bool used;
	uint8_t src_id;
	uint8_t sid;
	uint16_t pa_interval;
	uint32_t bid;
	bt_addr_le_t addr;
};

/* Logged receive states, to log each change once (bud thread). */
struct rs_seen {
	bool used;
	uint8_t src_id;
	uint8_t pa;
	uint8_t enc;
	uint32_t bid;
	uint32_t bis;
};

/* One LC3 BIS parsed from the broadcast's BASE. */
struct base_bis {
	uint8_t index; /* 1..31 */
	struct eb_codec_cfg cfg;
};

/* What we keep from the broadcast's BASE, for BIG sync and BASS reporting. */
struct base_info {
	uint32_t lc3;  /* BISes of LC3 subgroups (bit 0 = BIS 1) */
	uint32_t pref; /* of those, the ones for our location */
	uint8_t n_sg;
	uint32_t sg_bis[MAX_SUBGROUPS];
	uint8_t n_bis;
	struct base_bis bis[MAX_BASE_BIS];
};

struct biginfo_info {
	uint16_t iso_interval; /* N * 1.25ms */
	uint16_t max_sdu;
	uint8_t phy;
	bool enc;
};

/* Bud thread; the shell reads them under bud_lock. */
static K_MUTEX_DEFINE(bud_lock);
static K_MUTEX_DEFINE(adv_lock); /* serializes eb_adv_set() across boot and dual shells */
static struct abisa_bud bud;
static struct src_info srcs[MAX_SRCS];
static struct rs_seen seen[MAX_SRCS];
static struct bt_le_per_adv_sync *pa_sync; /* ours: a pending create, or synced */
static uint32_t pa_gen;                    /* monotonic generation of pa_sync */
static bool pa_pending;                    /* pa_sync is a create in progress */
static bool scanning;
static struct bt_iso_big *big;
static uint32_t big_bis_mask;
static uint32_t big_gen;
static struct eb_codec_cfg big_cfg;        /* lowest synced BIS, read in iso_connected */
static bool have_big_cfg;
static struct bt_conn *past_conn;          /* the assistant that may send PAST (a reference) */
static uint8_t n_conn;
static atomic_t adv_on;

/* ISO channels and Bluetooth callbacks. */
static struct bt_iso_chan_io_qos rx_qos[MAX_STREAMS];
static struct bt_iso_chan_qos chan_qos[MAX_STREAMS];
static struct bt_iso_chan chans[MAX_STREAMS];
static struct bt_iso_chan *chan_ptrs[MAX_STREAMS];
static atomic_ptr_t cb_pa;                 /* the PA sync whose BASE and BIGInfo count */
static atomic_t cb_pa_gen;                 /* generation mirrored for PA callbacks */
static atomic_t cb_big_gen;                /* generation of the active BIG (0: none) */
static atomic_t big_expected, big_started, big_lost_sent;
static atomic_t n_rx[MAX_STREAMS], n_bad[MAX_STREAMS];
static struct k_spinlock base_lock;
static struct base_info base_info;
static bool base_have;
static struct biginfo_info biginfo;
static bool biginfo_have;
static struct k_spinlock code_lock;
static uint8_t code[BT_AUDIO_BROADCAST_CODE_SIZE];
static bool have_code;

/* Scratch for pa_recv_cb() on the Bluetooth RX thread (keeps it off the stack). */
static struct base_info parse_base;
static struct bt_audio_codec_cfg parse_sg_raw;
static struct eb_codec_cfg parse_sg_cfg;
static uint8_t parse_sg_idx;
static bool parse_found;

/*
 * While our scan looks for the source's PA: its Broadcast ID and the address
 * being synced, so that the scan callback can tell when the broadcaster shows
 * up at another address (bud thread writes, Bluetooth RX thread reads).
 */
static struct k_spinlock scan_lock;
static bool scan_match_on;
static uint32_t scan_bid;
static bt_addr_le_t scan_addr;
static bt_addr_le_t scan_found_last;

/* LED modes (bud thread), applied with their patterns by led_timer. LED2 is audio.c's. */
enum { LED_OFF = 0, LED_ON, LED_BLINK, LED_HEARTBEAT };
static atomic_t led_mode[4];

static int64_t now_us(void)
{
	return k_ticks_to_us_floor64(k_uptime_ticks());
}

static int post(struct ev *e)
{
	int err = k_msgq_put(&ev_q, e, K_NO_WAIT);

	if (err != 0) {
		atomic_inc(&n_evdrop);
		if (e->conn != NULL) {
			bt_conn_unref(e->conn);
		}
	}
	return err;
}

static bool local_reason(uint8_t reason)
{
	return reason == BT_HCI_ERR_LOCALHOST_TERM_CONN || reason == BT_HCI_ERR_OP_CANCELLED_BY_HOST;
}

static uint16_t pa_timeout_10ms(void)
{
	return (uint16_t)CLAMP(CONFIG_ABISA_EB_PA_TIMEOUT_MS / 10, BT_GAP_PER_ADV_MIN_TIMEOUT,
			       BT_GAP_PER_ADV_MAX_TIMEOUT);
}

static struct src_info *src_of(uint8_t src_id)
{
	for (int i = 0; i < MAX_SRCS; i++) {
		if (srcs[i].used && srcs[i].src_id == src_id) {
			return &srcs[i];
		}
	}
	return NULL;
}

static void stop_scan(void)
{
	K_SPINLOCK(&scan_lock) {
		scan_match_on = false;
	}
	if (scanning) {
		(void)bt_le_scan_stop();
		scanning = false;
	}
}

/* The scan callback compares advertisers with these (bud thread). */
static void scan_match_set(const struct src_info *s)
{
	K_SPINLOCK(&scan_lock) {
		scan_match_on = true;
		scan_bid = s->bid;
		bt_addr_le_copy(&scan_addr, &s->addr);
		bt_addr_le_copy(&scan_found_last, BT_ADDR_LE_ANY);
	}
}

/* ---- the controller's operations (bud thread) ---- */

static int op_past_wait(void *ctx)
{
	const struct bt_le_per_adv_sync_transfer_param p = {
		.skip = 0,
		.timeout = pa_timeout_10ms(),
		.options = BT_LE_PER_ADV_SYNC_TRANSFER_OPT_NONE,
	};

	ARG_UNUSED(ctx);
	if (past_conn == NULL) {
		return -ENOTCONN;
	}
	return bt_le_per_adv_sync_transfer_subscribe(past_conn, &p);
}

/* Passive scan without duplicate filtering so broadcaster RPA moves are always seen. */
static const struct bt_le_scan_param eb_scan_param = {
	.type = BT_LE_SCAN_TYPE_PASSIVE,
	.options = BT_LE_SCAN_OPT_NONE,
	.interval = BT_GAP_SCAN_FAST_INTERVAL_MIN,
	.window = BT_GAP_SCAN_FAST_WINDOW,
};

static uint32_t next_pa_gen(void)
{
	pa_gen++;
	if (pa_gen == 0u) {
		pa_gen = 1u;
	}
	atomic_set(&cb_pa_gen, (atomic_val_t)pa_gen);
	return pa_gen;
}

static int op_pa_scan(void *ctx)
{
	const struct src_info *s = bud.have_src ? src_of(bud.src_id) : NULL;
	struct bt_le_per_adv_sync_param p = {0};
	int err;

	ARG_UNUSED(ctx);
	if (s == NULL) {
		return -ENOENT;
	}
	if (pa_sync != NULL) {
		return -EALREADY;
	}
	bt_addr_le_copy(&p.addr, &s->addr);
	p.sid = s->sid;
	p.skip = 0;
	p.timeout = pa_timeout_10ms();
	if (!scanning) {
		err = bt_le_scan_start(&eb_scan_param, NULL);
		if (err != 0 && err != -EALREADY) {
			return err;
		}
		scanning = true;
	}
	(void)next_pa_gen();
	err = bt_le_per_adv_sync_create(&p, &pa_sync);
	if (err != 0) {
		pa_sync = NULL;
		stop_scan();
		return err;
	}
	pa_pending = true;
	scan_match_set(s);
	return 0;
}

struct state_copy_ctx {
	uint8_t id;
	bool found;
	struct bt_bap_scan_delegator_recv_state st;
};

static bool copy_state_cb(const struct bt_bap_scan_delegator_recv_state *st, void *user)
{
	struct state_copy_ctx *c = user;

	if (st->src_id == c->id) {
		c->st = *st;
		c->found = true;
		return true;
	}
	return false;
}

/* Snapshot a Scan Delegator receive state inside foreach_state() before reading fields. */
static bool copy_state_by_id(uint8_t id, struct bt_bap_scan_delegator_recv_state *out)
{
	struct state_copy_ctx c = {.id = id};

	bt_bap_scan_delegator_foreach_state(copy_state_cb, &c);
	if (c.found && out != NULL) {
		*out = c.st;
	}
	return c.found;
}

static bool state_by_id(const struct bt_bap_scan_delegator_recv_state *st, void *user)
{
	return st->src_id == *(const uint8_t *)user;
}

static void bass_update_bis(uint32_t synced_bis, uint8_t reason)
{
	struct bt_bap_scan_delegator_recv_state st;
	struct bt_bap_scan_delegator_mod_src_param p = {0};
	uint32_t sg_bis[MAX_SUBGROUPS];
	uint8_t n_sg;
	uint8_t id;
	int err;

	if (!bud.have_src) {
		return;
	}
	id = bud.src_id;
	if (!copy_state_by_id(id, &st)) {
		return;
	}
	K_SPINLOCK(&base_lock) {
		n_sg = base_have ? base_info.n_sg : 0;
		memcpy(sg_bis, base_info.sg_bis, sizeof(sg_bis));
	}
	p.src_id = st.src_id;
	p.broadcast_id = st.broadcast_id;
	p.num_subgroups = MIN(st.num_subgroups, MAX_SUBGROUPS);
	if (p.num_subgroups == 0 && n_sg > 0) {
		p.num_subgroups = n_sg;
	}
	for (uint8_t i = 0; i < p.num_subgroups; i++) {
		if (n_sg >= p.num_subgroups && n_sg > 0) {
			p.subgroups[i].bis_sync = synced_bis & sg_bis[i];
		} else {
			p.subgroups[i].bis_sync = (i == 0) ? synced_bis : 0;
		}
	}
	if (synced_bis != 0 && st.encrypt_state == BT_BAP_BIG_ENC_STATE_BCODE_REQ) {
		p.encrypt_state = BT_BAP_BIG_ENC_STATE_DEC;
	} else if (synced_bis == 0 && reason == BT_HCI_ERR_TERM_DUE_TO_MIC_FAIL &&
		   (st.encrypt_state == BT_BAP_BIG_ENC_STATE_BCODE_REQ ||
		    st.encrypt_state == BT_BAP_BIG_ENC_STATE_DEC)) {
		p.encrypt_state = BT_BAP_BIG_ENC_STATE_BAD_CODE;
	} else {
		p.encrypt_state = st.encrypt_state;
	}
	err = bt_bap_scan_delegator_mod_src(&p);
	if (err != 0) {
		eb_log("BASS", "act=mod src=%u err=%d", id, err);
	}
}

static void bass_update_enc(bool encrypted)
{
	struct bt_bap_scan_delegator_recv_state st;
	struct bt_bap_scan_delegator_mod_src_param p = {0};
	enum bt_bap_big_enc_state want =
		encrypted ? BT_BAP_BIG_ENC_STATE_BCODE_REQ : BT_BAP_BIG_ENC_STATE_NO_ENC;
	uint8_t id;
	int err;

	if (!bud.have_src) {
		return;
	}
	id = bud.src_id;
	if (!copy_state_by_id(id, &st) || st.encrypt_state == want) {
		return;
	}
	if (encrypted && (st.encrypt_state == BT_BAP_BIG_ENC_STATE_DEC ||
			  st.encrypt_state == BT_BAP_BIG_ENC_STATE_BAD_CODE)) {
		return;
	}
	p.src_id = st.src_id;
	p.broadcast_id = st.broadcast_id;
	p.encrypt_state = want;
	p.num_subgroups = MIN(st.num_subgroups, MAX_SUBGROUPS);
	for (uint8_t i = 0; i < p.num_subgroups; i++) {
		p.subgroups[i].bis_sync = st.subgroups[i].bis_sync;
	}
	err = bt_bap_scan_delegator_mod_src(&p);
	if (err != 0) {
		eb_log("BASS", "act=mod src=%u err=%d", id, err);
	}
}

/* 20 ISO intervals (min 1 s), in 10ms units (iso_interval is N * 1.25ms). */
static uint16_t big_sync_timeout(uint16_t iso_interval)
{
	uint32_t ms = (uint32_t)iso_interval * 5U / 4U;
	uint32_t t = MAX((ms * 20U) / 10U, 100U);

	return (uint16_t)CLAMP(t, BT_ISO_SYNC_TIMEOUT_MIN, BT_ISO_SYNC_TIMEOUT_MAX);
}

static uint32_t next_big_gen(void)
{
	big_gen++;
	if (big_gen == 0) {
		big_gen = 1;
	}
	return big_gen;
}

static void big_stop(void)
{
	struct bt_iso_big *b = big;
	int err;

	if (b == NULL) {
		return;
	}
	/* Invalidate callbacks and any queued events for this BIG before terminating. */
	big = NULL;
	big_bis_mask = 0;
	(void)next_big_gen();
	atomic_set(&cb_big_gen, 0);
	err = bt_iso_big_terminate(b);
	if (err != 0 && err != -EINVAL) {
		eb_log("BIG", "act=stop err=%d", err);
	}
	eb_audio_stop();
	bass_update_bis(0, BT_HCI_ERR_LOCALHOST_TERM_CONN);
}

static void op_pa_stop(void *ctx)
{
	struct bt_le_per_adv_sync *s = pa_sync;
	bool was_synced = s != NULL && !pa_pending;

	ARG_UNUSED(ctx);
	big_stop();
	atomic_ptr_set(&cb_pa, NULL);
	if (past_conn != NULL) {
		(void)bt_le_per_adv_sync_transfer_unsubscribe(past_conn);
	}
	/* Forget it first: its termination is ours. */
	(void)next_pa_gen();
	pa_sync = NULL;
	pa_pending = false;
	if (s != NULL) {
		int err = bt_le_per_adv_sync_delete(s);

		if (err != 0) {
			eb_log("PA", "act=delete err=%d", err);
		}
	}
	stop_scan();
	if (was_synced && bud.have_src) {
		/*
		 * The Scan Delegator clears PA_Sync_State itself only for a train at
		 * the receive state's address; a broadcaster that moved needs us.
		 */
		(void)bt_bap_scan_delegator_set_pa_state(bud.src_id, BT_BAP_PA_STATE_NOT_SYNCED);
	}
}

static int op_pa_state(void *ctx, uint8_t src_id, uint8_t state)
{
	ARG_UNUSED(ctx);
	return bt_bap_scan_delegator_set_pa_state(src_id, (enum bt_bap_pa_state)state);
}

static int op_big_sync(void *ctx, uint32_t bis_mask)
{
	struct bt_iso_big_sync_param p = {0};
	struct biginfo_info bi = {0};
	bool have_bi = false;
	uint8_t first_bis;
	uint8_t n;
	int err;

	ARG_UNUSED(ctx);
	if (pa_sync == NULL) {
		return -ENOENT;
	}
	if (big != NULL) {
		return -EALREADY;
	}
	n = (uint8_t)__builtin_popcount(bis_mask);
	if (n == 0 || n > MAX_STREAMS) {
		return -EINVAL;
	}
	first_bis = (uint8_t)__builtin_ffs((int)bis_mask); /* bit 0 = BIS 1 */
	have_big_cfg = false;
	K_SPINLOCK(&base_lock) {
		have_bi = biginfo_have;
		bi = biginfo;
		if (base_have) {
			for (uint8_t i = 0; i < base_info.n_bis; i++) {
				if (base_info.bis[i].index == first_bis) {
					big_cfg = base_info.bis[i].cfg;
					have_big_cfg = true;
					break;
				}
			}
		}
	}
	if (!have_bi) {
		return -EAGAIN;
	}
	if (bi.enc) {
		bool ok;

		K_SPINLOCK(&code_lock) {
			ok = have_code;
			memcpy(p.bcode, code, sizeof(p.bcode));
		}
		if (!ok) {
			return -EINVAL;
		}
	}
	for (uint8_t i = 0; i < n; i++) {
		rx_qos[i].sdu = bi.max_sdu > 0 ? bi.max_sdu : CONFIG_BT_ISO_RX_MTU;
		rx_qos[i].phy = bi.phy != 0 ? bi.phy : BT_GAP_LE_PHY_2M;
	}
	p.bis_channels = chan_ptrs;
	p.num_bis = n;
	p.bis_bitfield = bis_mask;
	p.mse = BT_ISO_SYNC_MSE_ANY;
	p.sync_timeout = big_sync_timeout(bi.iso_interval);
	p.encryption = bi.enc;

	atomic_set(&big_expected, n);
	atomic_set(&big_started, 0);
	atomic_set(&big_lost_sent, 0);
	atomic_set(&cb_big_gen, (atomic_val_t)next_big_gen());
	err = bt_iso_big_sync(pa_sync, &p, &big);
	if (err != 0) {
		atomic_set(&cb_big_gen, 0);
		big = NULL;
		return err;
	}
	big_bis_mask = bis_mask;
	return 0;
}

static void op_big_stop(void *ctx)
{
	ARG_UNUSED(ctx);
	big_stop();
}

static void op_drop_src(void *ctx, uint8_t src_id)
{
	struct src_info *s = src_of(src_id);
	int err;

	ARG_UNUSED(ctx);
	if (s != NULL) {
		s->used = false;
	}
	err = bt_bap_scan_delegator_rem_src(src_id);
	eb_log("BASS", "act=drop src=%u err=%d", src_id, err);
}

static void op_log(void *ctx, const char *line)
{
	ARG_UNUSED(ctx);
	eb_log("BUD", "%s", line);
}

/* ---- receive states (bud thread) ---- */

static uint32_t state_bis(const struct bt_bap_scan_delegator_recv_state *st)
{
	uint32_t bis = 0;

	for (int i = 0; i < st->num_subgroups && i < CONFIG_BT_BAP_BASS_MAX_SUBGROUPS; i++) {
		bis |= st->subgroups[i].bis_sync;
	}
	return bis;
}

static bool log_state(const struct bt_bap_scan_delegator_recv_state *st, void *user)
{
	struct rs_seen *slot = NULL;
	uint32_t bis = state_bis(st);

	ARG_UNUSED(user);
	for (int i = 0; i < MAX_SRCS; i++) {
		if (seen[i].used && seen[i].src_id == st->src_id) {
			slot = &seen[i];
			break;
		}
	}
	for (int i = 0; slot == NULL && i < MAX_SRCS; i++) {
		if (!seen[i].used) {
			slot = &seen[i];
			slot->used = true;
			slot->src_id = st->src_id;
			slot->pa = 0xFF; /* logs the first */
		}
	}
	if (slot == NULL || (slot->pa == st->pa_sync_state && slot->enc == st->encrypt_state &&
			     slot->bid == st->broadcast_id && slot->bis == bis)) {
		return false;
	}
	slot->pa = st->pa_sync_state;
	slot->enc = st->encrypt_state;
	slot->bid = st->broadcast_id;
	slot->bis = bis;
	eb_log("BASS", "act=state src=%u bid=%06lx pa=%u enc=%u bis=%lx", st->src_id,
	       (unsigned long)st->broadcast_id, st->pa_sync_state, st->encrypt_state,
	       (unsigned long)bis);
	return false;
}

/* Receive states removed (by an assistant, or by us), and changes to log. */
static void check_states(int64_t t)
{
	for (int i = 0; i < MAX_SRCS; i++) {
		uint8_t id = srcs[i].src_id;

		if (srcs[i].used && bt_bap_scan_delegator_find_state(state_by_id, &id) == NULL) {
			srcs[i].used = false;
			eb_log("BASS", "act=removed src=%u", id);
			abisa_bud_removed(&bud, id, t);
		}
	}
	for (int i = 0; i < MAX_SRCS; i++) {
		uint8_t id = seen[i].src_id;

		if (seen[i].used && bt_bap_scan_delegator_find_state(state_by_id, &id) == NULL) {
			seen[i].used = false;
		}
	}
	bt_bap_scan_delegator_foreach_state(log_state, NULL);
}

/* ---- our PA sync (bud thread) ---- */

/* The source's broadcaster is now at e's address and SID (its RPA rotated, or it restarted). */
static void source_moved(struct src_info *s, const struct ev *e, const char *via)
{
	char from[BT_ADDR_LE_STR_LEN], to[BT_ADDR_LE_STR_LEN];

	bt_addr_le_to_str(&s->addr, from, sizeof(from));
	bt_addr_le_to_str(&e->addr, to, sizeof(to));
	eb_log("PA", "act=moved src=%u bid=%06lx from=%s sid=%u to=%s sid=%u via=%s", s->src_id,
	       (unsigned long)s->bid, from, s->sid, to, e->sid, via);
	bt_addr_le_copy(&s->addr, &e->addr);
	s->sid = e->sid;
}

static void on_pa_synced(const struct ev *e, int64_t t)
{
	struct src_info *s = bud.have_src ? src_of(bud.src_id) : NULL;
	char a[BT_ADDR_LE_STR_LEN];
	bool ours = false;
	bool moved = false;

	if (e->sync == pa_sync && pa_pending && e->gen == pa_gen) {
		ours = true; /* our own create */
	} else if (e->flag && s != NULL && bud.pa != ABISA_BUD_PA_SYNCED) {
		/*
		 * PAST from an assistant. Ours when the train is at the receive
		 * state's address and SID; or, since a broadcaster's address can
		 * change after the receive state was added (an RPA rotated, or it
		 * restarted), when the PAST names our Source_ID (BASS: the upper
		 * octet of the service data), or comes from the assistant we asked
		 * for SyncInfo, for the same SID.
		 */
		bool same = bt_addr_le_eq(&e->addr, &s->addr) && e->sid == s->sid;
		bool named = (uint8_t)(e->svc >> 8) == bud.src_id;
		bool asked = bud.pa == ABISA_BUD_PA_PAST && e->conn != NULL && e->conn == past_conn &&
			     e->sid == s->sid;

		if (same || named || asked) {
			ours = true;
			moved = !same;
			if (pa_sync != NULL && pa_sync != e->sync) {
				/* PAST came first: drop our own create. */
				struct bt_le_per_adv_sync *old = pa_sync;

				pa_sync = NULL;
				(void)bt_le_per_adv_sync_delete(old);
			}
		}
	}
	bt_addr_le_to_str(&e->addr, a, sizeof(a));
	eb_log("PA", "act=synced via=%s ours=%d addr=%s sid=%u interval_ms=%u",
	       e->flag ? "past" : "scan", ours ? 1 : 0, a, e->sid,
	       (unsigned int)(e->pa_interval * 5U / 4U));
	if (!ours) {
		/* Guard against 2-slot pool pointer ABA: never delete the live pa_sync. */
		if (e->sync != pa_sync) {
			(void)bt_le_per_adv_sync_delete(e->sync);
		}
		return;
	}
	if (moved) {
		source_moved(s, e, "past");
	}
	pa_sync = e->sync;
	pa_pending = false;
	if (e->flag) {
		(void)next_pa_gen();
	}
	stop_scan();
	K_SPINLOCK(&base_lock) {
		memset(&base_info, 0, sizeof(base_info));
		base_have = false;
		memset(&biginfo, 0, sizeof(biginfo));
		biginfo_have = false;
	}
	atomic_ptr_set(&cb_pa, pa_sync);
	if (bud.have_src) {
		/*
		 * The Scan Delegator sets PA_Sync_State itself only for a train at the
		 * receive state's address; report it for a broadcaster that moved too.
		 */
		(void)bt_bap_scan_delegator_set_pa_state(bud.src_id, BT_BAP_PA_STATE_SYNCED);
	}
	abisa_bud_pa_synced(&bud, e->flag, t);
}

/*
 * Our scan saw the source's Broadcast ID at another address: the broadcaster
 * moved (its RPA rotated, or it restarted). Sync to it there instead.
 */
static void on_scan_found(const struct ev *e, int64_t t)
{
	struct src_info *s = bud.have_src ? src_of(bud.src_id) : NULL;
	struct bt_le_per_adv_sync_param p = {0};
	int err;

	if (s == NULL || bud.pa != ABISA_BUD_PA_SCAN || !pa_pending || e->a != s->bid ||
	    (bt_addr_le_eq(&e->addr, &s->addr) && e->sid == s->sid)) {
		return;
	}
	source_moved(s, e, "scan");
	if (pa_sync != NULL) {
		struct bt_le_per_adv_sync *old = pa_sync;

		/* Forget it first: its cancellation is ours. */
		pa_sync = NULL;
		(void)bt_le_per_adv_sync_delete(old);
	}
	pa_pending = false;
	K_SPINLOCK(&scan_lock) {
		bt_addr_le_copy(&scan_addr, &s->addr);
	}
	bt_addr_le_copy(&p.addr, &s->addr);
	p.sid = s->sid;
	p.timeout = pa_timeout_10ms();
	(void)next_pa_gen();
	err = bt_le_per_adv_sync_create(&p, &pa_sync);
	if (err != 0) {
		pa_sync = NULL;
		eb_log("PA", "act=create_failed reason=- err=%d", err);
		abisa_bud_pa_lost(&bud, t); /* scanning: tries again until the deadline */
		return;
	}
	pa_pending = true;
}

static void handle(const struct ev *e)
{
	int64_t t = now_us();

	switch (e->kind) {
	case EV_CONN:
		n_conn++;
		abisa_bud_assistant(&bud, true, t);
		break;
	case EV_DISCONN:
		if (n_conn > 0) {
			n_conn--;
		}
		if (past_conn != NULL && past_conn == e->conn) {
			bt_conn_unref(past_conn);
			past_conn = NULL;
		}
		abisa_bud_assistant(&bud, false, t);
		break;
	case EV_STATE:
		check_states(t);
		break;
	case EV_PA_REQ: {
		struct src_info *s = src_of(e->src_id);
		char a[BT_ADDR_LE_STR_LEN];

		for (int i = 0; s == NULL && i < MAX_SRCS; i++) {
			if (!srcs[i].used) {
				s = &srcs[i];
			}
		}
		if (s != NULL) {
			s->used = true;
			s->src_id = e->src_id;
			s->sid = e->sid;
			s->pa_interval = e->pa_interval;
			s->bid = e->a;
			bt_addr_le_copy(&s->addr, &e->addr);
		}
		if (e->flag && e->conn != NULL && e->conn != past_conn) {
			if (past_conn != NULL) {
				bt_conn_unref(past_conn);
			}
			past_conn = bt_conn_ref(e->conn);
		}
		bt_addr_le_to_str(&e->addr, a, sizeof(a));
		eb_log("BASS", "act=pa_req src=%u bid=%06lx addr=%s sid=%u past=%d", e->src_id,
		       (unsigned long)e->a, a, e->sid, e->flag ? 1 : 0);
		abisa_bud_pa_request(&bud, e->src_id, e->a, true, e->flag, t);
		break;
	}
	case EV_PA_TERM:
		eb_log("BASS", "act=pa_term src=%u", e->src_id);
		abisa_bud_pa_request(&bud, e->src_id, 0, false, false, t);
		break;
	case EV_BIS_REQ:
		if (e->a == ABISA_BUD_BIS_NO_PREF) {
			eb_log("BASS", "act=bis_req src=%u bis=any", e->src_id);
		} else {
			eb_log("BASS", "act=bis_req src=%u bis=%lx", e->src_id, (unsigned long)e->a);
		}
		abisa_bud_bis_request(&bud, e->src_id, e->a, t);
		break;
	case EV_CODE:
		eb_log("BASS", "act=code src=%u", e->src_id);
		if (bud.have_src && e->src_id == bud.src_id) {
			abisa_bud_code(&bud, t);
		}
		break;
	case EV_PA_SYNCED:
		on_pa_synced(e, t);
		break;
	case EV_PA_LOST:
		if (pa_sync != NULL && e->sync == pa_sync && e->gen == pa_gen) {
			bool was_synced = !pa_pending;

			eb_log("PA", "act=%s reason=%02x", pa_pending ? "create_failed" : "lost",
			       e->reason);
			atomic_ptr_set(&cb_pa, NULL);
			(void)next_pa_gen();
			pa_sync = NULL;
			pa_pending = false;
			if (was_synced && bud.have_src) {
				/* As in op_pa_stop(): a moved broadcaster's train is ours to clear. */
				(void)bt_bap_scan_delegator_set_pa_state(
					bud.src_id, BT_BAP_PA_STATE_NOT_SYNCED);
			}
			abisa_bud_pa_lost(&bud, t);
		}
		break;
	case EV_SCAN_FOUND:
		on_scan_found(e, t);
		break;
	case EV_BASE:
		if (pa_sync != NULL && e->sync == pa_sync && e->gen == pa_gen) {
			abisa_bud_base(&bud, e->a, e->b, t);
		}
		break;
	case EV_BIGINFO:
		if (pa_sync != NULL && e->sync == pa_sync && e->gen == pa_gen) {
			if (big == NULL) {
				bass_update_enc(e->flag);
			}
			abisa_bud_biginfo(&bud, e->flag, t);
		}
		break;
	case EV_BIG_SYNCED:
		if (big != NULL && e->a == big_gen) {
			bass_update_bis(big_bis_mask, 0);
			abisa_bud_big_synced(&bud, t);
		}
		break;
	case EV_BIG_LOST:
		if (big != NULL && e->a == big_gen) {
			big = NULL;
			big_bis_mask = 0;
			atomic_set(&cb_big_gen, 0);
			eb_audio_stop();
			bass_update_bis(0, e->reason);
			eb_log("BIG", "act=lost reason=%02x", e->reason);
			abisa_bud_big_lost(&bud, t);
		}
		break;
	default:
		break;
	}
}

/*
 * LED modes, from the controller's state (bud thread); led_timer_fn() draws
 * them. LED2 (index 1) pulses with the decoded audio (audio.c).
 * - LED1: steady while an assistant is connected, a heartbeat while advertising.
 * - LED3: blinks while acquiring the PA (PAST, scan, retry), steady once synced.
 * - LED4: blinks while gated off (PA synced, the assistant asks for no BIS).
 */
static void leds(void)
{
	atomic_val_t pa;

	atomic_set(&led_mode[0],
		   n_conn > 0 ? LED_ON : (atomic_get(&adv_on) != 0 ? LED_HEARTBEAT : LED_OFF));
	switch (bud.pa) {
	case ABISA_BUD_PA_PAST:
	case ABISA_BUD_PA_SCAN:
	case ABISA_BUD_PA_WAIT:
		pa = LED_BLINK;
		break;
	case ABISA_BUD_PA_SYNCED:
		pa = LED_ON;
		break;
	default:
		pa = LED_OFF;
		break;
	}
	atomic_set(&led_mode[2], pa);
	atomic_set(&led_mode[3], abisa_bud_gated(&bud) ? LED_BLINK : LED_OFF);
}

/* Every 25ms (ISR): the modes' patterns; blinks on the assistant's 250ms phase. */
static void led_timer_fn(struct k_timer *timer)
{
	static int8_t drawn[4] = {-1, -1, -1, -1};
	int64_t now = k_uptime_get();

	ARG_UNUSED(timer);
	for (int i = 0; i < 4; i++) {
		bool on;

		if (i == 1) {
			continue; /* LED2: audio.c */
		}
		switch (atomic_get(&led_mode[i])) {
		case LED_ON:
			on = true;
			break;
		case LED_BLINK:
			on = ((now / 250) & 1) != 0;
			break;
		case LED_HEARTBEAT:
			on = (now % 2000) < 100;
			break;
		default:
			on = false;
			break;
		}
		if (drawn[i] != (int8_t)on) {
			drawn[i] = (int8_t)on;
			eb_led_set(i, on);
		}
	}
}

K_TIMER_DEFINE(led_timer, led_timer_fn, NULL);

static bool is_assistant_link(struct bt_conn *conn);

static void count_asst_cb(struct bt_conn *conn, void *user)
{
	uint8_t *cnt = user;
	struct bt_conn_info info;

	if (bt_conn_get_info(conn, &info) == 0 && info.role == BT_CONN_ROLE_PERIPHERAL &&
	    info.state == BT_CONN_STATE_CONNECTED) {
		(*cnt)++;
	}
}

/* Recount n_conn and recheck past_conn after an EV_CONN or EV_DISCONN overflowed ev_q. */
static void reconcile_dropped_disconn(int64_t t)
{
	uint8_t active = 0;

	bt_conn_foreach(BT_CONN_TYPE_LE, count_asst_cb, &active);
	n_conn = active;
	if (past_conn != NULL) {
		struct bt_conn_info info;

		if (bt_conn_get_info(past_conn, &info) != 0 ||
		    info.state != BT_CONN_STATE_CONNECTED) {
			bt_conn_unref(past_conn);
			past_conn = NULL;
		}
	}
	while (bud.assistants < active) {
		abisa_bud_assistant(&bud, true, t);
	}
	while (bud.assistants > active) {
		abisa_bud_assistant(&bud, false, t);
	}
}

static void bud_main(void *p1, void *p2, void *p3)
{
	int64_t next_tick = k_uptime_get() + TICK_MS;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		struct ev e;
		int64_t wait = next_tick - k_uptime_get();
		int err = k_msgq_get(&ev_q, &e, K_MSEC(MAX(wait, 0)));

		k_mutex_lock(&bud_lock, K_FOREVER);
		if (err == 0) {
			handle(&e);
			if (e.conn != NULL) {
				bt_conn_unref(e.conn);
			}
		}
		if (k_msgq_num_used_get(&ev_q) == 0u && atomic_cas(&disconn_dropped, 1, 0)) {
			reconcile_dropped_disconn(now_us());
		}
		if (k_uptime_get() >= next_tick) {
			abisa_bud_tick(&bud, now_us());
			next_tick = MAX(next_tick + TICK_MS, k_uptime_get());
		}
		leds();
		k_mutex_unlock(&bud_lock);
	}
}

K_THREAD_STACK_DEFINE(bud_stack, 4096);
static struct k_thread bud_thread;

/* ---- Scan Delegator callbacks (Bluetooth RX thread) ---- */

static bool state_is(const struct bt_bap_scan_delegator_recv_state *st, void *user)
{
	return st == user;
}

static void sd_recv_state_updated(struct bt_conn *conn,
				  const struct bt_bap_scan_delegator_recv_state *st)
{
	struct ev e = {.kind = EV_STATE};

	ARG_UNUSED(conn);
	ARG_UNUSED(st);
	(void)post(&e);
}

static int sd_pa_sync_req(struct bt_conn *conn, const struct bt_bap_scan_delegator_recv_state *st,
			  bool past_avail, uint16_t pa_interval)
{
	struct ev e = {
		.kind = EV_PA_REQ,
		.src_id = st->src_id,
		.sid = st->adv_sid,
		.flag = past_avail,
		.pa_interval = pa_interval,
		.a = st->broadcast_id,
		.conn = conn != NULL ? bt_conn_ref(conn) : NULL,
	};

	bt_addr_le_copy(&e.addr, &st->addr);
	return post(&e) == 0 ? 0 : -ENOMEM;
}

static int sd_pa_sync_term_req(struct bt_conn *conn,
			       const struct bt_bap_scan_delegator_recv_state *st)
{
	struct ev e = {.kind = EV_PA_TERM, .src_id = st->src_id};

	ARG_UNUSED(conn);
	return post(&e) == 0 ? 0 : -ENOMEM;
}

static void sd_broadcast_code(struct bt_conn *conn,
			      const struct bt_bap_scan_delegator_recv_state *st,
			      const uint8_t broadcast_code[BT_AUDIO_BROADCAST_CODE_SIZE])
{
	struct ev e = {.kind = EV_CODE, .src_id = st->src_id};

	ARG_UNUSED(conn);
	K_SPINLOCK(&code_lock) {
		memcpy(code, broadcast_code, sizeof(code));
		have_code = true;
	}
	(void)post(&e);
}

static int sd_bis_sync_req(struct bt_conn *conn, const struct bt_bap_scan_delegator_recv_state *st,
			   const uint32_t bis_sync_req[CONFIG_BT_BAP_BASS_MAX_SUBGROUPS])
{
	struct ev e = {.kind = EV_BIS_REQ, .src_id = st->src_id};

	ARG_UNUSED(conn);
	if (bt_bap_scan_delegator_find_state(state_is, (void *)st) == NULL) {
		return 0; /* the state was removed: EV_STATE tells */
	}
	for (int i = 0; i < CONFIG_BT_BAP_BASS_MAX_SUBGROUPS; i++) {
		if (bis_sync_req[i] == BT_BAP_BIS_SYNC_NO_PREF) {
			e.a = ABISA_BUD_BIS_NO_PREF;
			break;
		}
		e.a |= bis_sync_req[i];
	}
	return post(&e) == 0 ? 0 : -ENOMEM;
}

static struct bt_bap_scan_delegator_cb sd_cb = {
	.recv_state_updated = sd_recv_state_updated,
	.pa_sync_req = sd_pa_sync_req,
	.pa_sync_term_req = sd_pa_sync_term_req,
	.broadcast_code = sd_broadcast_code,
	.bis_sync_req = sd_bis_sync_req,
};

/* ---- PA sync, BASE and BIGInfo callbacks (Bluetooth RX thread) ---- */

/* Mono content, or no allocation, suits any earbud. */
static bool location_fits(uint32_t loc, bool has_loc)
{
	const uint32_t want = CONFIG_ABISA_EB_LOCATION;

	if (want == 0 || !has_loc || loc == BT_AUDIO_LOCATION_MONO_AUDIO) {
		return true;
	}
	return (loc & want) != 0;
}

static uint32_t freq_code_hz(uint8_t code)
{
	switch (code) {
	case BT_AUDIO_CODEC_CFG_FREQ_8KHZ:
		return 8000;
	case BT_AUDIO_CODEC_CFG_FREQ_11KHZ:
		return 11025;
	case BT_AUDIO_CODEC_CFG_FREQ_16KHZ:
		return 16000;
	case BT_AUDIO_CODEC_CFG_FREQ_22KHZ:
		return 22050;
	case BT_AUDIO_CODEC_CFG_FREQ_24KHZ:
		return 24000;
	case BT_AUDIO_CODEC_CFG_FREQ_32KHZ:
		return 32000;
	case BT_AUDIO_CODEC_CFG_FREQ_44KHZ:
		return 44100;
	case BT_AUDIO_CODEC_CFG_FREQ_48KHZ:
		return 48000;
	default:
		return 0;
	}
}

/* Parse BAP Codec Specific Configuration LTVs (Assigned Numbers 6.12.4). */
static void parse_lc3_ltv(const uint8_t *ltv, size_t len, struct eb_codec_cfg *c)
{
	size_t off = 0;

	while (off < len) {
		uint8_t l = ltv[off];

		if (l == 0 || off + 1 + l > len) {
			break;
		}
		uint8_t type = ltv[off + 1];
		const uint8_t *val = &ltv[off + 2];
		uint8_t vlen = l - 1;

		switch (type) {
		case BT_AUDIO_CODEC_CFG_FREQ:
			if (vlen == 1) {
				c->sr_hz = freq_code_hz(val[0]);
			}
			break;
		case BT_AUDIO_CODEC_CFG_DURATION:
			if (vlen == 1) {
				if (val[0] == BT_AUDIO_CODEC_CFG_DURATION_7_5) {
					c->dt_us = 7500;
				} else if (val[0] == BT_AUDIO_CODEC_CFG_DURATION_10) {
					c->dt_us = 10000;
				}
			}
			break;
		case BT_AUDIO_CODEC_CFG_CHAN_ALLOC:
			if (vlen == 4) {
				c->loc = sys_get_le32(val);
				c->has_loc = true;
				c->channels = c->loc == 0 ? 1 : (uint8_t)__builtin_popcount(c->loc);
			}
			break;
		case BT_AUDIO_CODEC_CFG_FRAME_LEN:
			if (vlen == 2) {
				c->octets = sys_get_le16(val);
			}
			break;
		case BT_AUDIO_CODEC_CFG_FRAME_BLKS_PER_SDU:
			if (vlen == 1) {
				c->blocks = val[0];
			}
			break;
		default:
			break;
		}
		off += 1 + l;
	}
}

static bool base_bis_cb(const struct bt_bap_base_subgroup_bis *bis, void *user)
{
	struct base_info *w = user;
	struct eb_codec_cfg cfg = parse_sg_cfg;
	uint32_t bit;

	if (bis->index < BT_ISO_BIS_INDEX_MIN || bis->index > BT_ISO_BIS_INDEX_MAX) {
		return true;
	}
	bit = BT_ISO_BIS_INDEX_BIT(bis->index);
	if (bis->data_len > 0) {
		parse_lc3_ltv(bis->data, bis->data_len, &cfg);
	}
	w->lc3 |= bit;
	if (parse_sg_idx < MAX_SUBGROUPS) {
		w->sg_bis[parse_sg_idx] |= bit;
	}
	if (location_fits(cfg.loc, cfg.has_loc)) {
		w->pref |= bit;
	}
	if (w->n_bis < MAX_BASE_BIS) {
		w->bis[w->n_bis].index = bis->index;
		w->bis[w->n_bis].cfg = cfg;
		w->n_bis++;
	}
	return true;
}

static bool base_sg_cb(const struct bt_bap_base_subgroup *sg, void *user)
{
	struct base_info *w = user;
	struct bt_bap_base_codec_id id;

	parse_sg_idx = w->n_sg;
	if (w->n_sg < MAX_SUBGROUPS) {
		w->n_sg++;
	}
	if (bt_bap_base_get_subgroup_codec_id(sg, &id) != 0 || id.id != BT_HCI_CODING_FORMAT_LC3) {
		return true;
	}
	memset(&parse_sg_raw, 0, sizeof(parse_sg_raw));
	if (bt_bap_base_subgroup_codec_to_codec_cfg(sg, &parse_sg_raw) != 0) {
		return true;
	}
	parse_sg_cfg = (struct eb_codec_cfg){
		.coding = parse_sg_raw.id,
		.blocks = 1,
		.channels = 1,
	};
	parse_lc3_ltv(parse_sg_raw.data, parse_sg_raw.data_len, &parse_sg_cfg);
	(void)bt_bap_base_subgroup_foreach_bis(sg, base_bis_cb, w);
	return true;
}

static bool pa_ad_cb(struct bt_data *data, void *user)
{
	const struct bt_bap_base *base = bt_bap_base_get_base_from_ad(data);

	ARG_UNUSED(user);
	if (base == NULL) {
		return true;
	}
	memset(&parse_base, 0, sizeof(parse_base));
	(void)bt_bap_base_foreach_subgroup(base, base_sg_cb, &parse_base);
	parse_found = true;
	return false;
}

static void pa_synced_cb(struct bt_le_per_adv_sync *sync,
			 struct bt_le_per_adv_sync_synced_info *info)
{
	struct ev e = {
		.kind = EV_PA_SYNCED,
		.sync = sync,
		.gen = (uint32_t)atomic_get(&cb_pa_gen),
		.sid = info->sid,
		.flag = info->conn != NULL,
		.pa_interval = info->interval,
		.svc = info->service_data,
		.conn = info->conn != NULL ? bt_conn_ref(info->conn) : NULL,
	};

	bt_addr_le_copy(&e.addr, info->addr);
	(void)post(&e);
}

static void pa_term_cb(struct bt_le_per_adv_sync *sync,
		       const struct bt_le_per_adv_sync_term_info *info)
{
	struct ev e = {
		.kind = EV_PA_LOST,
		.sync = sync,
		.gen = (uint32_t)atomic_get(&cb_pa_gen),
		.reason = info->reason,
	};

	if (local_reason(info->reason)) {
		return;
	}
	(void)post(&e);
}

static void pa_recv_cb(struct bt_le_per_adv_sync *sync,
		       const struct bt_le_per_adv_sync_recv_info *info, struct net_buf_simple *buf)
{
	struct ev e = {.kind = EV_BASE, .sync = sync, .gen = (uint32_t)atomic_get(&cb_pa_gen)};
	bool changed = false;

	ARG_UNUSED(info);
	if (sync != atomic_ptr_get(&cb_pa)) {
		return;
	}
	parse_found = false;
	bt_data_parse(buf, pa_ad_cb, NULL);
	if (!parse_found) {
		return;
	}
	K_SPINLOCK(&base_lock) {
		/* Compare the full zero-initialized parsed BASE so codec changes are not missed. */
		if (!base_have || memcmp(&base_info, &parse_base, sizeof(base_info)) != 0) {
			base_info = parse_base;
			base_have = true;
			changed = true;
		}
	}
	if (!changed) {
		return;
	}
	e.a = parse_base.lc3;
	e.b = parse_base.pref;
	if (post(&e) != 0) {
		K_SPINLOCK(&base_lock) {
			base_have = false;
		}
	}
}

static void pa_biginfo_cb(struct bt_le_per_adv_sync *sync, const struct bt_iso_biginfo *info)
{
	struct ev e = {
		.kind = EV_BIGINFO,
		.sync = sync,
		.gen = (uint32_t)atomic_get(&cb_pa_gen),
		.flag = info->encryption,
	};
	bool notify = false;

	if (sync != atomic_ptr_get(&cb_pa)) {
		return;
	}
	K_SPINLOCK(&base_lock) {
		if (!biginfo_have || biginfo.enc != info->encryption) {
			notify = true;
		}
		biginfo.iso_interval = info->iso_interval;
		biginfo.max_sdu = info->max_sdu;
		biginfo.phy = info->phy;
		biginfo.enc = info->encryption;
		biginfo_have = true;
	}
	if (notify && post(&e) != 0) {
		K_SPINLOCK(&base_lock) {
			biginfo_have = false;
		}
	}
}

static struct bt_le_per_adv_sync_cb pa_cb = {
	.synced = pa_synced_cb,
	.term = pa_term_cb,
	.recv = pa_recv_cb,
	.biginfo = pa_biginfo_cb,
};

/* ---- scan reports while acquiring the PA (Bluetooth RX thread) ---- */

static bool bid_ad_cb(struct bt_data *data, void *user)
{
	uint32_t *bid = user;

	if (data->type == BT_DATA_SVC_DATA16 && data->data_len >= 5 &&
	    sys_get_le16(data->data) == BT_UUID_BROADCAST_AUDIO_VAL) {
		*bid = sys_get_le24(&data->data[2]);
		return false;
	}
	return true;
}

/*
 * A Broadcast Audio Announcement with the source's Broadcast ID, at another
 * address than the one being synced: the broadcaster moved. The bud thread
 * moves the sync there (on_scan_found()).
 */
static void scan_recv_cb(const struct bt_le_scan_recv_info *info, struct net_buf_simple *ad)
{
	struct net_buf_simple_state st;
	struct ev e = {.kind = EV_SCAN_FOUND, .sid = info->sid};
	uint32_t bid = UINT32_MAX;
	uint32_t want = 0;
	bool look = false;

	if (info->interval == 0) {
		return; /* no periodic advertising */
	}
	K_SPINLOCK(&scan_lock) {
		look = scan_match_on && !bt_addr_le_eq(info->addr, &scan_addr) &&
		       !bt_addr_le_eq(info->addr, &scan_found_last);
		want = scan_bid;
	}
	if (!look) {
		return;
	}
	net_buf_simple_save(ad, &st);
	bt_data_parse(ad, bid_ad_cb, &bid);
	net_buf_simple_restore(ad, &st);
	if (bid != want) {
		return;
	}
	K_SPINLOCK(&scan_lock) {
		bt_addr_le_copy(&scan_found_last, info->addr);
	}
	e.a = bid;
	bt_addr_le_copy(&e.addr, info->addr);
	(void)post(&e);
}

static struct bt_le_scan_cb scan_cb = {
	.recv = scan_recv_cb,
};

/* ---- ISO channels (Bluetooth RX thread) ---- */

static int chan_index(const struct bt_iso_chan *chan)
{
	for (int i = 0; i < MAX_STREAMS; i++) {
		if (chan == &chans[i]) {
			return i;
		}
	}
	return -1;
}

static void iso_connected(struct bt_iso_chan *chan)
{
	uint32_t g = (uint32_t)atomic_get(&cb_big_gen);
	struct ev e = {.kind = EV_BIG_SYNCED, .a = g};

	if (g == 0) {
		return;
	}
	if (chan_index(chan) == 0 && have_big_cfg) {
		eb_audio_start(&big_cfg);
	}
	if (atomic_inc(&big_started) + 1 == atomic_get(&big_expected)) {
		(void)post(&e);
	}
}

static void iso_disconnected(struct bt_iso_chan *chan, uint8_t reason)
{
	uint32_t g = (uint32_t)atomic_get(&cb_big_gen);
	struct ev e = {.kind = EV_BIG_LOST, .a = g, .reason = reason};

	if (chan_index(chan) == 0) {
		eb_audio_stop();
	}
	if (g == 0 || local_reason(reason) || !atomic_cas(&big_lost_sent, 0, 1)) {
		return; /* ours, or reported for this BIG already */
	}
	(void)post(&e);
}

static void iso_recv(struct bt_iso_chan *chan, const struct bt_iso_recv_info *info,
		     struct net_buf *buf)
{
	int i = chan_index(chan);

	if (i < 0) {
		return;
	}
	atomic_inc(&n_rx[i]);
	if ((info->flags & BT_ISO_FLAGS_VALID) == 0) {
		atomic_inc(&n_bad[i]);
	}
	if (i == 0) {
		eb_audio_sdu(info, buf->data, buf->len);
	}
}

static struct bt_iso_chan_ops iso_ops = {
	.connected = iso_connected,
	.disconnected = iso_disconnected,
	.recv = iso_recv,
};

/* ---- connections (Bluetooth RX thread) ---- */

static bool is_assistant_link(struct bt_conn *conn)
{
	struct bt_conn_info info;

	return bt_conn_get_info(conn, &info) == 0 && info.role == BT_CONN_ROLE_PERIPHERAL;
}

static void connected(struct bt_conn *conn, uint8_t err)
{
	char a[BT_ADDR_LE_STR_LEN];
	struct ev e = {.kind = EV_CONN};

	bt_addr_le_to_str(bt_conn_get_dst(conn), a, sizeof(a));
	if (err != 0) {
		eb_log("CONN", "act=connect err=%02x addr=%s", err, a);
		return;
	}
	if (!is_assistant_link(conn)) {
		return;
	}
	eb_log("CONN", "act=connected addr=%s", a);
	e.conn = bt_conn_ref(conn);
	if (post(&e) != 0) {
		atomic_set(&disconn_dropped, 1);
	}
}

static void disconnected(struct bt_conn *conn, uint8_t reason)
{
	char a[BT_ADDR_LE_STR_LEN];
	struct ev e = {.kind = EV_DISCONN};

	if (!is_assistant_link(conn)) {
		return;
	}
	bt_addr_le_to_str(bt_conn_get_dst(conn), a, sizeof(a));
	eb_log("CONN", "act=disconnected reason=%02x addr=%s", reason, a);
	e.conn = bt_conn_ref(conn);
	if (post(&e) != 0) {
		atomic_set(&disconn_dropped, 1);
	}
}

struct bond_find {
	const bt_addr_le_t *addr;
	bool found;
};

static void bond_cb(const struct bt_bond_info *info, void *user)
{
	struct bond_find *f = user;

	if (bt_addr_le_eq(&info->addr, f->addr)) {
		f->found = true;
	}
}

static void security_changed(struct bt_conn *conn, bt_security_t level, enum bt_security_err err)
{
	char a[BT_ADDR_LE_STR_LEN];
	struct bond_find f = {.addr = bt_conn_get_dst(conn)};

	bt_foreach_bond(BT_ID_DEFAULT, bond_cb, &f);
	bt_addr_le_to_str(f.addr, a, sizeof(a));
	eb_log("CONN", "act=security level=%d err=%d bonded=%d addr=%s", (int)level, (int)err,
	       f.found ? 1 : 0, a);
}

static void le_param_updated(struct bt_conn *conn, uint16_t interval, uint16_t latency,
			     uint16_t timeout)
{
	ARG_UNUSED(conn);
	eb_log("CONN", "act=params interval_us=%u latency=%u timeout_ms=%u",
	       (unsigned int)interval * 1250U, latency, (unsigned int)timeout * 10U);
}

BT_CONN_CB_DEFINE(eb_conn_cb) = {
	.connected = connected,
	.disconnected = disconnected,
	.security_changed = security_changed,
	.le_param_updated = le_param_updated,
};

/* ---- advertising, PACS, setup ---- */

static const struct bt_data ad[] = {
	BT_DATA_BYTES(BT_DATA_FLAGS, (BT_LE_AD_GENERAL | BT_LE_AD_NO_BREDR)),
	BT_DATA_BYTES(BT_DATA_UUID16_ALL, BT_UUID_16_ENCODE(BT_UUID_BASS_VAL),
		      BT_UUID_16_ENCODE(BT_UUID_PACS_VAL)),
	BT_DATA_BYTES(BT_DATA_SVC_DATA16, BT_UUID_16_ENCODE(BT_UUID_BASS_VAL)),
	BT_DATA(BT_DATA_NAME_COMPLETE, CONFIG_BT_DEVICE_NAME, sizeof(CONFIG_BT_DEVICE_NAME) - 1),
};

int eb_adv_set(bool on)
{
	int err;

	k_mutex_lock(&adv_lock, K_FOREVER);
	if (on == (atomic_get(&adv_on) != 0)) {
		/*
		 * Already so: a no-op. Starting advertising that runs (or waits for a
		 * free connection slot) makes bt_le_adv_start() fail with -EALREADY
		 * and delete the legacy advertising set under the controller; its
		 * next connection then matches no set ("bt_adv: No valid adv"), and
		 * SMP pairing on it fails its DHKey check (peer reason 0x0b).
		 */
		k_mutex_unlock(&adv_lock);
		eb_log("ADV", "act=%s err=0 already=1", on ? "on" : "off");
		return 0;
	}
	if (on) {
		/* Connectable; the stack restarts it after each connection while slots are free. */
		err = bt_le_adv_start(BT_LE_ADV_PARAM(BT_LE_ADV_OPT_CONNECTABLE,
						      BT_GAP_ADV_FAST_INT_MIN_2,
						      BT_GAP_ADV_FAST_INT_MAX_2, NULL),
				      ad, ARRAY_SIZE(ad), NULL, 0);
	} else {
		err = bt_le_adv_stop();
	}
	if (err == 0) {
		atomic_set(&adv_on, on ? 1 : 0);
	}
	k_mutex_unlock(&adv_lock);
	eb_log("ADV", "act=%s err=%d", on ? "on" : "off", err);
	return err;
}

bool eb_adv_on(void)
{
	return atomic_get(&adv_on) != 0;
}

static void disconnect_cb(struct bt_conn *conn, void *user)
{
	ARG_UNUSED(user);
	(void)bt_conn_disconnect(conn, BT_HCI_ERR_REMOTE_USER_TERM_CONN);
}

int eb_unpair(void)
{
	bt_conn_foreach(BT_CONN_TYPE_LE, disconnect_cb, NULL);
	return bt_unpair(BT_ID_DEFAULT, NULL);
}

static const struct bt_audio_codec_cap lc3_cap = BT_AUDIO_CODEC_CAP_LC3(
	BT_AUDIO_CODEC_CAP_FREQ_16KHZ | BT_AUDIO_CODEC_CAP_FREQ_24KHZ |
		BT_AUDIO_CODEC_CAP_FREQ_32KHZ | BT_AUDIO_CODEC_CAP_FREQ_48KHZ,
	BT_AUDIO_CODEC_CAP_DURATION_7_5 | BT_AUDIO_CODEC_CAP_DURATION_10,
	BT_AUDIO_CODEC_CAP_CHAN_COUNT_SUPPORT(1), 26u, 155u, 1u, BT_AUDIO_CONTEXT_TYPE_ANY);

static struct bt_pacs_cap pacs_cap = {
	.codec_cap = &lc3_cap,
};

int eb_bud_init(void)
{
	const struct abisa_bud_cfg cfg = {
		.past_ms = CONFIG_ABISA_EB_PAST_WAIT_MS,
		.scan_ms = CONFIG_ABISA_EB_SCAN_MS,
		.max_bis = CONFIG_ABISA_EB_MAX_BIS,
	};
	const struct abisa_bud_ops ops = {
		.past_wait = op_past_wait,
		.pa_scan = op_pa_scan,
		.pa_stop = op_pa_stop,
		.pa_state = op_pa_state,
		.big_sync = op_big_sync,
		.big_stop = op_big_stop,
		.drop_src = op_drop_src,
		.log = op_log,
	};
	int err;

	abisa_bud_init(&bud, &cfg, &ops);
	for (int i = 0; i < MAX_STREAMS; i++) {
		chan_qos[i].rx = &rx_qos[i];
		chans[i].ops = &iso_ops;
		chans[i].qos = &chan_qos[i];
		chan_ptrs[i] = &chans[i];
	}
	err = bt_pacs_cap_register(BT_AUDIO_DIR_SINK, &pacs_cap);
	if (err != 0) {
		eb_log("PACS", "act=cap err=%d", err);
		return err;
	}
	err = bt_pacs_set_location(BT_AUDIO_DIR_SINK,
				   (enum bt_audio_location)CONFIG_ABISA_EB_LOCATION);
	if (err != 0) {
		eb_log("PACS", "act=location err=%d", err);
	}
	err = bt_pacs_set_supported_contexts(BT_AUDIO_DIR_SINK, BT_AUDIO_CONTEXT_TYPE_ANY);
	if (err != 0) {
		eb_log("PACS", "act=supported_contexts err=%d", err);
	}
	err = bt_pacs_set_available_contexts(BT_AUDIO_DIR_SINK, BT_AUDIO_CONTEXT_TYPE_ANY);
	if (err != 0) {
		eb_log("PACS", "act=available_contexts err=%d", err);
	}
	bt_bap_scan_delegator_register_cb(&sd_cb);
	err = bt_le_per_adv_sync_cb_register(&pa_cb);
	if (err != 0) {
		eb_log("PA", "act=register err=%d", err);
		return err;
	}
	(void)bt_le_scan_cb_register(&scan_cb);
	k_timer_start(&led_timer, K_MSEC(25), K_MSEC(25));
	k_thread_create(&bud_thread, bud_stack, K_THREAD_STACK_SIZEOF(bud_stack), bud_main, NULL,
			NULL, NULL, K_PRIO_PREEMPT(5), 0, K_NO_WAIT);
	k_thread_name_set(&bud_thread, "bud");
	return eb_adv_set(true);
}

struct states_snap {
	uint8_t n;
	struct bt_bap_scan_delegator_recv_state st[MAX_SRCS];
};

static bool snap_state_cb(const struct bt_bap_scan_delegator_recv_state *st, void *user)
{
	struct states_snap *sn = user;

	if (sn->n < MAX_SRCS) {
		sn->st[sn->n++] = *st;
	}
	return false;
}

void eb_bud_status(eb_print_fn print, void *ctx)
{
	static const char *const led_str[] = {"off", "on", "blink", "heartbeat"};
	char line[320];
	struct states_snap sn = {0};
	uint32_t lit = eb_led_lit();
	uint8_t snap_n_conn;
	bool snap_pa, snap_pa_pending, snap_big, snap_past, snap_playing;

	k_mutex_lock(&bud_lock, K_FOREVER);
	abisa_bud_status(&bud, line, sizeof(line));
	snap_n_conn = n_conn;
	snap_pa = pa_sync != NULL;
	snap_pa_pending = pa_pending;
	snap_big = big != NULL;
	snap_past = past_conn != NULL;
	snap_playing = abisa_bud_playing(&bud);
	k_mutex_unlock(&bud_lock);

	print(ctx, "bud: %s", line);
	print(ctx, "adv %s, assistants %u, pa_sync %s, big %s, past from %s, evdrop %ld",
	      atomic_get(&adv_on) != 0 ? "on" : "off", snap_n_conn,
	      !snap_pa ? "none" : (snap_pa_pending ? "creating" : "synced"),
	      !snap_big ? "none" : "yes", !snap_past ? "none" : "assistant",
	      (long)atomic_get(&n_evdrop));
	print(ctx, "leds: LED1 %s, LED2 %s, LED3 %s, LED4 %s; lit now %c%c%c%c",
	      led_str[atomic_get(&led_mode[0]) & 3], snap_playing ? "pulse" : "off",
	      led_str[atomic_get(&led_mode[2]) & 3], led_str[atomic_get(&led_mode[3]) & 3],
	      (lit & BIT(0)) != 0 ? '1' : '-', (lit & BIT(1)) != 0 ? '2' : '-',
	      (lit & BIT(2)) != 0 ? '3' : '-', (lit & BIT(3)) != 0 ? '4' : '-');
	for (int i = 0; i < MAX_STREAMS; i++) {
		print(ctx, "stream %d: sdus %ld, not valid %ld", i, (long)atomic_get(&n_rx[i]),
		      (long)atomic_get(&n_bad[i]));
	}
	bt_bap_scan_delegator_foreach_state(snap_state_cb, &sn);
	for (uint8_t i = 0; i < sn.n; i++) {
		const struct bt_bap_scan_delegator_recv_state *st = &sn.st[i];

		print(ctx,
		      "receive state src=%u bid=%06lx sid=%u pa=%u enc=%u subgroups=%u bis=%lx",
		      st->src_id, (unsigned long)st->broadcast_id, st->adv_sid, st->pa_sync_state,
		      st->encrypt_state, st->num_subgroups, (unsigned long)state_bis(st));
	}
}
