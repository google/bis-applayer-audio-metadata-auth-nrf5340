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
 * Assistant sync: scan for the target broadcast (passive, every report), sync
 * to its periodic advertising (every report, no duplicate filtering, skip 0,
 * long timeout), parse the BASE, and sync to its BIG with a long timeout so
 * that bursts of interference give lost SDUs instead of a lost sync. SDUs and
 * PA reports are handed to the verifier thread (asst_pipe.c).
 *
 * Scan health: the assistant counts the advertising reports it sees and logs
 * failed PA sync creates. A watchdog restarts a scan that has seen no report
 * at all for CONFIG_ABISA_ASST_SCAN_STALL_MS, cold-reboots if the controller
 * returns an HCI error status (why=controller) or after
 * CONFIG_ABISA_ASST_SCAN_STALL_REBOOT consecutive stalls without any report,
 * and restarts the scan when the target is in view but its PA sync can't be
 * created. (If the controller stops answering HCI commands altogether,
 * Zephyr's HCI core asserts after 10 s and CONFIG_RESET_ON_FATAL_ERROR=y
 * resets the chip immediately after LOG_PANIC().) The target is kept in
 * settings, so a reset or the watchdog's reboot comes back to it.
 *
 * PA watch (logic/src/abisa_pawatch.c): every PA and BIGInfo report is checked
 * for octets that changed when they shouldn't have (PAW lines). The controller
 * drops PDUs that fail their CRC, so whatever it flags went out that way.
 */
#include <ctype.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log_ctrl.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/bluetooth/iso.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/bluetooth/audio/audio.h>
#include <zephyr/bluetooth/audio/bap.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/reboot.h>

#include "abisa_common.h"
#include "abisa/abisa_pawatch.h"
#include "asst.h"

#define MAX_BIS ABISA_MAX_BIS
#define PAW_STAT_MS 60000 /* a PAW stat line this often while PA synced */

/*
 * Lock order: scan_hci_lock -> sync_lock, and notify_lock -> sync_lock.
 * Holders of notify_lock also call asst_pipe_stream_start/stop() (ctl_lock)
 * and asst_gate_source() (gate_lock). sync_lock is the innermost: gate.c
 * takes it under gate_lock (asst_sync_source(), asst_sync_pa()), so never
 * call into gate.c with sync_lock held.
 */
static K_MUTEX_DEFINE(sync_lock);
static K_MUTEX_DEFINE(scan_hci_lock); /* serializes bt_le_scan_start/stop; lock before sync_lock */
static K_MUTEX_DEFINE(notify_lock);   /* serializes stream/gate notify; lock before sync_lock */
static enum asst_sync_state state;
static struct asst_source src;
static struct bt_le_per_adv_sync *pa_sync;
static uint32_t pa_gen;
static uint32_t pa_create_gen;
static uint32_t pa_terminated_gen;
static bool pa_creating;
static struct bt_iso_big *big;
static struct bt_iso_big *big_to_term;
static bool big_terminating;
static uint32_t big_gen;
static uint32_t bis_gen;
static uint32_t sync_epoch;
static char target_name[33] = CONFIG_ABISA_ASST_TARGET_NAME;
static bool target_by_id;
static uint32_t target_id;
static uint8_t bis_connected;
static int64_t pa_synced_at;
static int64_t state_since;

/* The scan sync.c last started, and whether "abisa buds scan" wants the active one; both under
 * sync_lock. Only scan_work_fn() (syswq) starts a scan; it, asst_sync_scan_pause() and
 * restart_scan() stop one, each holding scan_hci_lock across the HCI call. */
enum scan_mode { SCAN_OFF = 0, SCAN_PASSIVE, SCAN_ACTIVE };
static enum scan_mode scan_running;
static bool buds_scan_want;

/* Snapshot of a matched target report handed from scan_recv() (BT RX) to pa_create_work. */
static struct {
	bt_addr_le_t addr;
	uint8_t sid;
	uint16_t interval;
	uint32_t bid;
	uint32_t gen;
	char name[33];
	unsigned int nosync;
	bool valid;
} pa_req;
/* Target reports without SyncInfo since the last PA sync create (diagnostic). */
static unsigned int scan_nosync;
/* The PA watch and when it last logged its counts; under sync_lock. */
static struct abisa_pawatch paw;
static int64_t paw_stat_ms;
/* RSSI of the PA reports since the last PAW stat line (dBm). */
static struct {
	int32_t sum;
	uint32_t n;
	int8_t min;
	int8_t max;
} paw_rssi;
/* Gaps between PA reports: the last report's arrival (uptime in us, 0: none since PA sync), and
 * the PA events missed since the last PAW stat line and since boot (or abisa reset). */
static int64_t paw_last_us;
static uint32_t paw_missed;
static uint32_t paw_missed_all;

/* Scan health, for abisa status, the scan log and the watchdog. */
static struct {
	uint32_t reports;          /* advertising reports, any advertiser */
	uint32_t baa;              /* with a Broadcast Audio Announcement */
	uint32_t target;           /* from the target */
	uint32_t create_errors;    /* PA sync creates that failed */
	int last_error;
	uint32_t restarts;         /* scans restarted by the watchdog */
	uint32_t stalled;          /* consecutive scan=stalled checks without any report */
	uint32_t stuck;            /* consecutive restarts for a failing PA sync create */
	uint32_t start_errors;     /* consecutive non-EBUSY bt_le_scan_start() failures */
	uint32_t ebusy_errors;     /* consecutive -EBUSY scan start errors while gate idle */
	int64_t last_report_ms;    /* uptime of the last report (0: none yet) */
	int64_t since_ms;          /* scanning since (uptime) */
	int64_t error_since_ms;    /* PA sync creates failing since (0: not failing) */
	int64_t last_error_ms;     /* uptime of the last PA sync create error */
	int64_t error_logged_ms;
	int64_t logged_ms;         /* last scan=active line */
} scan_h;

static struct k_work_delayable scan_work;
static struct k_work_delayable watchdog_work;
static struct k_work pa_create_work;
static struct k_work big_work;
static struct k_work big_term_work;
static struct k_work retarget_work;

static struct bt_iso_chan_io_qos rx_qos[MAX_BIS];
static struct bt_iso_chan_qos chan_qos[MAX_BIS];
static struct bt_iso_chan chans[MAX_BIS];
static struct bt_iso_chan *chan_ptrs[MAX_BIS];

const char *asst_sync_state_str(enum asst_sync_state s)
{
	static const char *const names[] = {"idle", "scanning", "pa_syncing", "pa_synced",
					    "big_syncing", "streaming"};
	return (unsigned int)s < ARRAY_SIZE(names) ? names[s] : "?";
}

enum asst_sync_state asst_sync_state(void)
{
	enum asst_sync_state s;

	k_mutex_lock(&sync_lock, K_FOREVER);
	s = state;
	k_mutex_unlock(&sync_lock);
	return s;
}

void asst_sync_source(struct asst_source *out)
{
	k_mutex_lock(&sync_lock, K_FOREVER);
	*out = src;
	k_mutex_unlock(&sync_lock);
}

struct bt_le_per_adv_sync *asst_sync_pa(void)
{
	struct bt_le_per_adv_sync *ps = NULL;

	k_mutex_lock(&sync_lock, K_FOREVER);
	if (state >= ASST_PA_SYNCED) {
		ps = pa_sync;
	}
	k_mutex_unlock(&sync_lock);
	return ps;
}

static void set_state_locked(enum asst_sync_state s)
{
	if (s != state) {
		bool from_pa_syncing = (state == ASST_PA_SYNCING);

		state_since = k_uptime_get();
		if (s == ASST_SCANNING && !from_pa_syncing) {
			scan_h.since_ms = state_since;
			scan_h.logged_ms = state_since;
		}
		if (s != ASST_SCANNING && s != ASST_PA_SYNCING) {
			scan_h.error_since_ms = 0;
			scan_h.last_error_ms = 0;
		}
		if (s > ASST_SCANNING) {
			scan_h.stalled = 0;
		}
		if (s != ASST_IDLE) {
			scan_h.start_errors = 0;
			scan_h.ebusy_errors = 0;
		}
	}
	state = s;
	abisa_led_set(0, s == ASST_STREAMING);
}

int64_t asst_sync_pa_synced_at(void)
{
	int64_t t;

	k_mutex_lock(&sync_lock, K_FOREVER);
	t = pa_synced_at;
	k_mutex_unlock(&sync_lock);
	return t;
}

/* ---- scanning ---- */

struct adv_info {
	bool baa;
	uint32_t broadcast_id;
	char name[33];
};

static bool adv_parse(struct bt_data *d, void *user)
{
	struct adv_info *a = user;

	if (d->type == BT_DATA_SVC_DATA16 && d->data_len >= 5 &&
	    sys_get_le16(d->data) == BT_UUID_BROADCAST_AUDIO_VAL) {
		a->baa = true;
		a->broadcast_id = sys_get_le24(d->data + 2);
	} else if (d->type == BT_DATA_BROADCAST_NAME && d->data_len > 0) {
		size_t n = MIN(d->data_len, sizeof(a->name) - 1);

		memcpy(a->name, d->data, n);
		a->name[n] = '\0';
	}
	return true;
}

static bool name_matches_str(const char *name, const char *want)
{
	size_t tl = strlen(want);

	if (tl == 0) {
		return true;
	}
	for (const char *p = name; *p != '\0'; p++) {
		size_t i = 0;

		while (i < tl && p[i] != '\0' &&
		       tolower((unsigned char)p[i]) == tolower((unsigned char)want[i])) {
			i++;
		}
		if (i == tl) {
			return true;
		}
	}
	return false;
}

/* Offload synchronous PA sync create/delete HCI commands out of BT RX onto syswq. */
static void pa_create_work_fn(struct k_work *w)
{
	bt_addr_le_t addr;
	uint8_t sid;
	uint32_t bid;
	char name[33];
	unsigned int nosync_snap;
	uint32_t my_gen;

	ARG_UNUSED(w);
	k_mutex_lock(&sync_lock, K_FOREVER);
	if (state != ASST_PA_SYNCING || !pa_req.valid || pa_sync != NULL ||
	    pa_req.gen != pa_gen) {
		pa_req.valid = false;
		k_mutex_unlock(&sync_lock);
		return;
	}
	bt_addr_le_copy(&addr, &pa_req.addr);
	sid = pa_req.sid;
	bid = pa_req.bid;
	memcpy(name, pa_req.name, sizeof(name));
	nosync_snap = pa_req.nosync;
	my_gen = pa_req.gen;
	pa_req.valid = false;
	pa_creating = true;
	pa_create_gen = my_gen;
	k_mutex_unlock(&sync_lock);

	struct bt_le_per_adv_sync_param p = {
		.sid = sid,
		.options = BT_LE_PER_ADV_SYNC_OPT_NONE, /* every report: repeats feed the frozen check */
		.skip = 0,
		.timeout = CONFIG_ABISA_ASST_PA_TIMEOUT_MS / 10,
	};
	struct bt_le_per_adv_sync *ps_out = NULL;

	bt_addr_le_copy(&p.addr, &addr);
	int err = bt_le_per_adv_sync_create(&p, &ps_out);

	if (err == 0) {
		struct bt_le_per_adv_sync *drop_ps = NULL;
		bool log_creating = false;

		k_mutex_lock(&sync_lock, K_FOREVER);
		pa_creating = false;
		if (pa_terminated_gen == my_gen) {
			/* Early pa_term() already freed this sync inside the BT stack. */
		} else if (pa_gen == my_gen && pa_sync == ps_out) {
			/* Early pa_synced() already adopted ps_out and logged pa=synced. */
		} else if (pa_gen == my_gen && state == ASST_PA_SYNCING) {
			pa_sync = ps_out;
			scan_nosync = 0;
			scan_h.stuck = 0;
			scan_h.error_since_ms = 0;
			scan_h.last_error_ms = 0;
			log_creating = true;
		} else if (pa_sync != ps_out) {
			/* Retargeted or timed out before pa_synced(): delete the unowned sync. */
			drop_ps = ps_out;
		}
		k_mutex_unlock(&sync_lock);
		if (drop_ps != NULL) {
			bt_le_per_adv_sync_delete(drop_ps);
			return;
		}
		if (log_creating) {
			abisa_log('A', "SYNC", "pa=creating bid=%06x name=\"%s\" nosync=%u", bid,
				  name, nosync_snap);
		}
		return;
	}
	/* Every report retries; log a change of error, or once every 5 s. */
	int64_t now = k_uptime_get();
	bool log_err = false;
	uint32_t err_cnt = 0;
	bool check_stale = false;

	k_mutex_lock(&sync_lock, K_FOREVER);
	pa_creating = false;
	if (pa_gen == my_gen && state == ASST_PA_SYNCING) {
		set_state_locked(ASST_SCANNING);
	}
	scan_h.create_errors++;
	err_cnt = scan_h.create_errors;
	if (scan_h.error_since_ms == 0) {
		scan_h.error_since_ms = now;
	}
	scan_h.last_error_ms = now;
	if (err != scan_h.last_error || now - scan_h.error_logged_ms >= 5000) {
		log_err = true;
		scan_h.error_logged_ms = now;
	}
	scan_h.last_error = err;
	check_stale = (err == -EBUSY);
	k_mutex_unlock(&sync_lock);

	if (log_err) {
		abisa_log('A', "SYNC", "pa=create_error err=%d bid=%06x n=%u", err, bid, err_cnt);
	}
	if (check_stale) {
		/* A create still pending in the host that we no longer hold. */
		struct bt_le_per_adv_sync *stale = bt_le_per_adv_sync_lookup_addr(&addr, sid);

		if (stale != NULL) {
			abisa_log('A', "SYNC", "pa=stale_create act=delete");
			bt_le_per_adv_sync_delete(stale);
		}
	}
}

static void scan_recv(const struct bt_le_scan_recv_info *info, struct net_buf_simple *buf)
{
	struct adv_info a = {0};
	struct net_buf_simple_state st;
	char want_name[sizeof(target_name)];
	bool by_id;
	uint32_t want_id;

	k_mutex_lock(&sync_lock, K_FOREVER);
	scan_h.reports++;
	scan_h.last_report_ms = k_uptime_get();
	scan_h.stalled = 0;
	if (state != ASST_SCANNING) {
		k_mutex_unlock(&sync_lock);
		return;
	}
	by_id = target_by_id;
	want_id = target_id;
	memcpy(want_name, target_name, sizeof(want_name));
	k_mutex_unlock(&sync_lock);

	net_buf_simple_save(buf, &st);
	bt_data_parse(buf, adv_parse, &a);
	net_buf_simple_restore(buf, &st);
	if (!a.baa) {
		return;
	}

	k_mutex_lock(&sync_lock, K_FOREVER);
	if (state != ASST_SCANNING) {
		k_mutex_unlock(&sync_lock);
		return;
	}
	scan_h.baa++;
	if (by_id ? (a.broadcast_id != want_id) : !name_matches_str(a.name, want_name)) {
		k_mutex_unlock(&sync_lock);
		return;
	}
	scan_h.target++;
	if (info->interval == 0) {
		scan_nosync++; /* no SyncInfo (yet): periodic advertising not started */
		k_mutex_unlock(&sync_lock);
		return;
	}
	if (pa_sync != NULL || pa_req.valid) {
		k_mutex_unlock(&sync_lock);
		return;
	}
	memset(&src, 0, sizeof(src));
	bt_addr_le_copy(&src.addr, info->addr);
	src.sid = info->sid;
	src.broadcast_id = a.broadcast_id;
	src.pa_interval = info->interval;
	memcpy(src.name, a.name, sizeof(src.name));
	bt_addr_le_copy(&pa_req.addr, info->addr);
	pa_req.sid = info->sid;
	pa_req.interval = info->interval;
	pa_req.bid = a.broadcast_id;
	memcpy(pa_req.name, a.name, sizeof(pa_req.name));
	pa_req.nosync = scan_nosync;
	pa_req.gen = ++pa_gen;
	pa_req.valid = true;
	set_state_locked(ASST_PA_SYNCING);
	k_mutex_unlock(&sync_lock);

	k_work_submit(&pa_create_work);
}

static struct bt_le_scan_cb scan_cb = {
	.recv = scan_recv,
};

/*
 * Continuous passive scan without duplicate filtering. A filtering controller
 * reports an advertising set once per data ID, so if that report can't be
 * used (truncated, say, or without SyncInfo yet) the broadcaster stays hidden
 * until the scan restarts: with filtering, an assistant that was scanning when
 * our broadcaster was reflashed never found it again.
 */
static const struct bt_le_scan_param scan_param = {
	.type = BT_LE_SCAN_TYPE_PASSIVE,
	.options = BT_LE_SCAN_OPT_NONE,
	.interval = BT_GAP_SCAN_FAST_INTERVAL_MIN,
	.window = BT_GAP_SCAN_FAST_WINDOW,
};

/* Active unfiltered scan for "abisa buds scan": requests scan responses while
 * keeping broadcast extended advertising reports unfiltered. */
static const struct bt_le_scan_param buds_scan_param = {
	.type = BT_LE_SCAN_TYPE_ACTIVE,
	.options = BT_LE_SCAN_OPT_NONE,
	.interval = BT_GAP_SCAN_FAST_INTERVAL_MIN,
	.window = BT_GAP_SCAN_FAST_WINDOW,
};

static void scan_work_fn(struct k_work *w)
{
	enum scan_mode want, cur;
	bool want_sync;

	ARG_UNUSED(w);
	k_mutex_lock(&scan_hci_lock, K_FOREVER);
	k_mutex_lock(&sync_lock, K_FOREVER);
	want_sync = (state == ASST_IDLE || state == ASST_SCANNING);
	want = buds_scan_want ? SCAN_ACTIVE : (want_sync ? SCAN_PASSIVE : SCAN_OFF);
	cur = scan_running;
	k_mutex_unlock(&sync_lock);

	if (want == SCAN_OFF) {
		if (cur != SCAN_OFF) {
			bt_le_scan_stop();
			k_mutex_lock(&sync_lock, K_FOREVER);
			scan_running = SCAN_OFF;
			k_mutex_unlock(&sync_lock);
		}
		k_mutex_unlock(&scan_hci_lock);
		return;
	}

	if (cur != SCAN_OFF && cur != want) {
		bt_le_scan_stop();
		k_mutex_lock(&sync_lock, K_FOREVER);
		scan_running = SCAN_OFF;
		k_mutex_unlock(&sync_lock);
		cur = SCAN_OFF;
	}

	const struct bt_le_scan_param *param =
		(want == SCAN_ACTIVE) ? &buds_scan_param : &scan_param;
	int err = bt_le_scan_start(param, NULL);

	if (err == -EALREADY) {
		if (cur == want) {
			err = 0; /* already running with our exact unfiltered parameters */
		} else {
			/* Foreign scan (or unknown mode): stop and restart with our params. */
			bt_le_scan_stop();
			err = bt_le_scan_start(param, NULL);
		}
	}
	if (err != 0) {
		uint32_t errs = 0;
		bool count_err = (err != -EBUSY) || !asst_gate_creating();

		if (count_err) {
			k_mutex_lock(&sync_lock, K_FOREVER);
			if (state == ASST_IDLE || state == ASST_SCANNING) {
				if (err == -EBUSY) {
					scan_h.ebusy_errors++;
					errs = scan_h.ebusy_errors;
				} else {
					scan_h.start_errors++;
					errs = scan_h.start_errors;
				}
			}
			k_mutex_unlock(&sync_lock);
		}
		k_mutex_unlock(&scan_hci_lock);
		abisa_log('A', "SYNC", "scan=error err=%d n=%u", err, errs);
		if (count_err && CONFIG_ABISA_ASST_SCAN_STALL_REBOOT > 0 &&
		    errs >= (uint32_t)CONFIG_ABISA_ASST_SCAN_STALL_REBOOT * 10u) {
			abisa_log('A', "SYNC", "scan=error act=reboot why=start_err err=%d n=%u",
				  err, errs);
			asst_sync_reboot();
			return;
		}
		k_work_reschedule(&scan_work, K_SECONDS(1));
		return;
	}
	k_mutex_lock(&sync_lock, K_FOREVER);
	scan_running = want;
	scan_h.start_errors = 0;
	scan_h.ebusy_errors = 0;
	if (state == ASST_IDLE || state == ASST_SCANNING) {
		set_state_locked(ASST_SCANNING);
	}
	k_mutex_unlock(&sync_lock);
	k_mutex_unlock(&scan_hci_lock);
}

int asst_sync_start(void)
{
	return k_work_reschedule(&scan_work, K_NO_WAIT) < 0 ? -EIO : 0;
}

int asst_sync_buds_scan(bool on)
{
	k_mutex_lock(&sync_lock, K_FOREVER);
	buds_scan_want = on;
	k_mutex_unlock(&sync_lock);
	return k_work_reschedule(&scan_work, K_NO_WAIT) < 0 ? -EIO : 0;
}

void asst_sync_scan_pause(void)
{
	k_mutex_lock(&scan_hci_lock, K_FOREVER);
	bt_le_scan_stop();
	k_mutex_lock(&sync_lock, K_FOREVER);
	scan_running = SCAN_OFF;
	k_mutex_unlock(&sync_lock);
	k_mutex_unlock(&scan_hci_lock);
}

/* The target, as kept in settings ("abisa/asst/target"). */
struct target_setting {
	uint8_t by_id;
	uint8_t pad[3];
	uint32_t id;
	char name[sizeof(target_name)];
};

static void apply_target(const char *name, bool by_id, uint32_t broadcast_id)
{
	k_mutex_lock(&sync_lock, K_FOREVER);
	strncpy(target_name, name != NULL ? name : "", sizeof(target_name) - 1);
	target_name[sizeof(target_name) - 1] = '\0';
	target_by_id = by_id;
	target_id = broadcast_id;
	pa_gen++;
	k_mutex_unlock(&sync_lock);
}

static int target_set(const char *key, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	struct target_setting t;

	if (strcmp(key, "target") != 0 || len != sizeof(t)) {
		return -ENOENT;
	}
	if (read_cb(cb_arg, &t, sizeof(t)) != (ssize_t)sizeof(t)) {
		return -EIO;
	}
	t.name[sizeof(t.name) - 1] = '\0';
	apply_target(t.name, t.by_id != 0, t.id);
	return 0;
}

SETTINGS_STATIC_HANDLER_DEFINE(abisa_asst, "abisa/asst", NULL, target_set, NULL, NULL);

void asst_sync_target_str(char *out, size_t size)
{
	k_mutex_lock(&sync_lock, K_FOREVER);
	if (target_by_id) {
		snprintk(out, size, "id %06x", (unsigned int)target_id);
	} else if (target_name[0] != '\0') {
		snprintk(out, size, "name \"%s\"", target_name);
	} else {
		snprintk(out, size, "any");
	}
	k_mutex_unlock(&sync_lock);
}

static void retarget_work_fn(struct k_work *w)
{
	struct bt_iso_big *b = NULL;
	struct bt_iso_big *b_pend = NULL;
	struct bt_le_per_adv_sync *ps = NULL;
	uint32_t my_epoch;

	ARG_UNUSED(w);
	/* Drop the current sync on the system workqueue and look again. */
	k_mutex_lock(&sync_lock, K_FOREVER);
	b = big;
	big = NULL;
	b_pend = big_to_term;
	big_to_term = NULL;
	big_gen++;
	bis_connected = 0;
	ps = pa_sync;
	pa_sync = NULL;
	pa_gen++;
	pa_req.valid = false;
	scan_h.stalled = 0;
	scan_h.stuck = 0;
	scan_h.start_errors = 0;
	scan_h.ebusy_errors = 0;
	my_epoch = ++sync_epoch;
	set_state_locked(ASST_IDLE);
	k_mutex_unlock(&sync_lock);

	if (b != NULL) {
		bt_iso_big_terminate(b);
	}
	if (b_pend != NULL && b_pend != b) {
		bt_iso_big_terminate(b_pend);
	}
	if (ps != NULL) {
		bt_le_per_adv_sync_delete(ps);
		k_mutex_lock(&notify_lock, K_FOREVER);
		k_mutex_lock(&sync_lock, K_FOREVER);
		bool still = (sync_epoch == my_epoch);

		k_mutex_unlock(&sync_lock);
		if (still) {
			asst_pipe_stream_stop();
			asst_gate_source(false);
		}
		k_mutex_unlock(&notify_lock);
	}
	asst_sync_start();
}

void asst_sync_set_target(const char *name, bool by_id, uint32_t broadcast_id)
{
	apply_target(name, by_id, broadcast_id);
	if (IS_ENABLED(CONFIG_SETTINGS)) {
		struct target_setting t = {.by_id = by_id, .id = broadcast_id};

		k_mutex_lock(&sync_lock, K_FOREVER);
		memcpy(t.name, target_name, sizeof(t.name));
		k_mutex_unlock(&sync_lock);
		if (settings_save_one("abisa/asst/target", &t, sizeof(t)) != 0) {
			abisa_log('A', "SYNC", "target=save_error");
		}
	}
	k_work_submit(&retarget_work);
}

void asst_sync_target_default(void)
{
	if (IS_ENABLED(CONFIG_SETTINGS)) {
		settings_delete("abisa/asst/target");
	}
	apply_target(CONFIG_ABISA_ASST_TARGET_NAME, false, 0);
	k_work_submit(&retarget_work);
}

/* Test: stop the scan behind the state machine's back, as a stalled controller would. */
int asst_sync_scan_stall_test(void)
{
	bool scanning;

	k_mutex_lock(&sync_lock, K_FOREVER);
	scanning = (state == ASST_SCANNING);
	k_mutex_unlock(&sync_lock);
	if (!scanning) {
		return -EAGAIN;
	}
	return bt_le_scan_stop();
}

void asst_sync_scan_status(void (*print)(void *ctx, const char *fmt, ...), void *ctx)
{
	char t[48];
	uint32_t reports, baa, target, create_errors, restarts;
	int last_error;
	int64_t last_report_ms;

	asst_sync_target_str(t, sizeof(t));
	k_mutex_lock(&sync_lock, K_FOREVER);
	reports = scan_h.reports;
	baa = scan_h.baa;
	target = scan_h.target;
	create_errors = scan_h.create_errors;
	restarts = scan_h.restarts;
	last_error = scan_h.last_error;
	last_report_ms = scan_h.last_report_ms;
	k_mutex_unlock(&sync_lock);

	int64_t ago = last_report_ms != 0 ? k_uptime_get() - last_report_ms : -1;

	print(ctx, "scan: target %s, last report %lldms ago, watchdog restarts %u", t, ago,
	      restarts);
	print(ctx, "scan reports: %u (announcements %u, target %u), PA sync create errors %u (last %d)",
	      reports, baa, target, create_errors, last_error);
}

/* ---- PA sync ---- */

static bool base_parse(struct bt_data *d, void *user)
{
	uint32_t *out_idx = user;

	if (d->type != BT_DATA_SVC_DATA16 || d->data_len < 2 ||
	    sys_get_le16(d->data) != BT_UUID_BASIC_AUDIO_VAL) {
		return true;
	}
	const struct bt_bap_base *base = bt_bap_base_get_base_from_ad(d);
	uint32_t idx = 0;

	if (base != NULL && bt_bap_base_get_bis_indexes(base, &idx) == 0) {
		*out_idx = idx;
	}
	return false;
}

static void pa_synced(struct bt_le_per_adv_sync *sync, struct bt_le_per_adv_sync_synced_info *info)
{
	uint32_t bid;

	k_mutex_lock(&sync_lock, K_FOREVER);
	if (sync != pa_sync) {
		if (pa_sync == NULL && state == ASST_PA_SYNCING && pa_creating &&
		    pa_gen == pa_create_gen && info->addr != NULL &&
		    bt_addr_le_eq(info->addr, &src.addr) && info->sid == src.sid) {
			pa_sync = sync;
			scan_nosync = 0;
			scan_h.stuck = 0;
			scan_h.error_since_ms = 0;
			scan_h.last_error_ms = 0;
		} else {
			k_mutex_unlock(&sync_lock);
			return;
		}
	}
	pa_synced_at = k_uptime_get();
	src.pa_interval = info->interval;
	bid = src.broadcast_id;
	set_state_locked(ASST_PA_SYNCED);
	abisa_paw_resync(&paw);
	paw_last_us = 0;
	k_mutex_unlock(&sync_lock);

	/* Offload bt_le_scan_stop() out of BT RX and preserve an active buds scan. */
	k_work_reschedule(&scan_work, K_NO_WAIT);
	abisa_log('A', "SYNC", "pa=synced bid=%06x interval_ms=%u", bid,
		 (unsigned int)(info->interval * 5 / 4));
}

static void pa_term(struct bt_le_per_adv_sync *sync, const struct bt_le_per_adv_sync_term_info *info)
{
	struct bt_iso_big *b = NULL;
	uint32_t my_epoch;

	k_mutex_lock(&sync_lock, K_FOREVER);
	if (sync != pa_sync) {
		if (pa_sync == NULL && state == ASST_PA_SYNCING && pa_creating &&
		    pa_gen == pa_create_gen && info->addr != NULL &&
		    bt_addr_le_eq(info->addr, &src.addr) && info->sid == src.sid) {
			pa_terminated_gen = pa_gen;
		} else {
			k_mutex_unlock(&sync_lock);
			return;
		}
	} else if (pa_creating && pa_gen == pa_create_gen) {
		/* Early pa_synced() adopted sync, then pa_term() fired before create returned. */
		pa_terminated_gen = pa_gen;
	}
	pa_sync = NULL;
	pa_gen++;
	pa_req.valid = false;
	b = big;
	big = NULL;
	if (b != NULL) {
		big_to_term = b;
	}
	big_gen++;
	bis_connected = 0;
	my_epoch = ++sync_epoch;
	set_state_locked(ASST_IDLE);
	k_mutex_unlock(&sync_lock);

	abisa_log('A', "SYNC", "pa=lost reason=0x%02x", info->reason);
	if (b != NULL) {
		/* Offload synchronous HCI BIG terminate out of the BT RX callback. */
		k_work_submit(&big_term_work);
	}
	k_mutex_lock(&notify_lock, K_FOREVER);
	k_mutex_lock(&sync_lock, K_FOREVER);
	bool still = (sync_epoch == my_epoch);

	k_mutex_unlock(&sync_lock);
	if (still) {
		asst_pipe_stream_stop();
		asst_gate_source(false);
	}
	k_mutex_unlock(&notify_lock);
	k_work_reschedule(&scan_work, K_MSEC(100));
}

static void pa_recv(struct bt_le_per_adv_sync *sync, const struct bt_le_per_adv_sync_recv_info *info,
		    struct net_buf_simple *buf)
{
	struct abisa_paw_finding found[3];
	int64_t now_us = (int64_t)k_ticks_to_us_floor64(k_uptime_ticks());
	int64_t gap_us = 0;
	uint32_t miss = 0;
	size_t n_found;
	bool need_base, streaming;

	k_mutex_lock(&sync_lock, K_FOREVER);
	if (sync != pa_sync) {
		k_mutex_unlock(&sync_lock);
		return;
	}
	need_base = (src.bis_indexes == 0);
	streaming = (state == ASST_STREAMING);
	n_found = abisa_paw_report(&paw, buf->data, buf->len, found, ARRAY_SIZE(found));
	if (info->rssi != BT_GAP_RSSI_INVALID) {
		if (paw_rssi.n == 0u || info->rssi < paw_rssi.min) {
			paw_rssi.min = info->rssi;
		}
		if (paw_rssi.n == 0u || info->rssi > paw_rssi.max) {
			paw_rssi.max = info->rssi;
		}
		paw_rssi.sum += info->rssi;
		paw_rssi.n++;
	}
	/* More than 1.5 PA intervals since the last report: PA events missed. */
	if (paw_last_us != 0 && src.pa_interval != 0u) {
		int64_t iv_us = (int64_t)src.pa_interval * 1250;

		gap_us = now_us - paw_last_us;
		if (gap_us > iv_us * 3 / 2) {
			miss = (uint32_t)((gap_us + iv_us / 2) / iv_us) - 1u;
			paw_missed += miss;
			paw_missed_all += miss;
		}
	}
	paw_last_us = now_us;
	k_mutex_unlock(&sync_lock);

	if (miss != 0u) {
		abisa_log('A', "PAW", "kind=gap ms=%u.%u miss=%u c=%d rssi=%d",
			 (unsigned int)(gap_us / 1000), (unsigned int)(gap_us % 1000 / 100),
			 (unsigned int)miss, abisa_paw_payload_counter(buf->data, buf->len),
			 info->rssi);
	}
	for (size_t i = 0; i < n_found; i++) {
		char line[ABISA_PAW_LINE_MAX];

		abisa_paw_format(line, sizeof(line), &found[i]);
		abisa_log('A', "PAW", "%s rssi=%d", line, info->rssi);
	}
	if (need_base) {
		struct net_buf_simple_state st;
		uint32_t idx = 0;

		net_buf_simple_save(buf, &st);
		bt_data_parse(buf, base_parse, &idx);
		net_buf_simple_restore(buf, &st);
		if (idx != 0) {
			k_mutex_lock(&sync_lock, K_FOREVER);
			if (sync == pa_sync && src.bis_indexes == 0) {
				src.bis_indexes = idx;
				src.base_bis_count = (uint8_t)POPCOUNT(idx);
			}
			k_mutex_unlock(&sync_lock);
		}
	}
	if (streaming) {
		asst_pipe_pa(buf->data, buf->len);
	}
}

static void pa_biginfo(struct bt_le_per_adv_sync *sync, const struct bt_iso_biginfo *biginfo)
{
	struct abisa_paw_biginfo bi = {
		.num_bis = biginfo->num_bis,
		.nse = biginfo->sub_evt_count,
		.iso_interval = biginfo->iso_interval,
		.bn = biginfo->burst_number,
		.pto = biginfo->offset,
		.irc = biginfo->rep_count,
		.max_pdu = biginfo->max_pdu,
		.sdu_interval = biginfo->sdu_interval,
		.max_sdu = biginfo->max_sdu,
		.phy = biginfo->phy,
		.framing = biginfo->framing,
		.encryption = biginfo->encryption ? 1u : 0u,
	};
	struct abisa_paw_biginfo ref;
	uint32_t changed, n = 0;
	bool ready, use;

	k_mutex_lock(&sync_lock, K_FOREVER);
	if (sync != pa_sync) {
		k_mutex_unlock(&sync_lock);
		return;
	}
	changed = abisa_paw_biginfo(&paw, &bi, &ref, &n);
	ready = state == ASST_PA_SYNCED && src.bis_indexes != 0;
	use = ready && !biginfo->encryption;
	if (use) {
		src.sdu_interval_us = biginfo->sdu_interval;
		big_gen++;
		set_state_locked(ASST_BIG_SYNCING);
	}
	k_mutex_unlock(&sync_lock);

	if (changed != 0u) {
		char line[ABISA_PAW_LINE_MAX];

		abisa_paw_format_biginfo(line, sizeof(line), changed, &ref, &bi, n);
		abisa_log('A', "PAW", "%s", line);
	}
	if (use) {
		k_work_submit(&big_work);
	} else if (ready) {
		abisa_log('A', "SYNC", "big=encrypted unsupported");
	}
}

static struct bt_le_per_adv_sync_cb pa_cb = {
	.synced = pa_synced,
	.term = pa_term,
	.recv = pa_recv,
	.biginfo = pa_biginfo,
};

/* ---- BIG sync ---- */

static void iso_recv(struct bt_iso_chan *chan, const struct bt_iso_recv_info *info,
		     struct net_buf *buf)
{
	int bis = (int)(chan - chans);

	if (bis >= 0 && bis < MAX_BIS) {
		asst_pipe_sdu((uint8_t)bis, info, buf->data, buf->len);
		if (IS_ENABLED(CONFIG_ABISA_ASST_USB_AUDIO)) {
			asst_audio_sdu((uint8_t)bis, info, buf->data, buf->len);
		}
	}
}

static void iso_connected(struct bt_iso_chan *chan)
{
	struct abisa_stream s;
	uint8_t synced_bis;
	uint32_t synced_mask;
	uint32_t my_epoch;
	int64_t after_pa_ms;
	bool still;

	ARG_UNUSED(chan);
	k_mutex_lock(&sync_lock, K_FOREVER);
	if (bis_gen != big_gen || state != ASST_BIG_SYNCING || src.synced_bis == 0 ||
	    ++bis_connected < src.synced_bis) {
		k_mutex_unlock(&sync_lock);
		return;
	}
	s = (struct abisa_stream){
		.broadcast_id = src.broadcast_id,
		.num_bis = src.synced_bis,
		.base_bis_count = src.base_bis_count,
		.sdu_interval_us = src.sdu_interval_us ? src.sdu_interval_us : 10000,
		.pa_interval_us = (uint32_t)src.pa_interval * 1250u,
	};
	synced_bis = src.synced_bis;
	synced_mask = src.synced_mask;
	after_pa_ms = k_uptime_get() - pa_synced_at;
	my_epoch = ++sync_epoch;
	set_state_locked(ASST_STREAMING);
	k_mutex_unlock(&sync_lock);

	k_mutex_lock(&notify_lock, K_FOREVER);
	k_mutex_lock(&sync_lock, K_FOREVER);
	still = (sync_epoch == my_epoch);
	k_mutex_unlock(&sync_lock);
	if (still) {
		asst_pipe_stream_start(&s);
		asst_gate_source(true);
	}
	k_mutex_unlock(&notify_lock);
	if (still) {
		abisa_log('A', "SYNC", "big=synced bis=%u mask=%x after_pa_ms=%lld", synced_bis,
			  synced_mask, after_pa_ms);
	}
}

static void iso_disconnected(struct bt_iso_chan *chan, uint8_t reason)
{
	bool lost = false;
	uint32_t my_epoch = 0;

	ARG_UNUSED(chan);
	k_mutex_lock(&sync_lock, K_FOREVER);
	/* Ignore the disconnect callbacks that bt_iso_big_terminate() makes synchronously
	 * (BT_HCI_ERR_LOCALHOST_TERM_CONN, 0x16) for an already-superseded BIG. */
	if (bis_gen != big_gen) {
		k_mutex_unlock(&sync_lock);
		return;
	}
	if (bis_connected > 0) {
		bis_connected--;
	}
	if (bis_connected == 0 &&
	    (big != NULL || state == ASST_BIG_SYNCING || state == ASST_STREAMING)) {
		big = NULL;
		lost = true;
		my_epoch = ++sync_epoch;
		if (pa_sync != NULL) {
			set_state_locked(ASST_PA_SYNCED); /* re-sync from the next BIGInfo */
		}
	}
	k_mutex_unlock(&sync_lock);

	if (lost) {
		abisa_log('A', "SYNC", "big=lost reason=0x%02x", reason);
		/* Finalize what can be; the next BIG sync starts a new timeline. */
		k_mutex_lock(&notify_lock, K_FOREVER);
		k_mutex_lock(&sync_lock, K_FOREVER);
		bool still = (sync_epoch == my_epoch);

		k_mutex_unlock(&sync_lock);
		if (still) {
			asst_pipe_stream_stop();
		}
		k_mutex_unlock(&notify_lock);
	}
}

static struct bt_iso_chan_ops iso_ops = {
	.recv = iso_recv,
	.connected = iso_connected,
	.disconnected = iso_disconnected,
};

static void big_term_work_fn(struct k_work *w)
{
	struct bt_iso_big *b;

	ARG_UNUSED(w);
	k_mutex_lock(&sync_lock, K_FOREVER);
	b = big_to_term;
	big_to_term = NULL;
	if (b != NULL) {
		big_terminating = true;
	}
	k_mutex_unlock(&sync_lock);
	if (b != NULL) {
		bt_iso_big_terminate(b);
		k_mutex_lock(&sync_lock, K_FOREVER);
		big_terminating = false;
		k_mutex_unlock(&sync_lock);
	}
}

static void big_work_fn(struct k_work *w)
{
	struct bt_le_per_adv_sync *ps = NULL;
	struct bt_iso_big *big_out = NULL;
	struct bt_iso_big *drop_big = NULL;
	struct bt_iso_big *old_big = NULL;
	uint32_t bis_idx = 0;
	uint32_t mask = 0;
	uint32_t gen = 0;
	uint8_t n = 0;

	ARG_UNUSED(w);
	/* Drain any pending BIG teardown first so static chans[] is never reused while linked. */
	k_mutex_lock(&sync_lock, K_FOREVER);
	if (big_to_term != NULL) {
		old_big = big_to_term;
		big_to_term = NULL;
		big_terminating = true;
	}
	k_mutex_unlock(&sync_lock);
	if (old_big != NULL) {
		bt_iso_big_terminate(old_big);
		k_mutex_lock(&sync_lock, K_FOREVER);
		big_terminating = false;
		k_mutex_unlock(&sync_lock);
	}

	k_mutex_lock(&sync_lock, K_FOREVER);
	if (big_terminating || state != ASST_BIG_SYNCING || pa_sync == NULL || big != NULL) {
		k_mutex_unlock(&sync_lock);
		return;
	}
	ps = pa_sync;
	gen = big_gen;
	bis_gen = gen;
	bis_idx = src.bis_indexes;
	/* The first BISes in the BASE, in BIS order, up to what we verify. */
	for (int i = 0; i < 31 && n < MAX_BIS; i++) {
		if (bis_idx & BIT(i)) {
			mask |= BIT(i);
			n++;
		}
	}
	if (n == 0) {
		set_state_locked(ASST_PA_SYNCED);
		k_mutex_unlock(&sync_lock);
		abisa_log('A', "SYNC", "big=error err=%d", -EINVAL);
		return;
	}
	src.synced_bis = n;
	src.synced_mask = mask;
	bis_connected = 0;
	k_mutex_unlock(&sync_lock);

	struct bt_iso_big_sync_param p = {
		.bis_channels = chan_ptrs,
		.num_bis = n,
		.bis_bitfield = mask,
		.mse = BT_ISO_SYNC_MSE_ANY,
		.sync_timeout = CONFIG_ABISA_ASST_BIG_TIMEOUT_MS / 10,
		.encryption = false,
	};
	int err = bt_iso_big_sync(ps, &p, &big_out);

	if (err != 0) {
		abisa_log('A', "SYNC", "big=error err=%d", err);
		k_mutex_lock(&sync_lock, K_FOREVER);
		if (big_gen == gen) {
			big = NULL;
			if (state == ASST_BIG_SYNCING) {
				set_state_locked(pa_sync != NULL ? ASST_PA_SYNCED : ASST_IDLE);
			}
		}
		k_mutex_unlock(&sync_lock);
		return;
	}
	k_mutex_lock(&sync_lock, K_FOREVER);
	if (big_gen == gen && (state == ASST_BIG_SYNCING || state == ASST_STREAMING) &&
	    pa_sync == ps) {
		big = big_out;
	} else {
		drop_big = big_out;
	}
	k_mutex_unlock(&sync_lock);
	if (drop_big != NULL) {
		bt_iso_big_terminate(drop_big);
	}
}

/*
 * Check whether the controller accepts an HCI Read Local Version Information
 * command (HCI opcode 0x1001) without an HCI error status. (If the controller
 * stops answering altogether, Zephyr's HCI core triggers BT_ASSERT_MSG ->
 * k_oops() after 10 s; CONFIG_RESET_ON_FATAL_ERROR=y resets the chip.)
 */
static bool controller_alive(void)
{
	struct net_buf *rsp = NULL;
	int err = bt_hci_cmd_send_sync(BT_HCI_OP_READ_LOCAL_VERSION_INFO, NULL, &rsp);

	if (rsp != NULL) {
		net_buf_unref(rsp);
	}
	return err == 0;
}

__weak void asst_sync_reboot(void)
{
	/* Flush deferred log lines to UART/RTT and let a host RTT bridge drain them. */
	LOG_PANIC();
	k_sleep(K_MSEC(500));
	sys_reboot(SYS_REBOOT_COLD);
}

static bool restart_scan(uint32_t *out_restarts)
{
	bool won = false;

	k_mutex_lock(&scan_hci_lock, K_FOREVER);
	k_mutex_lock(&sync_lock, K_FOREVER);
	if (state == ASST_SCANNING) {
		scan_h.restarts++;
		if (out_restarts != NULL) {
			*out_restarts = scan_h.restarts;
		}
		set_state_locked(ASST_IDLE);
		won = true;
	}
	k_mutex_unlock(&sync_lock);
	if (!won) {
		k_mutex_unlock(&scan_hci_lock);
		return false;
	}
	bt_le_scan_stop();
	k_mutex_lock(&sync_lock, K_FOREVER);
	scan_running = SCAN_OFF;
	k_mutex_unlock(&sync_lock);
	k_mutex_unlock(&scan_hci_lock);
	k_work_reschedule(&scan_work, K_MSEC(50));
	return true;
}

/*
 * While scanning: a scan that sees nothing at all (one boot after a USB
 * reconnect scanned for minutes without finding even a broadcaster next to
 * it; a reset cured it), and a target in view whose PA sync can't be created.
 */
static void scan_watchdog(int64_t now)
{
	int64_t quiet, err_age, log_age;
	uint32_t reports, baa, target, nosync, errors, restarts, stuck;
	int last_err;
	bool log_active = false;

	k_mutex_lock(&sync_lock, K_FOREVER);
	if (state != ASST_SCANNING) {
		k_mutex_unlock(&sync_lock);
		return;
	}
	quiet = now - MAX(scan_h.last_report_ms, scan_h.since_ms);
	log_age = now - scan_h.logged_ms;
	if (log_age >= 10000) {
		scan_h.logged_ms = now;
		log_active = true;
	}
	reports = scan_h.reports;
	baa = scan_h.baa;
	target = scan_h.target;
	nosync = scan_nosync;
	errors = scan_h.create_errors;
	restarts = scan_h.restarts;
	err_age = scan_h.error_since_ms != 0 ? now - scan_h.error_since_ms : -1;
	last_err = scan_h.last_error;
	stuck = scan_h.stuck;
	k_mutex_unlock(&sync_lock);

	if (log_active) {
		abisa_log('A', "SYNC", "scan=active reports=%u baa=%u target=%u nosync=%u errors=%u",
			 reports, baa, target, nosync, errors);
	}
	if (quiet >= CONFIG_ABISA_ASST_SCAN_STALL_MS) {
		uint32_t stalled = 0;
		bool still_stalled = false;

		k_mutex_lock(&sync_lock, K_FOREVER);
		if (state == ASST_SCANNING) {
			quiet = now - MAX(scan_h.last_report_ms, scan_h.since_ms);
			if (quiet >= CONFIG_ABISA_ASST_SCAN_STALL_MS) {
				scan_h.stalled++;
				stalled = scan_h.stalled;
				still_stalled = true;
			}
		}
		k_mutex_unlock(&sync_lock);
		if (!still_stalled) {
			return;
		}
		if (CONFIG_ABISA_ASST_SCAN_STALL_REBOOT > 0 &&
		    stalled >= (uint32_t)CONFIG_ABISA_ASST_SCAN_STALL_REBOOT) {
			const char *why = controller_alive() ? "no_reports" : "controller";

			abisa_log('A', "SYNC",
				  "scan=stalled act=reboot why=%s n=%u quiet_ms=%lld", why,
				  stalled, quiet);
			asst_sync_reboot();
			return;
		}
		if (!restart_scan(&restarts)) {
			return;
		}
		abisa_log('A', "SYNC", "scan=stalled quiet_ms=%lld act=restart n=%u consec=%u",
			  quiet, restarts, stalled);
		if (!controller_alive()) {
			abisa_log('A', "SYNC", "scan=stalled act=reboot why=controller");
			asst_sync_reboot();
		}
		return;
	}
	if (err_age >= CONFIG_ABISA_ASST_SCAN_STALL_MS) {
		bool still_stuck = false;

		k_mutex_lock(&sync_lock, K_FOREVER);
		if (state == ASST_SCANNING && scan_h.error_since_ms != 0) {
			if (now - scan_h.last_error_ms >= CONFIG_ABISA_ASST_SCAN_STALL_MS / 2) {
				scan_h.error_since_ms = 0;
				scan_h.last_error_ms = 0;
				scan_h.stuck = 0;
			} else if (now - scan_h.error_since_ms >= CONFIG_ABISA_ASST_SCAN_STALL_MS) {
				scan_h.stuck++;
				stuck = scan_h.stuck;
				last_err = scan_h.last_error;
				still_stuck = true;
			}
		}
		k_mutex_unlock(&sync_lock);
		if (!still_stuck) {
			return;
		}
		if (stuck >= 3) {
			abisa_log('A', "SYNC", "pa=create_stuck err=%d act=reboot n=%u", last_err,
				  stuck);
			asst_sync_reboot();
			return;
		}
		if (restart_scan(NULL)) {
			abisa_log('A', "SYNC", "pa=create_stuck err=%d act=restart n=%u", last_err,
				  stuck);
		}
	}
}

/* " rssi=<min>/<mean>/<max>" of the PA reports in the window, or " rssi=-", then
 * " miss=<window>/<total>" PA events missed; under sync_lock. */
static void paw_rssi_str(char *out, size_t size)
{
	int n;

	if (paw_rssi.n == 0u) {
		n = snprintk(out, size, " rssi=-");
	} else {
		n = snprintk(out, size, " rssi=%d/%d/%d", paw_rssi.min,
			     (int)(paw_rssi.sum / (int32_t)paw_rssi.n), paw_rssi.max);
	}
	if (n > 0 && (size_t)n < size) {
		snprintk(out + n, size - (size_t)n, " miss=%u/%u", paw_missed, paw_missed_all);
	}
}

/* The PA watch's counts: a PAW stat line every PAW_STAT_MS while PA synced. */
static void paw_tick(int64_t now)
{
	char line[ABISA_PAW_LINE_MAX];
	char rssi[48];
	bool emit = false;

	k_mutex_lock(&sync_lock, K_FOREVER);
	if (pa_sync != NULL && state >= ASST_PA_SYNCED && now - paw_stat_ms >= PAW_STAT_MS) {
		paw_stat_ms = now;
		abisa_paw_format_stat(line, sizeof(line), &paw.st);
		paw_rssi_str(rssi, sizeof(rssi));
		memset(&paw_rssi, 0, sizeof(paw_rssi));
		paw_missed = 0;
		emit = true;
	}
	k_mutex_unlock(&sync_lock);
	if (emit) {
		abisa_log('A', "PAW", "%s%s", line, rssi);
	}
}

void asst_sync_paw_status(void (*print)(void *ctx, const char *fmt, ...), void *ctx)
{
	char line[ABISA_PAW_LINE_MAX];
	char rssi[48];

	k_mutex_lock(&sync_lock, K_FOREVER);
	abisa_paw_format_stat(line, sizeof(line), &paw.st);
	paw_rssi_str(rssi, sizeof(rssi));
	k_mutex_unlock(&sync_lock);
	print(ctx, "pa watch: %s%s (rssi and the first miss count: this minute)", line, rssi);
}

void asst_sync_paw_clear(void)
{
	k_mutex_lock(&sync_lock, K_FOREVER);
	abisa_paw_clear_stats(&paw);
	paw_missed = 0;
	paw_missed_all = 0;
	k_mutex_unlock(&sync_lock);
}

/*
 * Safety net for states that only end on a controller event: a PA sync that
 * is never established (the broadcaster went away while we were syncing) or
 * a BIG sync that never reports. The controller should end both itself.
 */
static void watchdog_fn(struct k_work *w)
{
	int64_t now = k_uptime_get();
	int64_t age;
	enum asst_sync_state cur;
	struct bt_le_per_adv_sync *ps_drop = NULL;
	struct bt_iso_big *big_drop = NULL;
	bool need_rescan = false;

	ARG_UNUSED(w);
	paw_tick(now);
	k_mutex_lock(&sync_lock, K_FOREVER);
	cur = state;
	age = now - state_since;
	k_mutex_unlock(&sync_lock);

	if (cur == ASST_SCANNING) {
		scan_watchdog(now);
	}

	k_mutex_lock(&sync_lock, K_FOREVER);
	age = now - state_since;
	if (state == ASST_PA_SYNCING && age > CONFIG_ABISA_ASST_PA_TIMEOUT_MS + 2000) {
		ps_drop = pa_sync;
		pa_sync = NULL;
		pa_gen++;
		pa_req.valid = false;
		set_state_locked(ASST_IDLE);
		need_rescan = true;
		k_mutex_unlock(&sync_lock);
		abisa_log('A', "SYNC", "pa=create_timeout age_ms=%lld", age);
		if (ps_drop != NULL) {
			bt_le_per_adv_sync_delete(ps_drop);
		}
		k_work_reschedule(&scan_work, K_NO_WAIT);
	} else if (state == ASST_BIG_SYNCING && age > CONFIG_ABISA_ASST_BIG_TIMEOUT_MS + 2000) {
		/* Keep ASST_BIG_SYNCING until bt_iso_big_terminate() finishes so pa_biginfo()
		 * cannot reuse static chans[] while linked into big_drop, and bump big_gen so
		 * its synchronous disconnect callback (BT_HCI_ERR_LOCALHOST_TERM_CONN, 0x16)
		 * is ignored. */
		big_drop = big;
		big = NULL;
		big_gen++;
		if (big_drop != NULL) {
			big_terminating = true;
		}
		k_mutex_unlock(&sync_lock);
		abisa_log('A', "SYNC", "big=create_timeout age_ms=%lld", age);
		if (big_drop != NULL) {
			bt_iso_big_terminate(big_drop);
		}
		k_mutex_lock(&sync_lock, K_FOREVER);
		big_terminating = false;
		if (state == ASST_BIG_SYNCING) {
			bis_connected = 0;
			need_rescan = (pa_sync == NULL);
			set_state_locked(pa_sync != NULL ? ASST_PA_SYNCED : ASST_IDLE);
		}
		k_mutex_unlock(&sync_lock);
		if (need_rescan) {
			k_work_reschedule(&scan_work, K_NO_WAIT);
		}
	} else {
		k_mutex_unlock(&sync_lock);
	}
	k_work_reschedule(&watchdog_work, K_SECONDS(1));
}

int asst_sync_init(void)
{
	static bool works_inited;

	if (works_inited) {
		struct k_work_sync ws;

		k_work_cancel_delayable_sync(&scan_work, &ws);
		k_work_cancel_delayable_sync(&watchdog_work, &ws);
		k_work_cancel_sync(&pa_create_work, &ws);
		k_work_cancel_sync(&big_work, &ws);
		k_work_cancel_sync(&big_term_work, &ws);
		k_work_cancel_sync(&retarget_work, &ws);
	}
	k_mutex_lock(&sync_lock, K_FOREVER);
	state = ASST_IDLE;
	memset(&src, 0, sizeof(src));
	memset(&scan_h, 0, sizeof(scan_h));
	memset(&pa_req, 0, sizeof(pa_req));
	pa_sync = NULL;
	pa_gen = 0;
	pa_create_gen = 0;
	pa_terminated_gen = 0;
	pa_creating = false;
	big = NULL;
	big_to_term = NULL;
	big_terminating = false;
	big_gen = 0;
	bis_gen = 0;
	sync_epoch = 0;
	scan_running = SCAN_OFF;
	buds_scan_want = false;
	bis_connected = 0;
	scan_nosync = 0;
	abisa_paw_init(&paw);
	paw_stat_ms = 0;
	memset(&paw_rssi, 0, sizeof(paw_rssi));
	paw_last_us = 0;
	paw_missed = 0;
	paw_missed_all = 0;
	for (int i = 0; i < MAX_BIS; i++) {
		chan_qos[i].rx = &rx_qos[i];
		chans[i].ops = &iso_ops;
		chans[i].qos = &chan_qos[i];
		chan_ptrs[i] = &chans[i];
	}
	k_mutex_unlock(&sync_lock);
	if (!works_inited) {
		k_work_init_delayable(&scan_work, scan_work_fn);
		k_work_init_delayable(&watchdog_work, watchdog_fn);
		k_work_init(&pa_create_work, pa_create_work_fn);
		k_work_init(&big_work, big_work_fn);
		k_work_init(&big_term_work, big_term_work_fn);
		k_work_init(&retarget_work, retarget_work_fn);
		bt_le_scan_cb_register(&scan_cb);
		bt_le_per_adv_sync_cb_register(&pa_cb);
		works_inited = true;
	}
	k_work_reschedule(&watchdog_work, K_SECONDS(1));
	return 0;
}
