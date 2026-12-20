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
 * The BASS earbud gate: the BAP Broadcast Assistant (BASS client) side.
 * The decisions are in logic/src/abisa_gate.c; this file connects and bonds
 * the buds, discovers BASS, and turns the gate's operations into Add Source,
 * Modify Source and PAST, feeding receive states and completions back.
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/bluetooth/audio/audio.h>
#include <zephyr/bluetooth/audio/bap.h>
#include <zephyr/sys/byteorder.h>

#include "abisa/abisa_gate.h"
#include "abisa_common.h"
#include "asst.h"

#if defined(CONFIG_ABISA_ASST_GATE)

#define MAX_BUDS                ABISA_GATE_MAX_BUDS
#define MAX_CLOSING             (2 * MAX_BUDS)
#define MAX_SEEN                8
#define BUD_CREATE_TIMEOUT_10MS 200u    /* 2.0 s connection-initiation bound */
#define BUD_CREATE_WATCHDOG_US  2500000 /* cancel pending create if controller stalls */
#define BUD_RECONNECT_US        3000000
#define BUD_RECONNECT_SCAN_US   20000000 /* back off reconnect while assistant scans */
#define READ_RETRY_MS           50       /* the assistant is busy: try the read again */
#define READ_GAP_MS             100      /* between reads of a bud's receive states */
#define DISC_RETRY_MAX          5u       /* bound transient bt_conn_disconnect() retries */

/*
 * Connection interval to the buds, x 1.25ms: 51.25ms. The BIG and the PA
 * run on the broadcaster's clock, so their phase against this connection
 * drifts. At 50ms, a multiple of the 10ms ISO interval, a phase that put the
 * connection events on the BIG's events (which the controller schedules
 * first) could hold for tens of seconds; meanwhile security took 24-31 s, BIS
 * losses rose as the link escalated, and the link timed out (0x08). 41 shares
 * no factor with the ISO intervals (8 or 6) or the PA interval (80), so each
 * event moves 1.25ms against the BIG and collisions never last.
 */
#define BUD_CONN_INTERVAL       41

struct bud {
	struct bt_conn *conn;    /* owns +1 bt_conn_ref() whenever non-NULL */
	bt_addr_le_t addr;
	bool used;
	bool creating;
	uint32_t create_gen;     /* slot generation: detects forget/re-pair mid-create */
	int64_t create_start_us;
	uint8_t watchdog_retries;
	struct k_work sec_work;  /* calls bt_conn_set_security() outside BT RX */
	struct bt_conn *sec_conn; /* owns +1 bt_conn_ref() while sec_work is pending */
	struct k_work past_work; /* sends PAST for past_src, then reports it to the gate */
	struct bt_conn *past_conn; /* pointer identity check only (no ref held) */
	uint8_t past_src;
	uint32_t past_gen;
	struct k_work op_work;   /* sends Add Source / Modify Source outside gate_lock */
	enum abisa_gate_op pending_op;
	struct bt_conn *pending_conn; /* pointer identity check only (no ref held) */
	uint32_t pending_gen;
	uint32_t op_gen;         /* bumped on each op, disconnect, and forget */
	struct asst_source op_src;
	uint8_t op_src_id;
	uint32_t op_bis_mask;
	/*
	 * Receive states to read: the BAP Broadcast Assistant reads them during
	 * discovery but reports none, so the gate reads them again after it (and
	 * whenever an Add Source is refused locally as a duplicate) to learn the
	 * sources a bud already holds.
	 */
	uint8_t n_states;
	uint8_t read_next;
	struct k_work_delayable read_work;
};

struct closing_slot {
	struct bt_conn *conn; /* owns +1 bt_conn_ref() whenever non-NULL */
	uint8_t retries;
	bool need_disc;
};

static struct abisa_gate gate;
static struct bud buds[MAX_BUDS];
static struct closing_slot closing[MAX_CLOSING];
static struct bt_conn *disc_req[MAX_CLOSING]; /* offloaded disconnects from BT RX (+1 ref each) */
static struct k_work disc_work;
static bool create_calling; /* true only while bt_conn_le_create() is executing */
static uint32_t create_gen_seq;
static atomic_t creating_flag;
static uint8_t next_connect_bud;
static int64_t next_connect_us;
static K_MUTEX_DEFINE(gate_lock);
static bool buds_scanning;
static bt_addr_le_t seen[MAX_SEEN];
static uint8_t n_seen;
static struct k_work_delayable scan_stop_work;

static int64_t gate_now(void)
{
	return k_ticks_to_us_floor64(k_uptime_ticks());
}

static bool any_creating_locked(void);

static void update_creating_flag_locked(void)
{
	atomic_set(&creating_flag, (create_calling || any_creating_locked()) ? 1 : 0);
}

bool asst_gate_creating(void)
{
	return atomic_get(&creating_flag) != 0;
}

/*
 * PAST, in the system work queue. It is a synchronous HCI command, and the
 * gate's operations often start in the Bluetooth RX thread (from a receive
 * state). Waiting there for Command Complete keeps BT RX from freeing the
 * HCI buffers it has received. NCS's IPC HCI driver
 * (zephyr/drivers/bluetooth/hci/ipc.c) drops ISO data, ACL data and
 * discardable events when no buffer is free (K_NO_WAIT), but for any other
 * event (a periodic advertising report, say) it waits for a buffer, 10 s
 * per try. A Command Complete queued behind such an event can't be
 * delivered, and after 10 s the host asserts "Controller unresponsive,
 * command opcode 0x205a" (HCI LE Periodic Advertising Sync Transfer). The
 * result goes to the gate from here, so it is never re-entered from inside
 * its own operation call.
 */
static void past_fn(struct k_work *w)
{
	struct bud *bh = CONTAINER_OF(w, struct bud, past_work);
	uint8_t b = (uint8_t)(bh - buds);
	struct bt_le_per_adv_sync *sync = asst_sync_pa();
	struct bt_conn *conn = NULL;
	uint8_t src = 0;
	uint32_t gen = 0;
	int err;

	k_mutex_lock(&gate_lock, K_FOREVER);
	if (bh->used && !bh->creating && bh->conn != NULL && bh->conn == bh->past_conn &&
	    gate.bud[b].inflight == ABISA_GATE_OP_PAST) {
		conn = bt_conn_ref(bh->conn);
		src = bh->past_src;
		gen = bh->past_gen;
	}
	k_mutex_unlock(&gate_lock);
	if (conn == NULL) {
		return;
	}
	if (sync == NULL) {
		err = -ENOTCONN;
	} else {
		/* BASS: Source_ID in the upper octet of the PAST service data. */
		err = bt_le_per_adv_sync_transfer(sync, conn, (uint16_t)src << 8);
	}
	/* Re-check slot identity before dropping conn so the pointer cannot be reused. */
	k_mutex_lock(&gate_lock, K_FOREVER);
	if (bh->used && !bh->creating && bh->conn == conn && bh->op_gen == gen) {
		abisa_gate_op_done(&gate, b, ABISA_GATE_OP_PAST, err, gate_now());
	}
	k_mutex_unlock(&gate_lock);
	bt_conn_unref(conn);
}

/* Read the bud's next receive state; bass_recv_state() reports it to the gate. */
static void read_fn(struct k_work *w)
{
	struct k_work_delayable *d = k_work_delayable_from_work(w);
	struct bud *bh = CONTAINER_OF(d, struct bud, read_work);
	struct bt_conn *conn = NULL;
	bool more = false;
	bool retry = false;
	uint8_t idx = 0;
	int err;

	k_mutex_lock(&gate_lock, K_FOREVER);
	if (bh->used && bh->conn != NULL && !bh->creating && bh->read_next < bh->n_states) {
		conn = bt_conn_ref(bh->conn);
		idx = bh->read_next;
	}
	k_mutex_unlock(&gate_lock);
	if (conn == NULL) {
		return;
	}
	err = bt_bap_broadcast_assistant_read_recv_state(conn, idx);
	if (err == -EBUSY) {
		k_mutex_lock(&gate_lock, K_FOREVER);
		retry = bh->used && !bh->creating && bh->conn == conn &&
			bh->read_next == idx && bh->read_next < bh->n_states;
		k_mutex_unlock(&gate_lock);
		bt_conn_unref(conn);
		if (retry) {
			k_work_reschedule(d, K_MSEC(READ_RETRY_MS));
		}
		return;
	}
	if (err != 0) {
		abisa_log('A', "GATE", "act=read bud=%d idx=%u err=%d", (int)(bh - buds), idx, err);
	}
	k_mutex_lock(&gate_lock, K_FOREVER);
	if (bh->used && !bh->creating && bh->conn == conn) {
		if (bh->read_next == idx) {
			bh->read_next++;
		}
		more = bh->read_next < bh->n_states;
	}
	k_mutex_unlock(&gate_lock);
	bt_conn_unref(conn);
	if (more) {
		k_work_reschedule(d, K_MSEC(READ_GAP_MS));
	}
}

/* Read all of a bud's receive states again (gate_lock held). */
static void read_states_locked(int b)
{
	buds[b].read_next = 0;
	k_work_reschedule(&buds[b].read_work, K_NO_WAIT);
}

/* Active bonded bud matching conn (gate_lock held). */
static int bud_of_locked(struct bt_conn *conn)
{
	for (int i = 0; i < MAX_BUDS; i++) {
		if (buds[i].used && buds[i].conn == conn) {
			return i;
		}
	}
	return -1;
}

/* Match any slot holding conn, even if forgotten while disconnecting (gate_lock held). */
static int bud_slot_by_conn_locked(struct bt_conn *conn)
{
	for (int i = 0; i < MAX_BUDS; i++) {
		if (buds[i].conn == conn) {
			return i;
		}
	}
	return -1;
}

static int closing_slot_locked(struct bt_conn *conn)
{
	for (int i = 0; i < MAX_CLOSING; i++) {
		if (closing[i].conn == conn) {
			return i;
		}
	}
	return -1;
}

/* Park a connection in closing[] with its own explicit ref (gate_lock held). */
static bool park_closing_locked(struct bt_conn *conn, bool need_disc)
{
	int existing = closing_slot_locked(conn);

	if (existing >= 0) {
		if (need_disc) {
			closing[existing].need_disc = true;
			closing[existing].retries = 0;
		}
		return true;
	}
	for (int k = 0; k < MAX_CLOSING; k++) {
		if (closing[k].conn == NULL) {
			closing[k].conn = bt_conn_ref(conn);
			closing[k].retries = 0;
			closing[k].need_disc = need_disc;
			return true;
		}
	}
	return false;
}

/* Queue an offloaded disconnect from a BT RX callback (gate_lock held). */
static bool queue_disc_locked(struct bt_conn *conn)
{
	for (int k = 0; k < MAX_CLOSING; k++) {
		if (disc_req[k] == conn) {
			return true;
		}
	}
	for (int k = 0; k < MAX_CLOSING; k++) {
		if (disc_req[k] == NULL) {
			disc_req[k] = bt_conn_ref(conn);
			return true;
		}
	}
	return false;
}

/* Escalate bud link security (HCI LE Enable Encryption, 0x2019) outside BT RX. */
static void sec_work_fn(struct k_work *w)
{
	struct bud *bh = CONTAINER_OF(w, struct bud, sec_work);
	struct bt_conn *c = NULL;
	bool valid = false;

	k_mutex_lock(&gate_lock, K_FOREVER);
	c = bh->sec_conn;
	bh->sec_conn = NULL;
	if (c != NULL) {
		valid = bh->used && !bh->creating && bh->conn == c;
	}
	k_mutex_unlock(&gate_lock);
	if (c == NULL) {
		return;
	}
	if (valid) {
		bt_conn_set_security(c, BT_SECURITY_L2);
	}
	bt_conn_unref(c);
}

/* Offloaded disconnects for closing[] retries and BT-RX error rejections. */
static void disc_work_fn(struct k_work *w)
{
	uint32_t tried_closing = 0;

	ARG_UNUSED(w);
	for (;;) {
		struct bt_conn *c = NULL;
		bool from_closing = false;

		k_mutex_lock(&gate_lock, K_FOREVER);
		for (int k = 0; k < MAX_CLOSING; k++) {
			if (closing[k].conn != NULL && closing[k].need_disc &&
			    (tried_closing & (1u << k)) == 0u) {
				c = bt_conn_ref(closing[k].conn);
				closing[k].need_disc = false;
				tried_closing |= 1u << k;
				from_closing = true;
				break;
			}
		}
		if (c == NULL) {
			for (int k = 0; k < MAX_CLOSING; k++) {
				if (disc_req[k] != NULL) {
					c = disc_req[k];
					disc_req[k] = NULL;
					break;
				}
			}
		}
		k_mutex_unlock(&gate_lock);
		if (c == NULL) {
			break;
		}
		int derr = bt_conn_disconnect(c, BT_HCI_ERR_REMOTE_USER_TERM_CONN);

		if (from_closing && derr != 0) {
			struct bt_conn *drop_park = NULL;

			k_mutex_lock(&gate_lock, K_FOREVER);
			int cslot = closing_slot_locked(c);

			if (cslot >= 0) {
				if (derr == -ENOTCONN || ++closing[cslot].retries >= DISC_RETRY_MAX) {
					drop_park = closing[cslot].conn;
					closing[cslot].conn = NULL;
					closing[cslot].need_disc = false;
					closing[cslot].retries = 0;
				} else {
					closing[cslot].need_disc = true;
				}
			}
			k_mutex_unlock(&gate_lock);
			if (drop_park != NULL) {
				bt_conn_unref(drop_park);
			}
		}
		bt_conn_unref(c);
	}
}

/* ---- gate operations ---- */

/* Add Source / Modify Source in the system workqueue, outside gate_lock. */
static void op_fn(struct k_work *w)
{
	struct bud *bh = CONTAINER_OF(w, struct bud, op_work);
	uint8_t b = (uint8_t)(bh - buds);
	struct bt_conn *conn = NULL;
	enum abisa_gate_op op = ABISA_GATE_OP_NONE;
	struct asst_source s = {0};
	uint8_t src_id = 0;
	uint32_t bis_mask = 0;
	uint32_t gen = 0;
	int err;

	k_mutex_lock(&gate_lock, K_FOREVER);
	if (bh->used && !bh->creating && bh->conn != NULL && bh->conn == bh->pending_conn &&
	    bh->pending_op != ABISA_GATE_OP_NONE && gate.bud[b].inflight == bh->pending_op) {
		conn = bt_conn_ref(bh->conn);
		op = bh->pending_op;
		gen = bh->pending_gen;
		s = bh->op_src;
		src_id = bh->op_src_id;
		bis_mask = bh->op_bis_mask;
	}
	bh->pending_op = ABISA_GATE_OP_NONE;
	bh->pending_conn = NULL;
	k_mutex_unlock(&gate_lock);
	if (conn == NULL) {
		return;
	}

	struct bt_bap_bass_subgroup sub = {.bis_sync = bis_mask};

	if (op == ABISA_GATE_OP_ADD) {
		struct bt_bap_broadcast_assistant_add_src_param p = {
			.adv_sid = s.sid,
			.pa_sync = true,
			.broadcast_id = s.broadcast_id,
			.pa_interval = s.pa_interval,
			.num_subgroups = 1,
			.subgroups = &sub,
		};

		bt_addr_le_copy(&p.addr, &s.addr);
		err = bt_bap_broadcast_assistant_add_src(conn, &p);
	} else {
		struct bt_bap_broadcast_assistant_mod_src_param p = {
			.src_id = src_id,
			.pa_sync = true,
			.pa_interval = s.pa_interval,
			.num_subgroups = 1,
			.subgroups = &sub,
		};

		err = bt_bap_broadcast_assistant_mod_src(conn, &p);
	}
	if (err != 0) {
		k_mutex_lock(&gate_lock, K_FOREVER);
		if (bh->used && !bh->creating && bh->conn == conn && bh->op_gen == gen) {
			if (op == ABISA_GATE_OP_ADD && err == -EINVAL) {
				/* Most likely the bud holds our source already and the gate missed
				 * its receive state: read them again. */
				read_states_locked(b);
			}
			abisa_gate_op_done(&gate, b, op, err, gate_now());
		}
		k_mutex_unlock(&gate_lock);
	}
	bt_conn_unref(conn);
}

static int op_add_src(void *ctx, uint8_t bud, uint32_t bis_mask)
{
	ARG_UNUSED(ctx);
	if (buds[bud].conn == NULL) {
		return -ENOTCONN;
	}
	asst_sync_source(&buds[bud].op_src);
	buds[bud].op_gen++;
	buds[bud].pending_op = ABISA_GATE_OP_ADD;
	buds[bud].pending_conn = buds[bud].conn;
	buds[bud].pending_gen = buds[bud].op_gen;
	buds[bud].op_bis_mask = bis_mask;
	k_work_submit(&buds[bud].op_work);
	return 0;
}

static int op_mod_src(void *ctx, uint8_t bud, uint8_t src_id, uint32_t bis_mask)
{
	ARG_UNUSED(ctx);
	if (buds[bud].conn == NULL) {
		return -ENOTCONN;
	}
	asst_sync_source(&buds[bud].op_src);
	buds[bud].op_gen++;
	buds[bud].pending_op = ABISA_GATE_OP_MOD;
	buds[bud].pending_conn = buds[bud].conn;
	buds[bud].pending_gen = buds[bud].op_gen;
	buds[bud].op_src_id = src_id;
	buds[bud].op_bis_mask = bis_mask;
	k_work_submit(&buds[bud].op_work);
	return 0;
}

static int op_past(void *ctx, uint8_t bud, uint8_t src_id)
{
	ARG_UNUSED(ctx);
	if (buds[bud].conn == NULL || asst_sync_pa() == NULL) {
		return -ENOTCONN;
	}
	/* Sent from the system work queue (past_fn), which also reports the result. */
	buds[bud].op_gen++;
	buds[bud].past_conn = buds[bud].conn;
	buds[bud].past_src = src_id;
	buds[bud].past_gen = buds[bud].op_gen;
	k_work_submit(&buds[bud].past_work);
	return 0;
}

static void op_log(void *ctx, const char *line)
{
	ARG_UNUSED(ctx);
	abisa_log('A', "GATE", "%s", line);
}

/* ---- BASS client callbacks ---- */

static void bass_discover(struct bt_conn *conn, int err, uint8_t recv_state_count)
{
	int b;

	k_mutex_lock(&gate_lock, K_FOREVER);
	b = bud_of_locked(conn);
	if (b >= 0 && err == 0) {
		buds[b].n_states = recv_state_count;
		read_states_locked(b);
		abisa_gate_bud_link(&gate, (uint8_t)b, true, gate_now());
	}
	k_mutex_unlock(&gate_lock);
	abisa_log('A', "GATE", "act=discover bud=%d err=%d states=%u", b, err, recv_state_count);
}

static void bass_recv_state(struct bt_conn *conn, int err,
			    const struct bt_bap_scan_delegator_recv_state *st)
{
	uint32_t bis = 0;

	if (err != 0 || st == NULL) {
		return;
	}
	for (int i = 0; i < st->num_subgroups; i++) {
		bis |= st->subgroups[i].bis_sync;
	}
	k_mutex_lock(&gate_lock, K_FOREVER);
	int b = bud_of_locked(conn);

	if (b >= 0) {
		abisa_gate_recv_state(&gate, (uint8_t)b, st->src_id, st->broadcast_id,
				      (uint8_t)st->pa_sync_state, bis, gate_now());
	}
	k_mutex_unlock(&gate_lock);
}

static void bass_recv_state_removed(struct bt_conn *conn, uint8_t src_id)
{
	k_mutex_lock(&gate_lock, K_FOREVER);
	int b = bud_of_locked(conn);

	if (b >= 0) {
		abisa_gate_recv_state_removed(&gate, (uint8_t)b, src_id, gate_now());
	}
	k_mutex_unlock(&gate_lock);
}

static void op_done(struct bt_conn *conn, enum abisa_gate_op op, int err)
{
	k_mutex_lock(&gate_lock, K_FOREVER);
	int b = bud_of_locked(conn);

	if (b >= 0) {
		abisa_gate_op_done(&gate, (uint8_t)b, op, err, gate_now());
	}
	k_mutex_unlock(&gate_lock);
}

static void bass_add_src(struct bt_conn *conn, int err)
{
	op_done(conn, ABISA_GATE_OP_ADD, err);
}

static void bass_mod_src(struct bt_conn *conn, int err)
{
	op_done(conn, ABISA_GATE_OP_MOD, err);
}

static struct bt_bap_broadcast_assistant_cb bass_cb = {
	.discover = bass_discover,
	.recv_state = bass_recv_state,
	.recv_state_removed = bass_recv_state_removed,
	.add_src = bass_add_src,
	.mod_src = bass_mod_src,
};

/* ---- connections ---- */

static void resume_sync_scan_if_needed(void)
{
	enum asst_sync_state st = asst_sync_state();

	if (st == ASST_SCANNING || st == ASST_IDLE) {
		asst_sync_start();
	}
}

static void connected(struct bt_conn *conn, uint8_t err)
{
	const bt_addr_le_t *addr = bt_conn_get_dst(conn);
	struct bt_conn *drop = NULL;
	struct bt_conn *drop_sec = NULL;
	bool submit_disc = false;
	bool submit_sec = false;
	bool matched_by_addr = false;
	int b = -1;

	k_mutex_lock(&gate_lock, K_FOREVER);
	int cslot = closing_slot_locked(conn);

	if (cslot >= 0) {
		if (err != 0) {
			drop = closing[cslot].conn;
			closing[cslot].conn = NULL;
			closing[cslot].need_disc = false;
			closing[cslot].retries = 0;
		} else {
			closing[cslot].need_disc = true;
			closing[cslot].retries = 0;
			submit_disc = true;
		}
		k_mutex_unlock(&gate_lock);
		if (drop != NULL) {
			bt_conn_unref(drop);
		} else if (submit_disc) {
			k_work_submit(&disc_work);
		}
		resume_sync_scan_if_needed();
		return;
	}
	b = bud_slot_by_conn_locked(conn);
	if (b < 0 && addr != NULL) {
		for (int i = 0; i < MAX_BUDS; i++) {
			if (buds[i].used && buds[i].creating && buds[i].conn == NULL &&
			    bt_addr_le_eq(&buds[i].addr, addr)) {
				b = i;
				matched_by_addr = true;
				break;
			}
		}
	}
	if (b < 0) {
		k_mutex_unlock(&gate_lock);
		return;
	}
	buds[b].creating = false;
	buds[b].create_start_us = 0;
	buds[b].watchdog_retries = 0;
	if (err != 0) {
		drop = buds[b].conn;
		buds[b].conn = NULL;
	} else {
		if (matched_by_addr) {
			/* Slot takes its own explicit ref; connect_bud() always drops its caller ref. */
			buds[b].conn = bt_conn_ref(conn);
		}
		drop_sec = buds[b].sec_conn;
		buds[b].sec_conn = bt_conn_ref(conn);
		submit_sec = true;
	}
	update_creating_flag_locked();
	k_mutex_unlock(&gate_lock);

	resume_sync_scan_if_needed();
	if (drop_sec != NULL) {
		bt_conn_unref(drop_sec);
	}
	if (err != 0) {
		abisa_log('A', "GATE", "act=connect bud=%d err=0x%02x", b, err);
		if (drop != NULL) {
			bt_conn_unref(drop);
		}
		return;
	}
	abisa_log('A', "GATE", "act=connected bud=%d", b);
	if (submit_sec) {
		k_work_submit(&buds[b].sec_work);
	}
}

static void disconnected(struct bt_conn *conn, uint8_t reason)
{
	struct bt_conn *drop = NULL;
	struct bt_conn *drop_sec = NULL;
	int b = -1;

	k_mutex_lock(&gate_lock, K_FOREVER);
	int cslot = closing_slot_locked(conn);

	if (cslot >= 0) {
		drop = closing[cslot].conn;
		closing[cslot].conn = NULL;
		closing[cslot].need_disc = false;
		closing[cslot].retries = 0;
		k_mutex_unlock(&gate_lock);
		bt_conn_unref(drop);
		return;
	}
	b = bud_slot_by_conn_locked(conn);
	if (b < 0) {
		k_mutex_unlock(&gate_lock);
		return;
	}
	drop = buds[b].conn;
	buds[b].conn = NULL;
	drop_sec = buds[b].sec_conn;
	buds[b].sec_conn = NULL;
	buds[b].creating = false;
	buds[b].create_start_us = 0;
	buds[b].watchdog_retries = 0;
	buds[b].pending_op = ABISA_GATE_OP_NONE;
	buds[b].pending_conn = NULL;
	buds[b].past_conn = NULL;
	buds[b].op_gen++;
	buds[b].n_states = 0;
	buds[b].read_next = 0;
	(void)k_work_cancel_delayable(&buds[b].read_work);
	update_creating_flag_locked();
	abisa_gate_bud_link(&gate, (uint8_t)b, false, gate_now());
	k_mutex_unlock(&gate_lock);

	abisa_log('A', "GATE", "act=disconnected bud=%d reason=0x%02x", b, reason);
	if (drop_sec != NULL) {
		bt_conn_unref(drop_sec);
	}
	if (drop != NULL) {
		bt_conn_unref(drop);
	}
}

static void security_changed(struct bt_conn *conn, bt_security_t level, enum bt_security_err err)
{
	struct bt_conn *disc_c = NULL;
	bool need_disc = false;
	bool need_discover = false;
	int b;

	k_mutex_lock(&gate_lock, K_FOREVER);
	b = bud_of_locked(conn);
	if (b >= 0) {
		if (err != BT_SECURITY_ERR_SUCCESS) {
			need_disc = queue_disc_locked(conn);
		} else if (level >= BT_SECURITY_L2) {
			disc_c = bt_conn_ref(conn);
			need_discover = true;
		}
	}
	k_mutex_unlock(&gate_lock);
	if (b < 0) {
		return;
	}
	abisa_log('A', "GATE", "act=security bud=%d level=%d err=%d", b, level, err);
	if (need_disc) {
		k_work_submit(&disc_work);
	}
	if (need_discover) {
		int e = bt_bap_broadcast_assistant_discover(disc_c);

		bt_conn_unref(disc_c);
		if (e != 0) {
			abisa_log('A', "GATE", "act=discover bud=%d err=%d", b, e);
		}
	}
}

static struct bt_conn_cb gate_conn_cb = {
	.connected = connected,
	.disconnected = disconnected,
	.security_changed = security_changed,
};

static bool any_creating_locked(void)
{
	for (int i = 0; i < MAX_BUDS; i++) {
		if (buds[i].creating) {
			return true;
		}
	}
	return false;
}

static int connect_bud(int b)
{
	bt_addr_le_t addr;
	uint32_t my_gen;
	struct bt_conn *c = NULL;
	struct bt_conn_le_create_param cp = BT_CONN_LE_CREATE_PARAM_INIT(
		BT_CONN_LE_OPT_NONE, BT_GAP_SCAN_FAST_INTERVAL, BT_GAP_SCAN_FAST_INTERVAL);

	cp.timeout = BUD_CREATE_TIMEOUT_10MS;
	k_mutex_lock(&gate_lock, K_FOREVER);
	if (!buds[b].used) {
		k_mutex_unlock(&gate_lock);
		return -EINVAL;
	}
	if (buds[b].conn != NULL) {
		k_mutex_unlock(&gate_lock);
		return -EALREADY;
	}
	if (create_calling || any_creating_locked()) {
		k_mutex_unlock(&gate_lock);
		return -EBUSY;
	}
	bt_addr_le_copy(&addr, &buds[b].addr);
	create_calling = true;
	my_gen = ++create_gen_seq;
	buds[b].creating = true;
	buds[b].create_gen = my_gen;
	buds[b].create_start_us = gate_now();
	buds[b].watchdog_retries = 0;
	update_creating_flag_locked();
	k_mutex_unlock(&gate_lock);

	asst_sync_scan_pause();
	int err = bt_conn_le_create(&addr, &cp,
				    BT_LE_CONN_PARAM(BUD_CONN_INTERVAL, BUD_CONN_INTERVAL, 0, 400),
				    &c);

	if (err != 0) {
		k_mutex_lock(&gate_lock, K_FOREVER);
		create_calling = false;
		if (buds[b].create_gen == my_gen) {
			buds[b].creating = false;
			buds[b].create_start_us = 0;
			buds[b].watchdog_retries = 0;
		}
		update_creating_flag_locked();
		k_mutex_unlock(&gate_lock);
		abisa_log('A', "GATE", "act=connect bud=%d err=%d", b, err);
		resume_sync_scan_if_needed();
		return err;
	}

	bool stale = false;
	bool parked = false;
	bool already_closing = false;

	k_mutex_lock(&gate_lock, K_FOREVER);
	create_calling = false;
	if (buds[b].used && buds[b].create_gen == my_gen) {
		if (buds[b].creating && buds[b].conn == NULL) {
			/* Slot takes its own explicit ref; caller ref is dropped below. */
			buds[b].conn = bt_conn_ref(c);
		}
		/* Else connected() already ran before bt_conn_le_create returned. */
	} else {
		/* Forgotten or replaced while bt_conn_le_create() was executing. */
		stale = true;
		if (closing_slot_locked(c) >= 0) {
			already_closing = true;
		} else {
			parked = park_closing_locked(c, false);
		}
	}
	update_creating_flag_locked();
	k_mutex_unlock(&gate_lock);

	if (stale) {
		if (!already_closing) {
			int derr = bt_conn_disconnect(c, BT_HCI_ERR_REMOTE_USER_TERM_CONN);

			if (parked && derr != 0) {
				struct bt_conn *drop_park = NULL;

				k_mutex_lock(&gate_lock, K_FOREVER);
				int cslot = closing_slot_locked(c);

				if (cslot >= 0) {
					if (derr == -ENOTCONN) {
						drop_park = closing[cslot].conn;
						closing[cslot].conn = NULL;
						closing[cslot].need_disc = false;
						closing[cslot].retries = 0;
					} else {
						closing[cslot].need_disc = true;
					}
				}
				k_mutex_unlock(&gate_lock);
				if (drop_park != NULL) {
					bt_conn_unref(drop_park);
				}
			}
		}
		bt_conn_unref(c);
		resume_sync_scan_if_needed();
		return 0;
	}
	/* Always release bt_conn_le_create()'s caller ref cleanly. */
	bt_conn_unref(c);
	return 0;
}

static int connect_next_bud(void)
{
	int target = -1;

	k_mutex_lock(&gate_lock, K_FOREVER);
	if (!create_calling && !any_creating_locked()) {
		for (int k = 0; k < MAX_BUDS; k++) {
			int i = ((int)next_connect_bud + k) % MAX_BUDS;

			if (buds[i].used && buds[i].conn == NULL) {
				target = i;
				next_connect_bud = (uint8_t)((i + 1) % MAX_BUDS);
				break;
			}
		}
	}
	k_mutex_unlock(&gate_lock);
	return target >= 0 ? connect_bud(target) : 0;
}

/* ---- buds discovery ---- */

static bool buds_adv(struct bt_data *d, void *user)
{
	bool *match = user;

	if (d->type == BT_DATA_NAME_COMPLETE || d->type == BT_DATA_NAME_SHORTENED) {
		char name[32];
		size_t n = MIN(d->data_len, sizeof(name) - 1);

		memcpy(name, d->data, n);
		name[n] = '\0';
		if (CONFIG_ABISA_ASST_BUDS_NAME[0] != '\0' &&
		    strstr(name, CONFIG_ABISA_ASST_BUDS_NAME) != NULL) {
			*match = true;
		}
	} else if ((d->type == BT_DATA_SVC_DATA16 && d->data_len >= 2 &&
		    sys_get_le16(d->data) == BT_UUID_BASS_VAL)) {
		*match = true;
	} else if (d->type == BT_DATA_UUID16_ALL || d->type == BT_DATA_UUID16_SOME) {
		for (int i = 0; i + 1 < d->data_len; i += 2) {
			if (sys_get_le16(d->data + i) == BT_UUID_BASS_VAL) {
				*match = true;
			}
		}
	}
	return true;
}

static void buds_scan_recv(const struct bt_le_scan_recv_info *info, struct net_buf_simple *buf)
{
	bool match = false;
	bool scanning;
	bool fresh = false;
	struct net_buf_simple_state st;
	char a[BT_ADDR_LE_STR_LEN];

	if ((info->adv_props & BT_GAP_ADV_PROP_CONNECTABLE) == 0) {
		return;
	}
	k_mutex_lock(&gate_lock, K_FOREVER);
	scanning = buds_scanning;
	k_mutex_unlock(&gate_lock);
	if (!scanning) {
		return;
	}
	net_buf_simple_save(buf, &st);
	bt_data_parse(buf, buds_adv, &match);
	net_buf_simple_restore(buf, &st);
	if (!match) {
		return;
	}
	k_mutex_lock(&gate_lock, K_FOREVER);
	if (buds_scanning) {
		bool dup = false;

		for (int i = 0; i < n_seen; i++) {
			if (bt_addr_le_eq(&seen[i], info->addr)) {
				dup = true;
				break;
			}
		}
		if (!dup) {
			if (n_seen < MAX_SEEN) {
				bt_addr_le_copy(&seen[n_seen++], info->addr);
			}
			fresh = true;
		}
	}
	k_mutex_unlock(&gate_lock);
	if (!fresh) {
		return;
	}
	bt_addr_le_to_str(info->addr, a, sizeof(a));
	abisa_log('A', "GATE", "act=found addr=%s rssi=%d", a, info->rssi);
}

static struct bt_le_scan_cb buds_scan_cb = {
	.recv = buds_scan_recv,
};

static void scan_stop_fn(struct k_work *w)
{
	uint8_t found;

	ARG_UNUSED(w);
	k_mutex_lock(&gate_lock, K_FOREVER);
	buds_scanning = false;
	found = n_seen;
	k_mutex_unlock(&gate_lock);
	/* Release active buds scan; sync.c reverts to passive unfiltered scan if scanning. */
	asst_sync_buds_scan(false);
	abisa_log('A', "GATE", "act=scan_done found=%u", found);
}

int asst_gate_buds_scan(bool on)
{
	if (!on) {
		k_work_reschedule(&scan_stop_work, K_NO_WAIT);
		return 0;
	}
	k_mutex_lock(&gate_lock, K_FOREVER);
	n_seen = 0;
	buds_scanning = true;
	k_mutex_unlock(&gate_lock);
	int err = asst_sync_buds_scan(true);

	if (err != 0) {
		k_mutex_lock(&gate_lock, K_FOREVER);
		buds_scanning = false;
		k_mutex_unlock(&gate_lock);
		return err;
	}
	k_work_reschedule(&scan_stop_work, K_SECONDS(10));
	return 0;
}

int asst_gate_buds_pair(const char *addr_str)
{
	char s[40];
	const char *type = "random";
	bt_addr_le_t addr;

	strncpy(s, addr_str, sizeof(s) - 1);
	s[sizeof(s) - 1] = '\0';
	char *sp = strchr(s, ' ');

	if (sp != NULL) {
		*sp = '\0';
		type = sp + 1;
		if (*type == '(') {
			type++;
			char *e = strchr(type, ')');

			if (e != NULL) {
				*e = '\0';
			}
		}
	}
	if (bt_addr_le_from_str(s, type, &addr) != 0) {
		return -EINVAL;
	}
	int slot = -1;

	k_mutex_lock(&gate_lock, K_FOREVER);
	for (int i = 0; i < MAX_BUDS; i++) {
		if (buds[i].used && bt_addr_le_eq(&buds[i].addr, &addr)) {
			slot = i;
			break;
		}
	}
	if (slot < 0) {
		for (int i = 0; i < MAX_BUDS; i++) {
			if (!buds[i].used) {
				buds[i].used = true;
				buds[i].create_gen = ++create_gen_seq;
				bt_addr_le_copy(&buds[i].addr, &addr);
				slot = i;
				break;
			}
		}
	}
	k_mutex_unlock(&gate_lock);
	if (slot < 0) {
		return -ENOMEM;
	}
	return connect_bud(slot);
}

static void bond_found(const struct bt_bond_info *info, void *user)
{
	ARG_UNUSED(user);
	for (int i = 0; i < MAX_BUDS; i++) {
		if (buds[i].used && bt_addr_le_eq(&buds[i].addr, &info->addr)) {
			return;
		}
	}
	for (int i = 0; i < MAX_BUDS; i++) {
		if (!buds[i].used) {
			buds[i].used = true;
			bt_addr_le_copy(&buds[i].addr, &info->addr);
			return;
		}
	}
}

int asst_gate_buds_connect(void)
{
	k_mutex_lock(&gate_lock, K_FOREVER);
	bt_foreach_bond(BT_ID_DEFAULT, bond_found, NULL);
	k_mutex_unlock(&gate_lock);
	return connect_next_bud();
}

int asst_gate_buds_forget(void)
{
	struct bt_conn *to_disc[MAX_BUDS] = {0};
	struct bt_conn *drop_sec[MAX_BUDS] = {0};
	bool parked[MAX_BUDS] = {0};
	int64_t t = gate_now();

	k_mutex_lock(&gate_lock, K_FOREVER);
	for (int i = 0; i < MAX_BUDS; i++) {
		if (buds[i].conn != NULL) {
			/* Keep a local ref for bt_conn_disconnect() and park a closing[] ref. */
			to_disc[i] = buds[i].conn;
			parked[i] = park_closing_locked(buds[i].conn, false);
			buds[i].conn = NULL;
		}
		if (buds[i].sec_conn != NULL) {
			drop_sec[i] = buds[i].sec_conn;
			buds[i].sec_conn = NULL;
		}
		buds[i].used = false;
		buds[i].creating = false;
		/* Invalidate a create in flight. create_calling stays set: connect_bud() clears it
		 * when bt_conn_le_create() returns, so no other create starts before then. */
		buds[i].create_gen = ++create_gen_seq;
		buds[i].create_start_us = 0;
		buds[i].watchdog_retries = 0;
		buds[i].pending_op = ABISA_GATE_OP_NONE;
		buds[i].pending_conn = NULL;
		buds[i].past_conn = NULL;
		buds[i].op_gen++;
		buds[i].n_states = 0;
		buds[i].read_next = 0;
		(void)k_work_cancel_delayable(&buds[i].read_work);
		memset(&buds[i].addr, 0, sizeof(buds[i].addr));
		abisa_gate_bud_link(&gate, (uint8_t)i, false, t);
	}
	update_creating_flag_locked();
	k_mutex_unlock(&gate_lock);

	for (int i = 0; i < MAX_BUDS; i++) {
		if (drop_sec[i] != NULL) {
			bt_conn_unref(drop_sec[i]);
		}
		if (to_disc[i] != NULL) {
			int derr = bt_conn_disconnect(to_disc[i], BT_HCI_ERR_REMOTE_USER_TERM_CONN);

			if (parked[i] && derr != 0) {
				struct bt_conn *drop_park = NULL;

				k_mutex_lock(&gate_lock, K_FOREVER);
				int cslot = closing_slot_locked(to_disc[i]);

				if (cslot >= 0) {
					if (derr == -ENOTCONN) {
						drop_park = closing[cslot].conn;
						closing[cslot].conn = NULL;
						closing[cslot].need_disc = false;
						closing[cslot].retries = 0;
					} else {
						closing[cslot].need_disc = true;
					}
				}
				k_mutex_unlock(&gate_lock);
				if (drop_park != NULL) {
					bt_conn_unref(drop_park);
				}
			}
			bt_conn_unref(to_disc[i]);
		}
	}
	return bt_unpair(BT_ID_DEFAULT, NULL);
}

/* ---- inputs from the assistant ---- */

void asst_gate_source(bool have)
{
	struct asst_source s;

	asst_sync_source(&s);
	k_mutex_lock(&gate_lock, K_FOREVER);
	abisa_gate_source(&gate, have, s.broadcast_id, s.synced_mask, gate_now());
	k_mutex_unlock(&gate_lock);
}

void asst_gate_payload(bool fully_verified, bool tampered)
{
	k_mutex_lock(&gate_lock, K_FOREVER);
	abisa_gate_payload(&gate, fully_verified, tampered, gate_now());
	k_mutex_unlock(&gate_lock);
}

void asst_gate_credit(uint8_t credit)
{
	k_mutex_lock(&gate_lock, K_FOREVER);
	abisa_gate_credit(&gate, credit, gate_now());
	k_mutex_unlock(&gate_lock);
}

void asst_gate_alert(void)
{
	k_mutex_lock(&gate_lock, K_FOREVER);
	abisa_gate_alert(&gate, gate_now());
	k_mutex_unlock(&gate_lock);
}

void asst_gate_tick(void)
{
	struct bt_conn *timed_out = NULL;
	int timed_out_bud = -1;
	uint32_t timed_out_gen = 0;
	bool need_disc_work = false;
	int64_t t = gate_now();

	k_mutex_lock(&gate_lock, K_FOREVER);
	abisa_gate_tick(&gate, t);
	for (int k = 0; k < MAX_CLOSING; k++) {
		if (closing[k].conn != NULL && closing[k].need_disc) {
			need_disc_work = true;
			break;
		}
	}
	for (int i = 0; i < MAX_BUDS; i++) {
		if (buds[i].creating && buds[i].conn != NULL &&
		    t - buds[i].create_start_us >= BUD_CREATE_WATCHDOG_US) {
			timed_out = bt_conn_ref(buds[i].conn);
			timed_out_bud = i;
			timed_out_gen = buds[i].create_gen;
			buds[i].create_start_us = t;
			break;
		}
	}
	k_mutex_unlock(&gate_lock);

	if (need_disc_work) {
		k_work_submit(&disc_work);
	}
	if (timed_out != NULL) {
		int derr = bt_conn_disconnect(timed_out, BT_HCI_ERR_REMOTE_USER_TERM_CONN);

		if (derr != 0) {
			struct bt_conn *drop_stale = NULL;
			bool need_resume = false;

			k_mutex_lock(&gate_lock, K_FOREVER);
			if (buds[timed_out_bud].create_gen == timed_out_gen &&
			    buds[timed_out_bud].creating &&
			    buds[timed_out_bud].conn == timed_out) {
				if (derr == -ENOTCONN ||
				    ++buds[timed_out_bud].watchdog_retries >= DISC_RETRY_MAX) {
					drop_stale = buds[timed_out_bud].conn;
					buds[timed_out_bud].conn = NULL;
					buds[timed_out_bud].creating = false;
					buds[timed_out_bud].create_start_us = 0;
					buds[timed_out_bud].watchdog_retries = 0;
					update_creating_flag_locked();
					need_resume = true;
				}
			}
			k_mutex_unlock(&gate_lock);
			if (drop_stale != NULL) {
				bt_conn_unref(drop_stale);
			}
			if (need_resume) {
				resume_sync_scan_if_needed();
			}
		}
		bt_conn_unref(timed_out);
		return;
	}
	if (t >= next_connect_us) {
		int64_t interval = asst_sync_state() == ASST_SCANNING ? BUD_RECONNECT_SCAN_US
								      : BUD_RECONNECT_US;
		next_connect_us = t + interval;
		connect_next_bud();
	}
}

bool asst_gate_deauthenticated(void)
{
	bool deauth;

	k_mutex_lock(&gate_lock, K_FOREVER);
	deauth = gate.enabled && gate.have_source && !gate.authenticated;
	k_mutex_unlock(&gate_lock);
	return deauth;
}

void asst_gate_enable(bool on)
{
	k_mutex_lock(&gate_lock, K_FOREVER);
	abisa_gate_enable(&gate, on, gate_now());
	k_mutex_unlock(&gate_lock);
}

void asst_gate_status(void (*print)(void *ctx, const char *fmt, ...), void *ctx)
{
	struct {
		bool enabled, have_source, authenticated;
		uint32_t streak, deauths, reauths;
		struct {
			bool used, connected, creating, linked, have_src;
			bt_addr_le_t addr;
			uint8_t src_id, pa_state;
			uint32_t bis_reported;
		} bud[MAX_BUDS];
	} snap = {0};

	k_mutex_lock(&gate_lock, K_FOREVER);
	snap.enabled = gate.enabled;
	snap.have_source = gate.have_source;
	snap.authenticated = gate.authenticated;
	snap.streak = gate.streak;
	snap.deauths = gate.deauths;
	snap.reauths = gate.reauths;
	for (int i = 0; i < MAX_BUDS; i++) {
		snap.bud[i].used = buds[i].used;
		if (!buds[i].used) {
			continue;
		}
		bt_addr_le_copy(&snap.bud[i].addr, &buds[i].addr);
		snap.bud[i].connected = buds[i].conn != NULL && !buds[i].creating;
		snap.bud[i].creating = buds[i].creating;
		snap.bud[i].linked = gate.bud[i].linked;
		snap.bud[i].have_src = gate.bud[i].have_src;
		snap.bud[i].src_id = gate.bud[i].src_id;
		snap.bud[i].bis_reported = gate.bud[i].bis_reported;
		snap.bud[i].pa_state = gate.bud[i].pa_state;
	}
	k_mutex_unlock(&gate_lock);

	print(ctx, "gate: %s, source %s, %s, streak %u, deauths %u, reauths %u",
	      snap.enabled ? "on" : "off", snap.have_source ? "yes" : "no",
	      snap.authenticated ? "authenticated" : "DEAUTHENTICATED", snap.streak, snap.deauths,
	      snap.reauths);
	for (int i = 0; i < MAX_BUDS; i++) {
		char a[BT_ADDR_LE_STR_LEN];

		if (!snap.bud[i].used) {
			continue;
		}
		bt_addr_le_to_str(&snap.bud[i].addr, a, sizeof(a));
		print(ctx, "bud %d: %s %s linked=%d src=%d bis=%x pa=%u", i, a,
		      snap.bud[i].connected ? "connected"
					    : (snap.bud[i].creating ? "connecting" : "not connected"),
		      snap.bud[i].linked, snap.bud[i].have_src ? snap.bud[i].src_id : -1,
		      snap.bud[i].bis_reported, snap.bud[i].pa_state);
	}
}

int asst_gate_init(void)
{
	struct abisa_gate_cfg cfg = {0};
	struct abisa_gate_ops ops = {
		.add_src = op_add_src,
		.mod_src = op_mod_src,
		.past = op_past,
		.log = op_log,
	};

	static bool works_ready;

	if (works_ready) {
		/*
		 * Called again (the tests do): nothing may stay queued or run in memory
		 * we clear. Not under gate_lock, which the work items take.
		 */
		struct k_work_sync sync;

		for (int i = 0; i < MAX_BUDS; i++) {
			(void)k_work_cancel_sync(&buds[i].sec_work, &sync);
			(void)k_work_cancel_sync(&buds[i].past_work, &sync);
			(void)k_work_cancel_sync(&buds[i].op_work, &sync);
			(void)k_work_cancel_delayable_sync(&buds[i].read_work, &sync);
		}
		(void)k_work_cancel_sync(&disc_work, &sync);
		(void)k_work_cancel_delayable_sync(&scan_stop_work, &sync);
	}
	k_mutex_lock(&gate_lock, K_FOREVER);
	memset(buds, 0, sizeof(buds));
	memset(closing, 0, sizeof(closing));
	memset(disc_req, 0, sizeof(disc_req));
	create_calling = false;
	create_gen_seq = 0;
	atomic_set(&creating_flag, 0);
	next_connect_bud = 0;
	next_connect_us = 0;
	buds_scanning = false;
	n_seen = 0;
	abisa_gate_init(&gate, &cfg, &ops);
	for (int i = 0; i < MAX_BUDS; i++) {
		k_work_init(&buds[i].sec_work, sec_work_fn);
		k_work_init(&buds[i].past_work, past_fn);
		k_work_init(&buds[i].op_work, op_fn);
		k_work_init_delayable(&buds[i].read_work, read_fn);
	}
	k_work_init(&disc_work, disc_work_fn);
	works_ready = true;
	k_mutex_unlock(&gate_lock);
	k_work_init_delayable(&scan_stop_work, scan_stop_fn);
	static bool cbs_registered;

	if (!cbs_registered) {
		cbs_registered = true;
		bt_conn_cb_register(&gate_conn_cb);
		bt_le_scan_cb_register(&buds_scan_cb);
		return bt_bap_broadcast_assistant_register_cb(&bass_cb);
	}
	return 0;
}

#else /* !CONFIG_ABISA_ASST_GATE */

int asst_gate_init(void)
{
	return 0;
}
void asst_gate_source(bool have)
{
	ARG_UNUSED(have);
}
void asst_gate_payload(bool fully_verified, bool tampered)
{
	ARG_UNUSED(fully_verified);
	ARG_UNUSED(tampered);
}
void asst_gate_credit(uint8_t credit)
{
	ARG_UNUSED(credit);
}
void asst_gate_alert(void)
{
}
void asst_gate_tick(void)
{
}
bool asst_gate_deauthenticated(void)
{
	return false;
}
void asst_gate_enable(bool on)
{
	ARG_UNUSED(on);
}
int asst_gate_buds_scan(bool on)
{
	ARG_UNUSED(on);
	return -ENOTSUP;
}
int asst_gate_buds_pair(const char *addr_str)
{
	ARG_UNUSED(addr_str);
	return -ENOTSUP;
}
int asst_gate_buds_connect(void)
{
	return -ENOTSUP;
}
int asst_gate_buds_forget(void)
{
	return -ENOTSUP;
}
bool asst_gate_creating(void)
{
	return false;
}
void asst_gate_status(void (*print)(void *ctx, const char *fmt, ...), void *ctx)
{
	print(ctx, "gate: not built (CONFIG_ABISA_ASST_GATE=n)");
}

#endif /* CONFIG_ABISA_ASST_GATE */
