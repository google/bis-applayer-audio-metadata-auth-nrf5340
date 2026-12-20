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
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/ztest.h>

#include "asst.h"
#include "stubs.h"

struct status_buf {
	char text[512];
	size_t off;
};

static void append_status(void *ctx, const char *fmt, ...)
{
	struct status_buf *b = ctx;
	va_list ap;

	if (b->off >= sizeof(b->text) - 2u) {
		return;
	}
	va_start(ap, fmt);
	int n = vsnprintk(&b->text[b->off], sizeof(b->text) - b->off, fmt, ap);

	va_end(ap);
	if (n > 0) {
		b->off += MIN((size_t)n, sizeof(b->text) - 1u - b->off);
		if (b->off < sizeof(b->text) - 1u) {
			b->text[b->off++] = '\n';
			b->text[b->off] = '\0';
		}
	}
}

static void before_each(void *fixture)
{
	ARG_UNUSED(fixture);
	asst_gate_stubs_reset();
	zassert_equal(asst_gate_init(), 0);
}

ZTEST_SUITE(asst_gate_tests, NULL, NULL, before_each, NULL, NULL);

ZTEST(asst_gate_tests, test_disabled_or_enabled_contract)
{
	struct status_buf sb = {0};

	if (!IS_ENABLED(CONFIG_ABISA_ASST_GATE)) {
		zassert_equal(asst_gate_buds_scan(true), -ENOTSUP);
		zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:01 random"), -ENOTSUP);
		zassert_equal(asst_gate_buds_connect(), -ENOTSUP);
		zassert_equal(asst_gate_buds_forget(), -ENOTSUP);
		zassert_false(asst_gate_deauthenticated());
		asst_gate_status(append_status, &sb);
		zassert_not_null(strstr(sb.text, "not built"));
		return;
	}
	asst_gate_status(append_status, &sb);
	zassert_not_null(strstr(sb.text, "gate: on"));
}

ZTEST(asst_gate_tests, test_forget_releases_conn_refs_and_allows_immediate_repair)
{
	if (!IS_ENABLED(CONFIG_ABISA_ASST_GATE)) {
		ztest_test_skip();
	}

	/* Pair bud 0, complete connection + BASS discovery, then forget while connected. */
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:01 (random)"), 0);
	zassert_equal(g_gs.active_conn_refs, 1);
	struct bt_conn *c0 = &g_gs.conns[0];

	fake_fire_connected(c0, 0);
	fake_fire_security(c0, BT_SECURITY_L2, BT_SECURITY_ERR_SUCCESS);
	zassert_equal(g_gs.discover_calls, 1);
	g_gs.bass_cb->discover(c0, 0, 1);

	zassert_equal(asst_gate_buds_forget(), 0);
	zassert_equal(g_gs.disconnect_calls, 1);
	zassert_equal(g_gs.unpair_calls, 1);

	/* Immediate re-pair BEFORE async disconnected() arrives must succeed cleanly. */
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:02 random"), 0);
	struct bt_conn *c1 = &g_gs.conns[1];

	/* Async disconnect for forgotten c0 must unref c0 without touching c1. */
	fake_fire_disconnected(c0, BT_HCI_ERR_LOCALHOST_TERM_CONN);
	zassert_equal(c0->refs, 0);
	zassert_equal(c1->refs, 1);

	/* Forget while c1 is still initiating -> async failed connect unrefs c1. */
	zassert_equal(asst_gate_buds_forget(), 0);
	fake_fire_connected(c1, BT_HCI_ERR_UNKNOWN_CONN_ID);
	zassert_equal(g_gs.active_conn_refs, 0);
}

ZTEST(asst_gate_tests, test_dual_bud_past_completion_and_immediate_tamper_deauth)
{
	if (!IS_ENABLED(CONFIG_ABISA_ASST_GATE)) {
		ztest_test_skip();
	}

	/* Connect 2 buds sequentially and bring both up through BASS discovery. */
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:10 random"), 0);
	struct bt_conn *c0 = &g_gs.conns[0];

	fake_fire_connected(c0, 0);
	fake_fire_security(c0, BT_SECURITY_L2, BT_SECURITY_ERR_SUCCESS);
	g_gs.bass_cb->discover(c0, 0, 1);

	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:11 random"), 0);
	struct bt_conn *c1 = &g_gs.conns[1];

	fake_fire_connected(c1, 0);
	fake_fire_security(c1, BT_SECURITY_L2, BT_SECURITY_ERR_SUCCESS);
	g_gs.bass_cb->discover(c1, 0, 1);

	/* Source active + verified streak -> gate queues Add Source on the system workqueue. */
	asst_gate_source(true);
	asst_gate_payload(true, false);
	k_sched_lock();
	asst_gate_payload(true, false);
	int add_inline = g_gs.add_src_calls;

	k_sched_unlock();
	zassert_equal(add_inline, 0, "Add Source sent inline while holding gate_lock");
	k_msleep(30);
	zassert_equal(g_gs.add_src_calls, 2);
	g_gs.bass_cb->add_src(c0, 0);
	g_gs.bass_cb->add_src(c1, 0);

	/* Both buds report PA_INFO_REQ -> triggers PAST on BOTH buds. */
	struct bt_bap_scan_delegator_recv_state st0 = {
		.src_id = 1u,
		.broadcast_id = 0x123456u,
		.pa_sync_state = BT_BAP_PA_STATE_INFO_REQ,
		.num_subgroups = 1u,
		.subgroups = {{.bis_sync = 0x01u}},
	};
	struct bt_bap_scan_delegator_recv_state st1 = st0;

	st1.src_id = 2u;
	/*
	 * Deliver both recv_states under scheduler lock so reconcile triggers back-to-back.
	 * PAST is a synchronous HCI command, so it must not be sent from the caller's thread
	 * (the Bluetooth RX thread on target, where waiting for it deadlocked the assistant).
	 */
	k_sched_lock();
	g_gs.bass_cb->recv_state(c0, 0, &st0);
	g_gs.bass_cb->recv_state(c1, 0, &st1);
	int past_inline = g_gs.past_calls;

	k_sched_unlock();
	zassert_equal(past_inline, 0, "PAST sent from the caller's thread");

	/* The system workqueue sends both and reports them (<50ms, NOT the 3000ms timeout). */
	k_msleep(30);
	zassert_equal(g_gs.past_calls, 2);
	zassert_equal(g_gs.last_past_svc[0], 0x0100u);
	zassert_equal(g_gs.last_past_svc[1], 0x0200u);

	/* Both buds report PA synced + BIS synced. */
	st0.pa_sync_state = BT_BAP_PA_STATE_SYNCED;
	st1.pa_sync_state = BT_BAP_PA_STATE_SYNCED;
	g_gs.bass_cb->recv_state(c0, 0, &st0);
	g_gs.bass_cb->recv_state(c1, 0, &st1);

	/* Tamper alert must queue mod_src(bis=0) on the workqueue to BOTH buds (neither stuck). */
	g_gs.mod_src_calls = 0;
	g_gs.last_mod_bis[0] = 0xffu;
	g_gs.last_mod_bis[1] = 0xffu;
	k_sched_lock();
	asst_gate_alert();
	int mod_inline = g_gs.mod_src_calls;

	k_sched_unlock();
	zassert_equal(mod_inline, 0, "Modify Source sent inline while holding gate_lock");
	zassert_true(asst_gate_deauthenticated());
	k_msleep(30);
	zassert_equal(g_gs.mod_src_calls, 2);
	zassert_equal(g_gs.last_mod_bis[0], 0u);
	zassert_equal(g_gs.last_mod_bis[1], 0u);
}

/*
 * The version 2 coverage credit: at 0 the buds are muted (BIS_Sync 0) from
 * the workqueue, verified payloads don't bring them back while it stays 0,
 * and once it has risen they do.
 */
ZTEST(asst_gate_tests, test_credit_out_mutes_and_holds_until_credit_returns)
{
	if (!IS_ENABLED(CONFIG_ABISA_ASST_GATE)) {
		ztest_test_skip();
	}

	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:10 random"), 0);
	struct bt_conn *c0 = &g_gs.conns[0];

	fake_fire_connected(c0, 0);
	fake_fire_security(c0, BT_SECURITY_L2, BT_SECURITY_ERR_SUCCESS);
	g_gs.bass_cb->discover(c0, 0, 1);

	/* A version 2 stream: the credit comes with every payload. */
	asst_gate_source(true);
	asst_gate_credit(10);
	asst_gate_payload(true, false);
	asst_gate_credit(10);
	asst_gate_payload(true, false);
	k_msleep(30);
	zassert_equal(g_gs.add_src_calls, 1);
	g_gs.bass_cb->add_src(c0, 0);

	struct bt_bap_scan_delegator_recv_state st0 = {
		.src_id = 1u,
		.broadcast_id = 0x123456u,
		.pa_sync_state = BT_BAP_PA_STATE_SYNCED,
		.num_subgroups = 1u,
		.subgroups = {{.bis_sync = 0x01u}},
	};

	g_gs.bass_cb->recv_state(c0, 0, &st0);
	zassert_false(asst_gate_deauthenticated());

	/* The credit going down is no reason to mute: only 0 is. */
	g_gs.mod_src_calls = 0;
	for (uint8_t credit = 9; credit >= 1; credit--) {
		asst_gate_credit(credit);
	}
	k_msleep(30);
	zassert_false(asst_gate_deauthenticated());
	zassert_equal(g_gs.mod_src_calls, 0);

	/* 0: deauthenticated at once, the write queued (not sent under gate_lock). */
	g_gs.last_mod_bis[0] = 0xffu;
	k_sched_lock();
	asst_gate_credit(0);
	int mod_inline = g_gs.mod_src_calls;

	k_sched_unlock();
	zassert_equal(mod_inline, 0, "Modify Source sent inline while holding gate_lock");
	zassert_true(asst_gate_deauthenticated());
	k_msleep(30);
	zassert_equal(g_gs.mod_src_calls, 1);
	zassert_equal(g_gs.last_mod_bis[0], 0u);
	/* The bud completes the write and reports BIS sync off. */
	g_gs.bass_cb->mod_src(c0, 0);
	st0.subgroups[0].bis_sync = 0u;
	g_gs.bass_cb->recv_state(c0, 0, &st0);

	/* Verified payloads while the credit is still 0 don't re-authenticate. */
	for (int i = 0; i < 6; i++) {
		asst_gate_credit(0);
		asst_gate_payload(true, false);
	}
	k_msleep(30);
	zassert_true(asst_gate_deauthenticated());
	zassert_equal(g_gs.mod_src_calls, 1);

	/* The credit is back: the usual streak of verified payloads re-authenticates. */
	for (int i = 0; i < 6 && asst_gate_deauthenticated(); i++) {
		asst_gate_credit((uint8_t)(1 + i));
		asst_gate_payload(true, false);
	}
	zassert_false(asst_gate_deauthenticated());
	k_msleep(30);
	zassert_equal(g_gs.mod_src_calls, 2);
	zassert_equal(g_gs.last_mod_bis[0], 1u);

	/* A tamper alert still mutes at once, whatever the credit. */
	asst_gate_credit(10);
	asst_gate_alert();
	zassert_true(asst_gate_deauthenticated());
}

ZTEST(asst_gate_tests, test_failed_past_is_retried)
{
	if (!IS_ENABLED(CONFIG_ABISA_ASST_GATE)) {
		ztest_test_skip();
	}

	asst_gate_source(true);
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:30 random"), 0);
	struct bt_conn *c0 = &g_gs.conns[0];

	fake_fire_connected(c0, 0);
	fake_fire_security(c0, BT_SECURITY_L2, BT_SECURITY_ERR_SUCCESS);
	g_gs.bass_cb->discover(c0, 0, 1);
	k_msleep(30);
	zassert_equal(g_gs.add_src_calls, 1);
	g_gs.bass_cb->add_src(c0, 0);

	struct bt_bap_scan_delegator_recv_state st = {
		.src_id = 3u,
		.broadcast_id = 0x123456u,
		.pa_sync_state = BT_BAP_PA_STATE_INFO_REQ,
		.num_subgroups = 1u,
	};

	/* The controller refuses the transfer; the work item reports it to the gate... */
	g_gs.past_err = -EIO;
	g_gs.bass_cb->recv_state(c0, 0, &st);
	k_msleep(30);
	zassert_equal(g_gs.past_calls, 1);

	/* ...which sends PAST again after its retry delay (1000ms), not its 3000ms timeout. */
	g_gs.past_err = 0;
	asst_gate_tick();
	k_msleep(30);
	zassert_equal(g_gs.past_calls, 1, "retried before the retry delay");
	k_msleep(1000);
	asst_gate_tick();
	k_msleep(30);
	zassert_equal(g_gs.past_calls, 2);
	zassert_equal(g_gs.last_past_svc[0], 0x0300u);
}

ZTEST(asst_gate_tests, test_offline_bud_rotates_to_second_bonded_bud)
{
	if (!IS_ENABLED(CONFIG_ABISA_ASST_GATE)) {
		ztest_test_skip();
	}

	bt_addr_le_from_str("11:22:33:44:55:00", "random", &g_gs.bonds[0]);
	bt_addr_le_from_str("11:22:33:44:55:01", "random", &g_gs.bonds[1]);
	g_gs.n_bonds = 2;

	/* First connect tries bonded bud 0 (offline in charging case) with bounded timeout. */
	zassert_equal(asst_gate_buds_connect(), 0);
	zassert_equal(g_gs.create_calls, 1);
	zassert_true(bt_addr_le_eq(&g_gs.last_create_peer, &g_gs.bonds[0]));
	zassert_true(g_gs.last_create_timeout > 0u);

	/*
	 * The connection interval shares no factor with the 7.5 or 10ms ISO
	 * intervals or the 100ms PA interval (6, 8 and 80 x 1.25ms), so the
	 * connection events can't stay on the BIG's events.
	 */
	uint16_t iv = g_gs.last_create_interval;

	zassert_true(iv % 2 != 0 && iv % 3 != 0 && iv % 5 != 0, "interval %u", iv);

	/* Bud 0 initiation times out; next connect attempt MUST rotate to bud 1! */
	fake_fire_connected(&g_gs.conns[0], BT_HCI_ERR_UNKNOWN_CONN_ID);
	zassert_equal(g_gs.active_conn_refs, 0);

	zassert_equal(asst_gate_buds_connect(), 0);
	zassert_equal(g_gs.create_calls, 2);
	zassert_true(bt_addr_le_eq(&g_gs.last_create_peer, &g_gs.bonds[1]));

	/* Clean up bud 1 ref. */
	fake_fire_connected(&g_gs.conns[0], BT_HCI_ERR_UNKNOWN_CONN_ID);
	zassert_equal(g_gs.active_conn_refs, 0);
}

ZTEST(asst_gate_tests, test_reads_receive_states_and_adopts_a_held_source)
{
	if (!IS_ENABLED(CONFIG_ABISA_ASST_GATE)) {
		ztest_test_skip();
	}

	/* The assistant has its broadcast before the bud links. */
	asst_gate_source(true);
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:20 random"), 0);
	struct bt_conn *c0 = &g_gs.conns[0];

	fake_fire_connected(c0, 0);
	fake_fire_security(c0, BT_SECURITY_L2, BT_SECURITY_ERR_SUCCESS);

	/* The bud holds our source from an earlier link: the assistant read it during
	 * discovery but reported nothing, and refuses Add Source as a duplicate. */
	g_gs.add_src_err = -EINVAL;
	g_gs.read_busy = 1;
	g_gs.bass_cb->discover(c0, 0, 2);
	k_msleep(30);
	zassert_equal(g_gs.add_src_calls, 1);

	/* The gate reads both receive states, waiting while the assistant is busy. */
	k_msleep(400);
	zassert_true(g_gs.read_calls >= 2);
	zassert_equal(g_gs.read_idx[0], 0);
	zassert_equal(g_gs.read_idx[1], 1);

	/* The read reports the held source: the gate adopts it and adds nothing more. */
	struct bt_bap_scan_delegator_recv_state st = {
		.src_id = 7u,
		.broadcast_id = 0x123456u,
		.pa_sync_state = BT_BAP_PA_STATE_SYNCED,
		.num_subgroups = 1u,
		.subgroups = {{.bis_sync = 0x01u}},
	};

	g_gs.bass_cb->recv_state(c0, 0, &st);
	int adds = g_gs.add_src_calls;

	k_msleep(1200);
	asst_gate_tick();
	k_msleep(30);
	zassert_equal(g_gs.add_src_calls, adds);

	/* And a tamper alert reaches the adopted source. */
	asst_gate_alert();
	k_msleep(30);
	zassert_equal(g_gs.mod_src_calls, 1);
	zassert_equal(g_gs.last_mod_bis[0], 0u);
}

ZTEST(asst_gate_tests, test_create_watchdog_holds_conn_ref_during_disconnect)
{
	if (!IS_ENABLED(CONFIG_ABISA_ASST_GATE)) {
		ztest_test_skip();
	}

	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:40 random"), 0);
	struct bt_conn *c0 = &g_gs.conns[0];

	zassert_equal(g_gs.active_conn_refs, 1);
	zassert_equal(c0->refs, 1);

	/* Watchdog cancels a stalled create while holding an extra bt_conn_ref(). */
	k_msleep(2600);
	asst_gate_tick();
	zassert_equal(g_gs.disconnect_calls, 1);
	zassert_equal(g_gs.last_disconnect_refs, 2);
	zassert_equal(c0->refs, 1);
	zassert_equal(g_gs.active_conn_refs, 1);

	fake_fire_connected(c0, BT_HCI_ERR_UNKNOWN_CONN_ID);
	zassert_equal(g_gs.active_conn_refs, 0);
}

ZTEST(asst_gate_tests, test_connect_defers_sync_resume_and_backs_off_while_scanning)
{
	if (!IS_ENABLED(CONFIG_ABISA_ASST_GATE)) {
		ztest_test_skip();
	}

	g_gs.sync_state = ASST_SCANNING;
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:50 random"), 0);
	struct bt_conn *c0 = &g_gs.conns[0];

	/* Do not call asst_sync_start() while bt_conn_le_create() is still pending. */
	zassert_equal(g_gs.sync_start_calls, 0);
	fake_fire_connected(c0, BT_HCI_ERR_UNKNOWN_CONN_ID);
	zassert_equal(g_gs.sync_start_calls, 1);
	zassert_equal(g_gs.active_conn_refs, 0);

	/* First tick schedules reconnect with 20 s backoff while scanning. */
	asst_gate_tick();
	zassert_equal(g_gs.create_calls, 2);
	fake_fire_connected(c0, BT_HCI_ERR_UNKNOWN_CONN_ID);
	zassert_equal(g_gs.active_conn_refs, 0);

	/* After 5 s (> normal 3 s reconnect, < 20 s scan backoff): no retry yet. */
	k_msleep(5000);
	asst_gate_tick();
	zassert_equal(g_gs.create_calls, 2);

	/* After 21 s total: reconnect retries. */
	k_msleep(16000);
	asst_gate_tick();
	zassert_equal(g_gs.create_calls, 3);
	fake_fire_connected(c0, BT_HCI_ERR_UNKNOWN_CONN_ID);
	zassert_equal(g_gs.active_conn_refs, 0);
}

static void on_create_connected_ok(struct bt_conn *conn)
{
	fake_fire_connected(conn, 0);
}

static void on_create_connected_then_disc(struct bt_conn *conn)
{
	fake_fire_connected(conn, 0);
	fake_fire_disconnected(conn, BT_HCI_ERR_CONN_TIMEOUT);
}

static void on_create_connected_fail(struct bt_conn *conn)
{
	fake_fire_connected(conn, BT_HCI_ERR_UNKNOWN_CONN_ID);
}

ZTEST(asst_gate_tests, test_early_connected_during_le_create_ownership)
{
	if (!IS_ENABLED(CONFIG_ABISA_ASST_GATE)) {
		ztest_test_skip();
	}

	/* Case A: connected(0) fires on BT RX before bt_conn_le_create() returns.
	 * Security escalation is offloaded to sec_work (never inline in connected()). */
	g_gs.on_create = on_create_connected_ok;
	k_sched_lock();
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:60 random"), 0);
	int sec_inline = g_gs.security_calls;

	k_sched_unlock();
	zassert_equal(sec_inline, 0, "bt_conn_set_security called inline inside connected()");
	k_msleep(20);
	zassert_equal(g_gs.active_conn_refs, 1);
	zassert_equal(g_gs.security_calls, 1);
	fake_fire_disconnected(&g_gs.conns[0], BT_HCI_ERR_REMOTE_USER_TERM_CONN);
	zassert_equal(g_gs.active_conn_refs, 0);

	/* Case B: connected(0) + disconnected() both fire before bt_conn_le_create() returns. */
	before_each(NULL);
	g_gs.on_create = on_create_connected_then_disc;
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:61 random"), 0);
	k_msleep(20);
	zassert_equal(g_gs.security_calls, 0);
	zassert_equal(g_gs.active_conn_refs, 0);

	/* Case C: connected(err != 0) fires before bt_conn_le_create() returns. */
	before_each(NULL);
	g_gs.on_create = on_create_connected_fail;
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:62 random"), 0);
	zassert_equal(g_gs.active_conn_refs, 0);
}

static void on_create_forget_only(struct bt_conn *conn)
{
	ARG_UNUSED(conn);
	zassert_equal(asst_gate_buds_forget(), 0);
}

static void on_create_forget_and_fail(struct bt_conn *conn)
{
	zassert_equal(asst_gate_buds_forget(), 0);
	fake_fire_connected(conn, BT_HCI_ERR_UNKNOWN_CONN_ID);
}

static void on_create_forget_and_repair(struct bt_conn *conn)
{
	ARG_UNUSED(conn);
	g_gs.on_create = NULL;
	zassert_equal(asst_gate_buds_forget(), 0);
	/* create_calling is still true, so re-pair saves slot 0 and returns -EBUSY instead of
	 * launching an illegal concurrent bt_conn_le_create(). */
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:73 random"), -EBUSY);
}

static void on_create_conn_forget_disc(struct bt_conn *conn)
{
	fake_fire_connected(conn, 0);
	zassert_equal(asst_gate_buds_forget(), 0);
	fake_fire_disconnected(conn, BT_HCI_ERR_LOCALHOST_TERM_CONN);
}

static void on_create_forget_same_addr(struct bt_conn *conn)
{
	ARG_UNUSED(conn);
	g_gs.on_create = NULL;
	zassert_equal(asst_gate_buds_forget(), 0);
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:74 random"), -EBUSY);
}

ZTEST(asst_gate_tests, test_forget_during_le_create)
{
	if (!IS_ENABLED(CONFIG_ABISA_ASST_GATE)) {
		ztest_test_skip();
	}

	/* Case A: forget() runs while bt_conn_le_create() is pending -> parks, disconnects,
	 * resumes sync scan, and unrefs when async connected(err) arrives. */
	g_gs.sync_state = ASST_SCANNING;
	g_gs.on_create = on_create_forget_only;
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:70 random"), 0);
	zassert_equal(g_gs.disconnect_calls, 1);
	zassert_equal(g_gs.sync_start_calls, 1);
	zassert_equal(g_gs.active_conn_refs, 1);
	fake_fire_connected(&g_gs.conns[0], BT_HCI_ERR_UNKNOWN_CONN_ID);
	zassert_equal(g_gs.active_conn_refs, 0);

	/* Case B: forget() + connected(err != 0) both fire during create -> bt_conn_disconnect()
	 * returns -ENOTCONN, so connect_bud() unparks closing[] and drops the ref immediately. */
	before_each(NULL);
	g_gs.sync_state = ASST_SCANNING;
	g_gs.on_create = on_create_forget_and_fail;
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:71 random"), 0);
	zassert_equal(g_gs.sync_start_calls, 1);
	zassert_equal(g_gs.active_conn_refs, 0);

	/* Case C: forget() + immediate re-pair with a new address during create -> stale create
	 * cancels without disturbing slot 0, and once c0 finishes, connect_next connects EE:73. */
	before_each(NULL);
	g_gs.sync_state = ASST_SCANNING;
	g_gs.on_create = on_create_forget_and_repair;
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:72 random"), 0);
	zassert_equal(g_gs.disconnect_calls, 1);
	zassert_equal(g_gs.conns[0].refs, 1);
	fake_fire_connected(&g_gs.conns[0], BT_HCI_ERR_UNKNOWN_CONN_ID);
	zassert_equal(g_gs.conns[0].refs, 0);
	zassert_equal(asst_gate_buds_connect(), 0);
	zassert_equal(g_gs.create_calls, 2);
	fake_fire_connected(&g_gs.conns[0], BT_HCI_ERR_UNKNOWN_CONN_ID);
	zassert_equal(g_gs.active_conn_refs, 0);

	/* Case D: connected(0) -> forget() -> disconnected() ALL fire before
	 * bt_conn_le_create() returns -> caller ref keeps conn alive; 0 double-unref / UAF. */
	before_each(NULL);
	g_gs.sync_state = ASST_SCANNING;
	g_gs.on_create = on_create_conn_forget_disc;
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:75 random"), 0);
	k_msleep(20);
	zassert_equal(g_gs.active_conn_refs, 0);
	zassert_equal(g_gs.security_calls, 0);

	/* Case E: forget() + same-address re-pair during create -> stale create disconnects
	 * cleanly without dropping the initiating ref or double-unreffing on connected(err). */
	before_each(NULL);
	g_gs.sync_state = ASST_SCANNING;
	g_gs.on_create = on_create_forget_same_addr;
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:74 random"), 0);
	zassert_equal(g_gs.disconnect_calls, 1);
	zassert_equal(g_gs.active_conn_refs, 1);
	fake_fire_connected(&g_gs.conns[0], BT_HCI_ERR_UNKNOWN_CONN_ID);
	zassert_equal(g_gs.active_conn_refs, 0);
}

ZTEST(asst_gate_tests, test_security_failure_disconnect_async_watchdog_and_buds_scan)
{
	if (!IS_ENABLED(CONFIG_ABISA_ASST_GATE)) {
		ztest_test_skip();
	}

	/* asst_gate_creating() tracks initiation and security failure disconnects async. */
	zassert_false(asst_gate_creating());
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:80 random"), 0);
	zassert_true(asst_gate_creating());
	struct bt_conn *c0 = &g_gs.conns[0];

	fake_fire_connected(c0, 0);
	zassert_false(asst_gate_creating());
	k_msleep(20);
	zassert_equal(g_gs.security_calls, 1);

	k_sched_lock();
	fake_fire_security(c0, BT_SECURITY_L1, BT_SECURITY_ERR_PIN_OR_KEY_MISSING);
	int disc_inline = g_gs.disconnect_calls;

	k_sched_unlock();
	zassert_equal(disc_inline, 0, "bt_conn_disconnect called inline in security_changed()");
	k_msleep(20);
	zassert_equal(g_gs.disconnect_calls, 1);
	fake_fire_disconnected(c0, BT_HCI_ERR_LOCALHOST_TERM_CONN);
	zassert_equal(g_gs.active_conn_refs, 0);

	/* Watchdog clears stale creating slot on -ENOTCONN and resumes sync scan. */
	before_each(NULL);
	g_gs.sync_state = ASST_SCANNING;
	zassert_equal(asst_gate_buds_pair("AA:BB:CC:DD:EE:81 random"), 0);
	zassert_true(asst_gate_creating());
	g_gs.disconnect_err = -ENOTCONN;
	k_msleep(2600);
	asst_gate_tick();
	zassert_false(asst_gate_creating());
	zassert_equal(g_gs.active_conn_refs, 0);
	zassert_equal(g_gs.sync_start_calls, 1);

	/* Buds scan delegates start/stop to sync.c's single scan owner. */
	zassert_equal(asst_gate_buds_scan(true), 0);
	zassert_equal(g_gs.buds_scan_calls, 1);
	zassert_true(g_gs.last_buds_scan);
	zassert_equal(asst_gate_buds_scan(false), 0);
	k_msleep(20);
	zassert_equal(g_gs.buds_scan_calls, 2);
	zassert_false(g_gs.last_buds_scan);
}
