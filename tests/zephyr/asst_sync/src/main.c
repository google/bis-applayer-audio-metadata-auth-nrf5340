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

#include <zephyr/bluetooth/audio/audio.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/ztest.h>

#include "asst.h"
#include "stubs.h"

static void build_baa_adv(struct net_buf_simple *buf, uint32_t bid, const char *name)
{
	net_buf_simple_reset(buf);
	/* Broadcast Audio Announcement (UUID 0x1852 + 24-bit Broadcast_ID). */
	net_buf_simple_add_u8(buf, 6u);
	net_buf_simple_add_u8(buf, BT_DATA_SVC_DATA16);
	net_buf_simple_add_le16(buf, BT_UUID_BROADCAST_AUDIO_VAL);
	net_buf_simple_add_le24(buf, bid);
	if (name != NULL) {
		size_t nl = strlen(name);

		net_buf_simple_add_u8(buf, (uint8_t)(nl + 1u));
		net_buf_simple_add_u8(buf, BT_DATA_BROADCAST_NAME);
		net_buf_simple_add_mem(buf, name, nl);
	}
}

static void build_base_pa(struct net_buf_simple *buf)
{
	net_buf_simple_reset(buf);
	net_buf_simple_add_u8(buf, 4u);
	net_buf_simple_add_u8(buf, BT_DATA_SVC_DATA16);
	net_buf_simple_add_le16(buf, BT_UUID_BASIC_AUDIO_VAL);
	net_buf_simple_add_u8(buf, 0u);
}

static void noop_print(void *ctx, const char *fmt, ...)
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(fmt);
}

static void before_each(void *fixture)
{
	ARG_UNUSED(fixture);
	asst_sync_stubs_reset();
	zassert_equal(asst_sync_init(), 0);
	asst_sync_target_default();
	k_msleep(30);
}

ZTEST_SUITE(asst_sync_tests, NULL, NULL, before_each, NULL, NULL);

ZTEST(asst_sync_tests, test_full_sync_pipeline_and_retarget_serialization)
{
	NET_BUF_SIMPLE_DEFINE(adv, 64);
	NET_BUF_SIMPLE_DEFINE(pa_buf, 32);
	bt_addr_le_t peer = {.type = BT_ADDR_LE_RANDOM, .a = {.val = {1, 2, 3, 4, 5, 6}}};
	struct bt_le_scan_recv_info sinfo = {
		.addr = &peer,
		.sid = 1u,
		.interval = 80u, /* 100ms */
	};

	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);
	zassert_equal(asst_sync_state(), ASST_SCANNING);

	/* Non-matching broadcast name is ignored; matching name creates PA sync. */
	build_baa_adv(&adv, 0x223344u, "other broadcast");
	g_ss.scan_cb->recv(&sinfo, &adv);
	zassert_equal(g_ss.pa_create_calls, 0);

	build_baa_adv(&adv, 0x556677u, "abisa TX demo");
	/* PA sync create is offloaded out of scan_recv() (BT RX) onto syswq. */
	k_sched_lock();
	g_ss.scan_cb->recv(&sinfo, &adv);
	int create_inline = g_ss.pa_create_calls;

	k_sched_unlock();
	zassert_equal(create_inline, 0, "bt_le_per_adv_sync_create called inline in scan_recv()");
	k_msleep(30);
	zassert_equal(g_ss.pa_create_calls, 1);
	zassert_equal(asst_sync_state(), ASST_PA_SYNCING);
	/* asst_sync_pa() returns NULL until ASST_PA_SYNCED. */
	zassert_is_null(asst_sync_pa());

	/* PA synced -> scan stop offloaded to syswq -> BASE -> BIGInfo -> BIG sync -> ISO. */
	struct bt_le_per_adv_sync_synced_info synced_info = {.interval = 80u};
	int stops_before = g_ss.scan_stop_calls;

	k_sched_lock();
	g_ss.pa_cb->synced(&g_ss.fake_pa, &synced_info);
	int stop_inline = g_ss.scan_stop_calls - stops_before;

	k_sched_unlock();
	zassert_equal(stop_inline, 0, "bt_le_scan_stop called inline inside pa_synced()");
	zassert_equal(asst_sync_state(), ASST_PA_SYNCED);
	zassert_equal(asst_sync_pa(), &g_ss.fake_pa);
	k_msleep(30);
	zassert_equal(g_ss.scan_stop_calls, stops_before + 1);

	build_base_pa(&pa_buf);
	struct bt_le_per_adv_sync_recv_info rinfo = {0};

	g_ss.pa_cb->recv(&g_ss.fake_pa, &rinfo, &pa_buf);

	struct bt_iso_biginfo biginfo = {.sdu_interval = 10000u, .encryption = false};

	g_ss.pa_cb->biginfo(&g_ss.fake_pa, &biginfo);
	k_msleep(30);
	zassert_equal(g_ss.big_sync_calls, 1);
	zassert_equal(asst_sync_state(), ASST_BIG_SYNCING);

	/* Connect BIS 0 -> transitions to ASST_STREAMING and notifies asst_pipe + asst_gate. */
	g_ss.fake_big.chans[0]->ops->connected(g_ss.fake_big.chans[0]);
	zassert_equal(asst_sync_state(), ASST_STREAMING);
	zassert_equal(g_ss.stream_start_calls, 1);
	zassert_equal(g_ss.last_stream.broadcast_id, 0x556677u);
	zassert_true(g_ss.last_gate_source);

	struct asst_source snap = {0};

	asst_sync_source(&snap);
	zassert_equal(snap.broadcast_id, 0x556677u);
	zassert_equal(snap.synced_bis, 1u);

	/* Streaming PA + ISO SDU forward into asst_pipe. */
	build_base_pa(&pa_buf);
	g_ss.pa_cb->recv(&g_ss.fake_pa, &rinfo, &pa_buf);
	zassert_equal(g_ss.pipe_pa_calls, 1);

	NET_BUF_POOL_FIXED_DEFINE(iso_pool, 1, 16, 0, NULL);
	struct net_buf *ibuf = net_buf_alloc(&iso_pool, K_NO_WAIT);
	struct bt_iso_recv_info iinfo = {.ts = 1000u, .seq_num = 1u, .flags = BT_ISO_FLAGS_VALID};

	net_buf_add_u8(ibuf, 0x42u);
	g_ss.fake_big.chans[0]->ops->recv(g_ss.fake_big.chans[0], &iinfo, ibuf);
	net_buf_unref(ibuf);
	zassert_equal(g_ss.pipe_sdu_calls, 1);

	asst_sync_scan_status(noop_print, NULL);

	/* Retarget by ID from shell thread -> serialized on retarget_work:
	 * terminates BIG once, deletes PA sync once, stops stream, and restarts scan. */
	asst_sync_set_target("", true, 0xabcdefu);
	char tstr[48];

	asst_sync_target_str(tstr, sizeof(tstr));
	zassert_equal(strcmp(tstr, "id abcdef"), 0);
	k_msleep(40);
	zassert_equal(g_ss.big_term_calls, 1);
	zassert_equal(g_ss.pa_delete_calls, 1);
	zassert_equal(g_ss.stream_stop_calls, 1);
	zassert_false(g_ss.last_gate_source);
	zassert_equal(asst_sync_state(), ASST_SCANNING);

	/* Late stale pa_term / iso_disconnected callbacks after retarget must NOT double-act. */
	struct bt_le_per_adv_sync_term_info tinfo = {.reason = 0x08u};

	g_ss.pa_cb->term(&g_ss.fake_pa, &tinfo);
	g_ss.fake_big.chans[0]->ops->disconnected(g_ss.fake_big.chans[0], 0x08u);
	zassert_equal(g_ss.big_term_calls, 1);
	zassert_equal(g_ss.pa_delete_calls, 1);
	zassert_equal(g_ss.stream_stop_calls, 1);
}

static void build_non_baa_adv(struct net_buf_simple *buf)
{
	net_buf_simple_reset(buf);
	net_buf_simple_add_u8(buf, 2u);
	net_buf_simple_add_u8(buf, BT_DATA_FLAGS);
	net_buf_simple_add_u8(buf, BT_LE_AD_GENERAL);
}

static void wait_for_scan_stops(int want_stops, int max_ms)
{
	for (int elapsed = 0; elapsed < max_ms && g_ss.scan_stop_calls < want_stops;
	     elapsed += 200) {
		k_msleep(200);
	}
}

static void wait_for_reboots(int want_reboots, int max_ms)
{
	for (int elapsed = 0; elapsed < max_ms && g_ss.reboot_calls < want_reboots;
	     elapsed += 200) {
		k_msleep(200);
	}
}

ZTEST(asst_sync_tests, test_scan_watchdog_single_stall_and_report_reset)
{
	NET_BUF_SIMPLE_DEFINE(adv, 32);
	bt_addr_le_t peer = {.type = BT_ADDR_LE_RANDOM, .a = {.val = {9, 8, 7, 6, 5, 4}}};
	struct bt_le_scan_recv_info sinfo = {.addr = &peer, .sid = 0u, .interval = 0u};

	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);
	zassert_equal(asst_sync_state(), ASST_SCANNING);

	/* abisa scanstall triggers 1 restart without rebooting. */
	int base_stops = g_ss.scan_stop_calls;

	zassert_equal(asst_sync_scan_stall_test(), 0);
	zassert_equal(g_ss.scan_stop_calls, base_stops + 1);
	wait_for_scan_stops(base_stops + 2, 14000);
	k_msleep(100);
	zassert_equal(g_ss.scan_stop_calls, base_stops + 2);
	zassert_equal(g_ss.reboot_calls, 0);
	zassert_equal(asst_sync_state(), ASST_SCANNING);
	zassert_not_null(strstr(g_ss.last_sync_log, "act=restart"));
	zassert_not_null(strstr(g_ss.last_sync_log, "consec=1"));

	/* Any advertising report resets the consecutive-stall counter. */
	build_non_baa_adv(&adv);
	g_ss.scan_cb->recv(&sinfo, &adv);

	if (CONFIG_ABISA_ASST_SCAN_STALL_REBOOT > 1) {
		base_stops = g_ss.scan_stop_calls;
		wait_for_scan_stops(base_stops + (CONFIG_ABISA_ASST_SCAN_STALL_REBOOT - 1), 70000);
		k_msleep(100);
		zassert_equal(g_ss.scan_stop_calls,
			      base_stops + (CONFIG_ABISA_ASST_SCAN_STALL_REBOOT - 1));
		zassert_equal(g_ss.reboot_calls, 0);
	}
}

ZTEST(asst_sync_tests, test_scan_watchdog_reboots_after_consecutive_stalls)
{
	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);
	zassert_equal(asst_sync_state(), ASST_SCANNING);

	int base_stops = g_ss.scan_stop_calls;

	if (CONFIG_ABISA_ASST_SCAN_STALL_REBOOT == 0) {
		/* Cap disabled: repeated stalls keep restarting without rebooting. */
		wait_for_scan_stops(base_stops + 8, 95000);
		k_msleep(100);
		zassert_equal(g_ss.scan_stop_calls, base_stops + 8);
		zassert_equal(g_ss.reboot_calls, 0);
		return;
	}

	/* Controller answers HCI (hci_err == 0), yet emits 0 advertising reports. */
	int restarts_before_reboot = CONFIG_ABISA_ASST_SCAN_STALL_REBOOT - 1;

	wait_for_scan_stops(base_stops + restarts_before_reboot, 70000);
	k_msleep(100);
	zassert_equal(g_ss.scan_stop_calls, base_stops + restarts_before_reboot);
	zassert_equal(g_ss.reboot_calls, 0);

	/* Next stall hits the cap and triggers a cold reboot without another restart. */
	char want_n[16];

	snprintf(want_n, sizeof(want_n), "n=%u", (unsigned int)CONFIG_ABISA_ASST_SCAN_STALL_REBOOT);
	wait_for_reboots(1, 15000);
	zassert_true(g_ss.reboot_calls >= 1);
	zassert_equal(g_ss.scan_stop_calls, base_stops + restarts_before_reboot);
	zassert_not_null(strstr(g_ss.last_reboot_log, "scan=stalled act=reboot why=no_reports"));
	zassert_not_null(strstr(g_ss.last_reboot_log, want_n));
}

ZTEST(asst_sync_tests, test_scan_watchdog_resets_streak_on_target_and_pa_sync)
{
	if (CONFIG_ABISA_ASST_SCAN_STALL_REBOOT < 3) {
		ztest_test_skip();
	}
	NET_BUF_SIMPLE_DEFINE(adv, 64);
	bt_addr_le_t peer = {.type = BT_ADDR_LE_RANDOM, .a = {.val = {1, 3, 5, 7, 9, 11}}};
	struct bt_le_scan_recv_info sinfo = {.addr = &peer, .sid = 1u, .interval = 80u};
	struct bt_le_per_adv_sync_synced_info synced_info = {.interval = 80u};
	struct bt_le_per_adv_sync_term_info tinfo = {.reason = 0x08u};
	int pre = CONFIG_ABISA_ASST_SCAN_STALL_REBOOT - 2;

	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);

	/* Stalls followed by retargeting (with 0 scan reports) resets the streak. */
	int base_stops = g_ss.scan_stop_calls;

	wait_for_scan_stops(base_stops + pre, pre * 14000);
	k_msleep(100);
	zassert_equal(g_ss.reboot_calls, 0);

	asst_sync_set_target("", true, 0x112233u);
	k_msleep(50);
	zassert_equal(asst_sync_state(), ASST_SCANNING);

	base_stops = g_ss.scan_stop_calls;
	wait_for_scan_stops(base_stops + (CONFIG_ABISA_ASST_SCAN_STALL_REBOOT - 1), 70000);
	k_msleep(100);
	zassert_equal(g_ss.reboot_calls, 0);

	/* Syncing to PA and later losing PA starts a fresh stall budget. */
	build_baa_adv(&adv, 0x112233u, "target");
	g_ss.scan_cb->recv(&sinfo, &adv);
	k_msleep(30);
	zassert_equal(asst_sync_state(), ASST_PA_SYNCING);
	g_ss.pa_cb->synced(&g_ss.fake_pa, &synced_info);
	zassert_equal(asst_sync_state(), ASST_PA_SYNCED);
	g_ss.pa_cb->term(&g_ss.fake_pa, &tinfo);
	k_msleep(200);
	zassert_equal(asst_sync_state(), ASST_SCANNING);

	base_stops = g_ss.scan_stop_calls;
	wait_for_scan_stops(base_stops + (CONFIG_ABISA_ASST_SCAN_STALL_REBOOT - 1), 70000);
	k_msleep(100);
	zassert_equal(g_ss.reboot_calls, 0);

	wait_for_reboots(1, 15000);
	zassert_true(g_ss.reboot_calls >= 1);
}

ZTEST(asst_sync_tests, test_scan_watchdog_hci_error_reboots_immediately)
{
	g_ss.hci_err = -EIO;
	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);
	zassert_equal(asst_sync_state(), ASST_SCANNING);

	int base_stops = g_ss.scan_stop_calls;

	wait_for_reboots(1, 15000);
	zassert_true(g_ss.reboot_calls >= 1);
	zassert_equal(g_ss.scan_stop_calls, base_stops + 1);
	zassert_not_null(strstr(g_ss.last_reboot_log, "scan=stalled act=reboot why=controller"));
}

ZTEST(asst_sync_tests, test_scan_watchdog_pa_create_stuck_restarts_and_reboots)
{
	NET_BUF_SIMPLE_DEFINE(adv, 64);
	bt_addr_le_t peer = {.type = BT_ADDR_LE_RANDOM, .a = {.val = {2, 4, 6, 8, 10, 12}}};
	struct bt_le_scan_recv_info sinfo = {.addr = &peer, .sid = 1u, .interval = 80u};

	g_ss.pa_create_err = -EIO;
	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);
	zassert_equal(asst_sync_state(), ASST_SCANNING);

	int base_stops = g_ss.scan_stop_calls;

	/* Target keeps advertising every 100ms while PA sync create fails:
	 * 2 restarts (~10 s, ~21 s) then cold reboot on the 3rd stuck window (~32 s). */
	for (int i = 0; i < 400 && g_ss.reboot_calls == 0; i++) {
		build_baa_adv(&adv, 0x556677u, "abisa TX demo");
		g_ss.scan_cb->recv(&sinfo, &adv);
		k_msleep(100);
	}
	zassert_true(g_ss.reboot_calls >= 1);
	zassert_equal(g_ss.scan_stop_calls, base_stops + 2);
	zassert_not_null(strstr(g_ss.last_reboot_log, "pa=create_stuck err=-5 act=reboot n=3"));
}

ZTEST(asst_sync_tests, test_scan_watchdog_pa_create_error_clears_when_target_leaves)
{
	NET_BUF_SIMPLE_DEFINE(adv, 64);
	bt_addr_le_t peer = {.type = BT_ADDR_LE_RANDOM, .a = {.val = {2, 4, 6, 8, 10, 13}}};
	struct bt_le_scan_recv_info sinfo = {.addr = &peer, .sid = 1u, .interval = 80u};

	g_ss.pa_create_err = -EIO;
	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);
	int base_stops = g_ss.scan_stop_calls;

	/* Brief burst of failed creates, then target disappears while ambient ads continue. */
	for (int i = 0; i < 3; i++) {
		build_baa_adv(&adv, 0x556677u, "abisa TX demo");
		g_ss.scan_cb->recv(&sinfo, &adv);
		k_msleep(100);
	}
	zassert_equal(g_ss.pa_create_calls, 3);
	for (int i = 0; i < 30; i++) {
		build_non_baa_adv(&adv);
		g_ss.scan_cb->recv(&sinfo, &adv);
		k_msleep(500);
	}
	zassert_equal(g_ss.scan_stop_calls, base_stops);
	zassert_equal(g_ss.reboot_calls, 0);
}

ZTEST(asst_sync_tests, test_pa_and_big_create_timeouts)
{
	NET_BUF_SIMPLE_DEFINE(adv, 64);
	NET_BUF_SIMPLE_DEFINE(pa_buf, 32);
	bt_addr_le_t peer = {.type = BT_ADDR_LE_RANDOM, .a = {.val = {3, 4, 5, 6, 7, 8}}};
	struct bt_le_scan_recv_info sinfo = {.addr = &peer, .sid = 1u, .interval = 80u};

	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);

	/* PA sync create that never establishes must time out, delete sync, and rescan. */
	build_baa_adv(&adv, 0x556677u, "abisa TX demo");
	g_ss.scan_cb->recv(&sinfo, &adv);
	k_msleep(30);
	zassert_equal(asst_sync_state(), ASST_PA_SYNCING);
	for (int ms = 0; ms < CONFIG_ABISA_ASST_PA_TIMEOUT_MS + 5000 && g_ss.pa_delete_calls == 0;
	     ms += 200) {
		k_msleep(200);
	}
	zassert_equal(g_ss.pa_delete_calls, 1);
	zassert_not_null(strstr(g_ss.last_sync_log, "pa=create_timeout"));
	k_msleep(50);
	zassert_equal(asst_sync_state(), ASST_SCANNING);

	/* BIG sync create that never connects must time out, terminate BIG, and stay PA synced
	 * without spurious big=lost / stream_stop from synchronous 0x16 disconnect callback. */
	build_baa_adv(&adv, 0x556677u, "abisa TX demo");
	g_ss.scan_cb->recv(&sinfo, &adv);
	k_msleep(30);
	struct bt_le_per_adv_sync_synced_info synced_info = {.interval = 80u};
	struct bt_le_per_adv_sync_recv_info rinfo = {0};
	struct bt_iso_biginfo biginfo = {.sdu_interval = 10000u, .encryption = false};

	g_ss.pa_cb->synced(&g_ss.fake_pa, &synced_info);
	build_base_pa(&pa_buf);
	g_ss.pa_cb->recv(&g_ss.fake_pa, &rinfo, &pa_buf);
	g_ss.pa_cb->biginfo(&g_ss.fake_pa, &biginfo);
	k_msleep(30);
	zassert_equal(asst_sync_state(), ASST_BIG_SYNCING);
	for (int ms = 0; ms < CONFIG_ABISA_ASST_BIG_TIMEOUT_MS + 5000 && g_ss.big_term_calls == 0;
	     ms += 200) {
		k_msleep(200);
	}
	zassert_equal(g_ss.big_term_calls, 1);
	zassert_equal(g_ss.stream_stop_calls, 0);
	zassert_equal(asst_sync_state(), ASST_PA_SYNCED);
	zassert_not_null(strstr(g_ss.last_sync_log, "big=create_timeout"));

	/* Genuine 0x16 (e.g. ISO data-path setup failure) on the active big_gen MUST still abort
	 * ASST_BIG_SYNCING -> ASST_PA_SYNCED and log big=lost reason=0x16. */
	g_ss.pa_cb->biginfo(&g_ss.fake_pa, &biginfo);
	k_msleep(30);
	zassert_equal(asst_sync_state(), ASST_BIG_SYNCING);
	g_ss.fake_big.chans[0]->ops->disconnected(g_ss.fake_big.chans[0],
						  BT_HCI_ERR_LOCALHOST_TERM_CONN);
	zassert_equal(asst_sync_state(), ASST_PA_SYNCED);
	zassert_equal(g_ss.stream_stop_calls, 1);
	zassert_not_null(strstr(g_ss.last_sync_log, "big=lost reason=0x16"));
}

ZTEST(asst_sync_tests, test_scan_start_error_cap_and_ebusy_exemption)
{
	/* Start from ASST_IDLE so scan_work_fn exercises bt_le_scan_start() failures directly. */
	asst_sync_stubs_reset();
	zassert_equal(asst_sync_init(), 0);
	/* -EBUSY while gate is creating a bud link is exempt from the start-error reboot cap. */
	g_ss.gate_creating = true;
	g_ss.scan_start_err = -EBUSY;
	zassert_equal(asst_sync_start(), 0);
	int wait_s = CONFIG_ABISA_ASST_SCAN_STALL_REBOOT > 0
			     ? CONFIG_ABISA_ASST_SCAN_STALL_REBOOT * 10 + 5
			     : 20;

	k_msleep(wait_s * 1000);
	zassert_equal(g_ss.reboot_calls, 0);
	zassert_true(g_ss.scan_start_calls >= 15);

	/* -EBUSY when gate is NOT creating is bounded by the same start-error reboot cap. */
	if (CONFIG_ABISA_ASST_SCAN_STALL_REBOOT > 0) {
		asst_sync_stubs_reset();
		zassert_equal(asst_sync_init(), 0);
		g_ss.gate_creating = false;
		g_ss.scan_start_err = -EBUSY;
		zassert_equal(asst_sync_start(), 0);
		wait_for_reboots(1, (CONFIG_ABISA_ASST_SCAN_STALL_REBOOT * 10 + 5) * 1000);
		zassert_equal(g_ss.reboot_calls, 1);
		zassert_equal(g_ss.scan_start_calls, CONFIG_ABISA_ASST_SCAN_STALL_REBOOT * 10);
		zassert_not_null(strstr(g_ss.last_reboot_log, "scan=error act=reboot why=start_err"));
	}

	/* Repeated non-EBUSY errors reboot at CONFIG_ABISA_ASST_SCAN_STALL_REBOOT * 10. */
	asst_sync_stubs_reset();
	zassert_equal(asst_sync_init(), 0);
	g_ss.scan_start_err = -EIO;
	zassert_equal(asst_sync_start(), 0);
	if (CONFIG_ABISA_ASST_SCAN_STALL_REBOOT == 0) {
		k_msleep(25000);
		zassert_equal(g_ss.reboot_calls, 0);
		zassert_true(g_ss.scan_start_calls >= 20);
		return;
	}
	wait_for_reboots(1, (CONFIG_ABISA_ASST_SCAN_STALL_REBOOT * 10 + 5) * 1000);
	zassert_equal(g_ss.reboot_calls, 1);
	zassert_equal(g_ss.scan_start_calls, CONFIG_ABISA_ASST_SCAN_STALL_REBOOT * 10);
	zassert_not_null(strstr(g_ss.last_reboot_log, "scan=error act=reboot why=start_err"));
}

static void on_big_sync_early_connected(struct bt_iso_big *big)
{
	big->chans[0]->ops->connected(big->chans[0]);
}

static void on_big_sync_pa_lost(struct bt_iso_big *big)
{
	ARG_UNUSED(big);
	struct bt_le_per_adv_sync_term_info tinfo = {.reason = 0x08u};

	g_ss.pa_cb->term(&g_ss.fake_pa, &tinfo);
}

ZTEST(asst_sync_tests, test_big_sync_guards_races_and_pa_term_offload)
{
	NET_BUF_SIMPLE_DEFINE(adv, 64);
	NET_BUF_SIMPLE_DEFINE(pa_buf, 32);
	bt_addr_le_t peer = {.type = BT_ADDR_LE_RANDOM, .a = {.val = {4, 5, 6, 7, 8, 9}}};
	struct bt_le_scan_recv_info sinfo = {.addr = &peer, .sid = 1u, .interval = 80u};
	struct bt_le_per_adv_sync_synced_info synced_info = {.interval = 80u};
	struct bt_le_per_adv_sync_recv_info rinfo = {0};
	struct bt_iso_biginfo biginfo = {.sdu_interval = 10000u, .encryption = false};
	struct bt_le_per_adv_sync_term_info tinfo = {.reason = 0x08u};

	/* 1) BASE with 0 valid BIS bits in 0..30 hits the n == 0 guard cleanly. */
	g_ss.base_bis_indexes = 0x80000000u;
	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);
	build_baa_adv(&adv, 0x556677u, "abisa TX demo");
	g_ss.scan_cb->recv(&sinfo, &adv);
	k_msleep(30);
	g_ss.pa_cb->synced(&g_ss.fake_pa, &synced_info);
	build_base_pa(&pa_buf);
	g_ss.pa_cb->recv(&g_ss.fake_pa, &rinfo, &pa_buf);
	g_ss.pa_cb->biginfo(&g_ss.fake_pa, &biginfo);
	k_msleep(30);
	zassert_equal(g_ss.big_sync_calls, 0);
	zassert_equal(asst_sync_state(), ASST_PA_SYNCED);
	zassert_not_null(strstr(g_ss.last_sync_log, "big=error err=-22"));

	/* 2) bt_iso_big_sync() failure returns to ASST_PA_SYNCED and logs big=error. */
	before_each(NULL);
	g_ss.base_bis_indexes = 0x01u;
	g_ss.big_sync_err = -EIO;
	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);
	build_baa_adv(&adv, 0x556677u, "abisa TX demo");
	g_ss.scan_cb->recv(&sinfo, &adv);
	k_msleep(30);
	g_ss.pa_cb->synced(&g_ss.fake_pa, &synced_info);
	build_base_pa(&pa_buf);
	g_ss.pa_cb->recv(&g_ss.fake_pa, &rinfo, &pa_buf);
	g_ss.pa_cb->biginfo(&g_ss.fake_pa, &biginfo);
	k_msleep(30);
	zassert_equal(g_ss.big_sync_calls, 1);
	zassert_equal(asst_sync_state(), ASST_PA_SYNCED);
	zassert_not_null(strstr(g_ss.last_sync_log, "big=error err=-5"));

	/* 3) Early iso_connected() before bt_iso_big_sync() returns still transitions to
	 * ASST_STREAMING, and pa_term() offloads bt_iso_big_terminate() out of BT RX. */
	g_ss.big_sync_err = 0;
	g_ss.on_big_sync = on_big_sync_early_connected;
	g_ss.pa_cb->biginfo(&g_ss.fake_pa, &biginfo);
	k_msleep(30);
	zassert_equal(asst_sync_state(), ASST_STREAMING);
	zassert_equal(g_ss.stream_start_calls, 1);
	zassert_equal(g_ss.big_term_calls, 0);

	k_sched_lock();
	g_ss.pa_cb->term(&g_ss.fake_pa, &tinfo);
	int term_inline = g_ss.big_term_calls;

	k_sched_unlock();
	zassert_equal(term_inline, 0, "bt_iso_big_terminate called inline inside pa_term");
	k_msleep(30);
	zassert_equal(g_ss.big_term_calls, 1);

	/* 4) pa_term() firing while bt_iso_big_sync() is in flight terminates the stale BIG. */
	before_each(NULL);
	g_ss.base_bis_indexes = 0x01u;
	g_ss.on_big_sync = on_big_sync_pa_lost;
	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);
	build_baa_adv(&adv, 0x556677u, "abisa TX demo");
	g_ss.scan_cb->recv(&sinfo, &adv);
	k_msleep(30);
	g_ss.pa_cb->synced(&g_ss.fake_pa, &synced_info);
	build_base_pa(&pa_buf);
	g_ss.pa_cb->recv(&g_ss.fake_pa, &rinfo, &pa_buf);
	g_ss.pa_cb->biginfo(&g_ss.fake_pa, &biginfo);
	k_msleep(30);
	zassert_equal(g_ss.big_term_calls, 1);
}

ZTEST(asst_sync_tests, test_buds_scan_unfiltered_ownership_and_foreign_ealready)
{
	/* Foreign -EALREADY triggers stop + restart with passive unfiltered scan_param. */
	asst_sync_stubs_reset();
	zassert_equal(asst_sync_init(), 0);
	g_ss.scan_start_err_once = -EALREADY;
	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);
	zassert_equal(g_ss.scan_stop_calls, 1);
	zassert_equal(g_ss.scan_start_calls, 2);
	zassert_equal(g_ss.last_scan_param.type, BT_LE_SCAN_TYPE_PASSIVE);
	zassert_equal(g_ss.last_scan_param.options, BT_LE_SCAN_OPT_NONE);

	/* Buds scan switches to active unfiltered, and release reverts to passive unfiltered. */
	zassert_equal(asst_sync_buds_scan(true), 0);
	k_msleep(30);
	zassert_equal(g_ss.last_scan_param.type, BT_LE_SCAN_TYPE_ACTIVE);
	zassert_equal(g_ss.last_scan_param.options, BT_LE_SCAN_OPT_NONE);

	zassert_equal(asst_sync_buds_scan(false), 0);
	k_msleep(30);
	zassert_equal(g_ss.last_scan_param.type, BT_LE_SCAN_TYPE_PASSIVE);
	zassert_equal(g_ss.last_scan_param.options, BT_LE_SCAN_OPT_NONE);
}

static void on_pa_create_early_synced(struct bt_le_per_adv_sync *sync,
				      const struct bt_le_per_adv_sync_param *param)
{
	struct bt_le_per_adv_sync_synced_info sinfo = {
		.addr = &param->addr,
		.sid = param->sid,
		.interval = 80u,
	};

	g_ss.pa_cb->synced(sync, &sinfo);
}

static void on_pa_create_early_term(struct bt_le_per_adv_sync *sync,
				    const struct bt_le_per_adv_sync_param *param)
{
	struct bt_le_per_adv_sync_term_info tinfo = {
		.addr = &param->addr,
		.sid = param->sid,
		.reason = 0x3Eu,
	};

	sync->active = false;
	g_ss.pa_cb->term(sync, &tinfo);
}

ZTEST(asst_sync_tests, test_pa_create_early_synced)
{
	NET_BUF_SIMPLE_DEFINE(adv, 64);
	bt_addr_le_t peer = {.type = BT_ADDR_LE_RANDOM, .a = {.val = {9, 8, 7, 6, 5, 4}}};
	struct bt_le_scan_recv_info sinfo = {.addr = &peer, .sid = 2u, .interval = 80u};

	/* 1) Early pa_synced() firing before bt_le_per_adv_sync_create() returns must be
	 * adopted rather than dropped, and pa_create_work_fn() must keep the live sync. */
	g_ss.on_pa_create = on_pa_create_early_synced;
	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);
	build_baa_adv(&adv, 0x556677u, "abisa TX demo");
	g_ss.scan_cb->recv(&sinfo, &adv);
	k_msleep(30);
	zassert_equal(g_ss.pa_create_calls, 1);
	zassert_equal(g_ss.pa_delete_calls, 0);
	zassert_equal(asst_sync_state(), ASST_PA_SYNCED);
	zassert_equal(asst_sync_pa(), &g_ss.fake_pa);

	/* 2) Early pa_term() firing before bt_le_per_adv_sync_create() returns must not
	 * double-delete the sync and must resume scanning. */
	before_each(NULL);
	g_ss.on_pa_create = on_pa_create_early_term;
	zassert_equal(asst_sync_start(), 0);
	k_msleep(30);
	build_baa_adv(&adv, 0x556677u, "abisa TX demo");
	g_ss.scan_cb->recv(&sinfo, &adv);
	k_msleep(150);
	zassert_equal(g_ss.pa_create_calls, 1);
	zassert_equal(g_ss.pa_delete_calls, 0);
	zassert_equal(asst_sync_state(), ASST_SCANNING);
	zassert_is_null(asst_sync_pa());
}
