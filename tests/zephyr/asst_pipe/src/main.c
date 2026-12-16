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

#include <zephyr/bluetooth/iso.h>
#include <zephyr/ztest.h>

#include "abisa/abisa_builder.h"
#include "asst.h"
#include "stubs.h"

#define TEST_BID 0x123456u
#define TEST_SDU_LEN 40u

static void fill_sdu(uint32_t ord, uint8_t out[TEST_SDU_LEN])
{
	uint32_t x = (ord + 1u) * 0x9e3779b1u;

	for (size_t i = 0; i < TEST_SDU_LEN; i++) {
		x = x * 1664525u + 1013904223u;
		out[i] = (uint8_t)(x >> 16);
	}
}

static size_t build_one_payload(struct abisa_builder *b, uint32_t first_ord, uint32_t ts,
				uint8_t frames[20][TEST_SDU_LEN], uint8_t ad_out[ABISA_MAX_AD_SIZE])
{
	struct abisa_unsigned u;

	for (uint32_t i = 0; i < 20u; i++) {
		fill_sdu(first_ord + i, frames[i]);
		struct abisa_buf buf = {.p = frames[i], .len = TEST_SDU_LEN};
		int r = abisa_builder_push(b, first_ord + i, &buf);

		if (i < 19u) {
			zassert_equal(r, 0);
		} else {
			zassert_equal(r, 1);
		}
	}
	zassert_equal(abisa_builder_take(b, &u), 0);
	size_t n = abisa_builder_finalize(b, &u, TEST_BID, ts, ABISA_LAG_PRESENT | 0u, ad_out,
					 ABISA_MAX_AD_SIZE);
	zassert_true(n > 0u);
	return n;
}

static void push_frames(uint16_t base_seq, uint8_t frames[20][TEST_SDU_LEN])
{
	for (uint16_t i = 0; i < 20u; i++) {
		struct bt_iso_recv_info info = {
			.ts = (uint32_t)((base_seq + i) * 10000u),
			.seq_num = (uint16_t)(base_seq + i),
			.flags = BT_ISO_FLAGS_VALID | BT_ISO_FLAGS_TS,
		};
		asst_pipe_sdu(0u, &info, frames[i], TEST_SDU_LEN);
		k_msleep(10);
	}
}

struct status_acc {
	char buf[1024];
	size_t off;
};

static void collect_line(void *ctx, const char *fmt, ...)
{
	struct status_acc *a = ctx;
	va_list ap;

	if (a->off >= sizeof(a->buf) - 2u) {
		return;
	}
	va_start(ap, fmt);
	int n = vsnprintk(&a->buf[a->off], sizeof(a->buf) - a->off, fmt, ap);

	va_end(ap);
	if (n > 0) {
		a->off += MIN((size_t)n, sizeof(a->buf) - 1u - a->off);
		if (a->off < sizeof(a->buf) - 1u) {
			a->buf[a->off++] = '\n';
			a->buf[a->off] = '\0';
		}
	}
}

static void *suite_setup(void)
{
	asst_pipe_stubs_reset();
	asst_pipe_start();
	/* Wait for asst_thread to complete initialization and its first tick. */
	zassert_equal(k_sem_take(&g_rx_tick_sem, K_MSEC(500)), 0);
	return NULL;
}

static void before_each(void *fixture)
{
	ARG_UNUSED(fixture);
	asst_pipe_set_drop(0, 0, 0);
	asst_pipe_set_trace(false);
	asst_pipe_stream_stop();
	asst_pipe_reset();
	k_msleep(80);
	asst_pipe_stubs_reset();
}

ZTEST_SUITE(asst_pipe_tests, NULL, suite_setup, before_each, NULL, NULL);

ZTEST(asst_pipe_tests, test_crypto_config_state)
{
	if (IS_ENABLED(CONFIG_TEST_ASST_PIPE_NO_KEYS)) {
		zassert_false(asst_pipe_crypto_ok());
	} else {
		zassert_true(asst_pipe_crypto_ok());
	}
}

ZTEST(asst_pipe_tests, test_stream_verify_and_tamper_alert)
{
	if (IS_ENABLED(CONFIG_TEST_ASST_PIPE_NO_KEYS)) {
		ztest_test_skip();
	}

	struct abisa_stream s = {
		.broadcast_id = TEST_BID,
		.num_bis = 1u,
		.base_bis_count = 1u,
		.sdu_interval_us = 10000u,
		.pa_interval_us = 100000u,
	};
	struct abisa_builder b;
	struct abisa_builder_cfg bcfg = {
		.broadcast_id = TEST_BID,
		.num_bis = 1u,
		.hashes_per_bis = 4u,
	};
	static uint8_t f1[20][TEST_SDU_LEN], f2[20][TEST_SDU_LEN];
	static uint8_t f3[20][TEST_SDU_LEN], f4[20][TEST_SDU_LEN];
	uint8_t ad1[ABISA_MAX_AD_SIZE], ad2[ABISA_MAX_AD_SIZE];
	uint8_t ad3[ABISA_MAX_AD_SIZE], ad4[ABISA_MAX_AD_SIZE];

	zassert_equal(abisa_builder_init(&b, &bcfg, &g_rx_test_crypto, 1u), 0);
	size_t n1 = build_one_payload(&b, 0u, 100u, f1, ad1);
	size_t n2 = build_one_payload(&b, 20u, 101u, f2, ad2);
	size_t n3 = build_one_payload(&b, 40u, 102u, f3, ad3);
	size_t n4 = build_one_payload(&b, 60u, 103u, f4, ad4);

	asst_pipe_stream_start(&s);
	k_msleep(80);

	/* Clean payloads c=1 and c=2 verify end-to-end through sdu_q + pa_q. */
	push_frames(0u, f1);
	asst_pipe_pa(ad1, (uint16_t)n1);
	push_frames(20u, f2);
	asst_pipe_pa(ad2, (uint16_t)n2);

	zassert_equal(k_sem_take(&g_rx_payload_sem, K_MSEC(800)), 0);
	zassert_true(g_rx_stubs.payload_calls >= 1);
	zassert_true(g_rx_stubs.last_fully_verified);
	zassert_false(g_rx_stubs.last_tampered);
	zassert_equal(g_rx_stubs.alert_calls, 0);
	zassert_true(g_rx_stubs.led_pulses[1] >= 1);

	/* Corrupt one on-air frame in c=3 -> must raise alert and latch LED4 (index 3). */
	f3[2][0] ^= 0xffu;
	push_frames(40u, f3);
	asst_pipe_pa(ad3, (uint16_t)n3);
	push_frames(60u, f4);
	asst_pipe_pa(ad4, (uint16_t)n4);

	zassert_equal(k_sem_take(&g_rx_alert_sem, K_MSEC(800)), 0);
	zassert_true(g_rx_stubs.alert_calls >= 1);
	zassert_true(g_rx_stubs.led_on[3]);
}

ZTEST(asst_pipe_tests, test_queue_overflow_stop_purge_and_status)
{
	if (IS_ENABLED(CONFIG_TEST_ASST_PIPE_NO_KEYS)) {
		ztest_test_skip();
	}

	uint8_t dummy_sdu[TEST_SDU_LEN] = {0};
	uint8_t dummy_pa[16] = {0};
	struct bt_iso_recv_info info = {
		.ts = 0u,
		.seq_num = 0u,
		.flags = BT_ISO_FLAGS_VALID,
	};

	/* Hold scheduler so asst_thread cannot drain while we overflow sdu_q (32) and pa_q (4). */
	k_sched_lock();
	for (int i = 0; i < 35; i++) {
		info.seq_num = (uint16_t)i;
		asst_pipe_sdu(0u, &info, dummy_sdu, sizeof(dummy_sdu));
	}
	for (int i = 0; i < 6; i++) {
		asst_pipe_pa(dummy_pa, sizeof(dummy_pa));
	}
	k_sched_unlock();

	asst_pipe_set_drop(250u, 100u, 50u);
	k_msleep(80);

	struct status_acc acc = {0};

	asst_pipe_status(collect_line, &acc);
	zassert_not_null(strstr(acc.buf, "verifier: stopped, crypto ok"));
	zassert_not_null(strstr(acc.buf, "dropped sdu 3 pa 2"));
	zassert_not_null(strstr(acc.buf, "loss injection: sdu 250/1000, pa 100/1000"));
}

ZTEST(asst_pipe_tests, test_rapid_restart_purges_queues_stat_and_trace)
{
	if (IS_ENABLED(CONFIG_TEST_ASST_PIPE_NO_KEYS)) {
		ztest_test_skip();
	}

	struct abisa_stream s = {
		.broadcast_id = TEST_BID,
		.num_bis = 1u,
		.base_bis_count = 1u,
		.sdu_interval_us = 10000u,
		.pa_interval_us = 100000u,
	};
	struct abisa_builder b;
	struct abisa_builder_cfg bcfg = {
		.broadcast_id = TEST_BID,
		.num_bis = 1u,
		.hashes_per_bis = 4u,
	};
	static uint8_t f1[20][TEST_SDU_LEN], f2[20][TEST_SDU_LEN];
	uint8_t ad1[ABISA_MAX_AD_SIZE], ad2[ABISA_MAX_AD_SIZE], bad_ad[ABISA_MAX_AD_SIZE];

	zassert_equal(abisa_builder_init(&b, &bcfg, &g_rx_test_crypto, 10u), 0);
	size_t n1 = build_one_payload(&b, 0u, 200u, f1, ad1);
	size_t n2 = build_one_payload(&b, 20u, 201u, f2, ad2);

	/* Build a valid-signature PA for a DIFFERENT broadcast ID (stale old stream). */
	struct abisa_unsigned u_bad = {.counter = 99u};
	size_t n_bad = abisa_builder_finalize(&b, &u_bad, TEST_BID ^ 1u, 199u, 0u, bad_ad,
					     sizeof(bad_ad));

	asst_pipe_stream_start(&s);
	k_msleep(60);

	/* Positive control: wrong-BID PA on an active stream MUST raise a broadcast_id alert. */
	asst_pipe_pa(bad_ad, (uint16_t)n_bad);
	zassert_equal(k_sem_take(&g_rx_alert_sem, K_MSEC(500)), 0);
	zassert_equal(g_rx_stubs.alert_calls, 1);
	g_rx_stubs.alert_calls = 0;

	/* Pause asst_thread cleanly via a semaphore (never locking mutexes under k_sched_lock),
	 * enqueue a stale wrong-BID PA, then stop+start back-to-back before resuming. */
	g_rx_stubs.hold_tick = true;
	zassert_equal(k_sem_take(&g_rx_paused_sem, K_MSEC(500)), 0);
	asst_pipe_pa(bad_ad, (uint16_t)n_bad);
	asst_pipe_stream_stop();
	asst_pipe_stream_start(&s);
	k_sem_give(&g_rx_resume_sem);

	zassert_equal(asst_pipe_set_trace(true), 0);
	push_frames(0u, f1);
	asst_pipe_pa(ad1, (uint16_t)n1);
	push_frames(20u, f2);
	asst_pipe_pa(ad2, (uint16_t)n2);

	zassert_equal(k_sem_take(&g_rx_payload_sem, K_MSEC(800)), 0);
	/* Stale wrong-BID PA was purged on restart: zero broadcast_id alerts. */
	zassert_equal(g_rx_stubs.alert_calls, 0);
	zassert_true(g_rx_stubs.trc_calls >= 2);

	/* Emit STAT line and verify abisa_rxlog_stat output. */
	asst_pipe_emit_stat();
	k_msleep(80);
	zassert_equal(g_rx_stubs.stat_calls, 1);
	zassert_not_null(strstr(g_rx_stubs.last_stat_line, "ok="));

	/* Verify PA-only burst drop drops forged PA during audio suspend. */
	asst_pipe_set_drop(0u, 0u, 300u);
	asst_pipe_pa(bad_ad, (uint16_t)n_bad);
	k_msleep(80);
	zassert_equal(g_rx_stubs.alert_calls, 0);
}

ZTEST(asst_pipe_tests, test_new_stream_first_events_not_dropped_behind_stale_gen)
{
	if (IS_ENABLED(CONFIG_TEST_ASST_PIPE_NO_KEYS)) {
		ztest_test_skip();
	}

	struct abisa_stream s = {
		.broadcast_id = TEST_BID,
		.num_bis = 1u,
		.base_bis_count = 1u,
		.sdu_interval_us = 10000u,
		.pa_interval_us = 100000u,
	};
	struct abisa_builder b;
	struct abisa_builder_cfg bcfg = {
		.broadcast_id = TEST_BID,
		.num_bis = 1u,
		.hashes_per_bis = 4u,
	};
	static uint8_t f1[20][TEST_SDU_LEN], f2[20][TEST_SDU_LEN];
	uint8_t ad1[ABISA_MAX_AD_SIZE], ad2[ABISA_MAX_AD_SIZE];
	struct bt_iso_recv_info info = {
		.ts = 0u,
		.seq_num = 0u,
		.flags = BT_ISO_FLAGS_VALID | BT_ISO_FLAGS_TS,
	};

	zassert_equal(abisa_builder_init(&b, &bcfg, &g_rx_test_crypto, 20u), 0);
	size_t n1 = build_one_payload(&b, 0u, 300u, f1, ad1);
	size_t n2 = build_one_payload(&b, 20u, 301u, f2, ad2);

	/* Pause asst_thread while stopped, enqueue 1 stale SDU, start a new stream, and enqueue
	 * the first SDU + PA of the new generation before asst_thread resumes. */
	g_rx_stubs.hold_tick = true;
	zassert_equal(k_sem_take(&g_rx_paused_sem, K_MSEC(500)), 0);
	asst_pipe_sdu(0u, &info, f1[0], TEST_SDU_LEN);
	asst_pipe_stream_start(&s);
	for (uint16_t i = 0; i < 20u; i++) {
		info.ts = (uint32_t)(i * 10000u);
		info.seq_num = i;
		asst_pipe_sdu(0u, &info, f1[i], TEST_SDU_LEN);
	}
	asst_pipe_pa(ad1, (uint16_t)n1);
	k_sem_give(&g_rx_resume_sem);

	push_frames(20u, f2);
	asst_pipe_pa(ad2, (uint16_t)n2);

	zassert_equal(k_sem_take(&g_rx_payload_sem, K_MSEC(800)), 0);
	zassert_true(g_rx_stubs.last_fully_verified);
	zassert_equal(g_rx_stubs.alert_calls, 0);
}
