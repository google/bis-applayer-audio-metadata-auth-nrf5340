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
#include <errno.h>
#include <string.h>

#include <zephyr/bluetooth/hci.h>
#include <zephyr/ztest.h>

#include "abisa/abisa_wire.h"
#include "stubs.h"
#include "tx.h"

static int start_status;
static struct bt_le_ext_adv *const dummy_adv = (struct bt_le_ext_adv *)0x1234;

static void *suite_setup(void)
{
	g_pw_stubs.process_next_deadline = ABISA_TX_NO_DEADLINE;
	start_status = pa_writer_start();
	return NULL;
}

static void before_each(void *fixture)
{
	ARG_UNUSED(fixture);
	pa_writer_stubs_reset();
}

ZTEST_SUITE(pa_writer_tests, NULL, suite_setup, before_each, NULL, NULL);

ZTEST(pa_writer_tests, test_crypto_init_and_fallback_ops)
{
	const struct abisa_crypto *ops = pa_writer_crypto();
	uint8_t msg[4] = {1, 2, 3, 4};
	uint8_t out[ABISA_V1_HASH_LEN], out2[ABISA_V2_HASH_LEN];
	uint8_t sig[ABISA_SIG_LEN];
	struct abisa_buf part = {.p = msg, .len = sizeof(msg)};

	/* Both hashes are always there: "abisa proto" may switch the payload version. */
	zassert_not_null(ops);
	zassert_not_null(ops->cmac4);
	zassert_not_null(ops->sha256_8);
	zassert_not_null(ops->ed25519_sign);

	if (IS_ENABLED(CONFIG_TEST_PA_WRITER_CRYPTO_FAIL) ||
	    IS_ENABLED(CONFIG_TEST_PA_WRITER_NO_SHA)) {
		/* A failed self-test, or a backend without one of the 2 hashes: no signing. */
		zassert_equal(start_status,
			      IS_ENABLED(CONFIG_TEST_PA_WRITER_CRYPTO_FAIL) ? -10 : 0);
		zassert_false(pa_writer_can_sign());
		/* Fallback ops must refuse without crashing or signing. */
		zassert_equal(ops->cmac4(ops->ctx, &part, 1, out), -1);
		zassert_equal(ops->sha256_8(ops->ctx, &part, 1, out2), -1);
		zassert_equal(ops->ed25519_sign(ops->ctx, msg, sizeof(msg), sig), -1);
	} else {
		zassert_equal(start_status, 0);
		zassert_true(pa_writer_can_sign());
		zassert_equal(ops->cmac4(ops->ctx, &part, 1, out), 0);
		zassert_equal(ops->sha256_8(ops->ctx, &part, 1, out2), 0);
		zassert_equal(ops->ed25519_sign(ops->ctx, msg, sizeof(msg), sig), 0);
	}
}

/*
 * Both payload versions give a 98-octet AD at their default N (4 hashes of 4
 * octets in version 1, 2 of 8 in version 2): each is written whole behind
 * the BASE, and the larger of the 2 fits the unchained budget with it.
 */
ZTEST(pa_writer_tests, test_both_payload_versions_fit)
{
	uint8_t base_svc[36]; /* the BASE service data of 1 BIS: a 38-octet AD */
	uint8_t ad[ABISA_MAX_AD_SIZE];

	BUILD_ASSERT(ABISA_V1_AD_SIZE(1, 4) == 98u && ABISA_V2_AD_SIZE(1, 2) == 98u);
	BUILD_ASSERT(ABISA_V2_AD_SIZE(2, 2) == 114u && ABISA_V2_AD_SIZE(4, 2) == 146u);
	BUILD_ASSERT(TX_AD_MAX == 98u);
	BUILD_ASSERT(TX_V1_PERIOD_US == 200000u && TX_V2_PERIOD_US == 200000u &&
		     TX_PERIOD_MIN_US == 200000u);
	BUILD_ASSERT(sizeof(base_svc) + 2u + TX_AD_MAX + 1u <= 218u);

	memset(base_svc, 0x42, sizeof(base_svc));
	zassert_equal(pa_writer_set_base(dummy_adv, base_svc, sizeof(base_svc)), 0);
	for (uint8_t version = ABISA_VERSION_1; version <= ABISA_VERSION_2; version++) {
		const uint8_t n = version == ABISA_VERSION_2 ? TX_V2_N : TX_V1_N;
		const size_t len = abisa_wire_placeholder(version, TX_NUM_BIS, n, ad, sizeof(ad));

		zassert_equal(len, 98u);
		ad[ABISA_OFF_VERSION] = version;
		zassert_equal(pa_writer_write(NULL, ad, len), 0);
		zassert_equal(g_pw_stubs.last_ad_count, 2u);
		zassert_equal(g_pw_stubs.last_ad_types[1], 0xff);
		zassert_equal(g_pw_stubs.last_ad_lens[1], len - 2u);
		zassert_mem_equal(g_pw_stubs.last_ad_bytes[1], &ad[2], len - 2u);
		zassert_equal(pa_writer_pa_len(), (uint32_t)(sizeof(base_svc) + 2u + len));
	}
}

ZTEST(pa_writer_tests, test_base_ad_and_raw_hci_paths)
{
	uint8_t too_big[252];
	uint8_t base_svc[] = {0x51, 0x18, 0xaa, 0xbb};
	uint8_t valid_ad[] = {0x05, 0xff, 0xff, 0xff, 0x01, 0x99};
	uint8_t raw_trunc[] = {0x20, 0xff, 0xff, 0xff}; /* length octet disagrees -> set_pa_raw */

	/* Before set_base, pa_writer_write returns -ENODEV. */
	zassert_equal(pa_writer_write(NULL, valid_ad, sizeof(valid_ad)), -ENODEV);

	memset(too_big, 0, sizeof(too_big));
	zassert_equal(pa_writer_set_base(dummy_adv, too_big, 250u), -EMSGSIZE);

	/* set_base stores BASE AD (length + 0x16 + svc_data) and writes BASE alone. */
	zassert_equal(pa_writer_set_base(dummy_adv, base_svc, sizeof(base_svc)), 0);
	zassert_equal(g_pw_stubs.set_data_calls, 1);
	zassert_equal(g_pw_stubs.last_ad_count, 1u);
	zassert_equal(g_pw_stubs.last_ad_types[0], BT_DATA_SVC_DATA16);
	zassert_equal(g_pw_stubs.last_ad_lens[0], sizeof(base_svc));
	zassert_mem_equal(g_pw_stubs.last_ad_bytes[0], base_svc, sizeof(base_svc));
	zassert_equal(pa_writer_pa_len(), (uint32_t)(sizeof(base_svc) + 2u));

	/* Normal length-matched AD appends as a second bt_data element and pulses LED2 (index 1). */
	zassert_equal(pa_writer_write(NULL, valid_ad, sizeof(valid_ad)), 0);
	zassert_equal(g_pw_stubs.set_data_calls, 2);
	zassert_equal(g_pw_stubs.last_ad_count, 2u);
	zassert_equal(g_pw_stubs.last_ad_types[1], 0xff);
	zassert_equal(g_pw_stubs.last_ad_lens[1], sizeof(valid_ad) - 2u);
	zassert_mem_equal(g_pw_stubs.last_ad_bytes[1], &valid_ad[2], sizeof(valid_ad) - 2u);
	zassert_equal(pa_writer_pa_len(), (uint32_t)(sizeof(base_svc) + 2u + sizeof(valid_ad)));
	zassert_equal(g_pw_stubs.led_pulse_calls, 2);
	zassert_equal(g_pw_stubs.last_led, 1);

	/* Oversized PA payload must be rejected before touching controller APIs. */
	zassert_equal(pa_writer_write(NULL, too_big, 246u), -EMSGSIZE);

	/* Deliberately truncated AD falls back to raw HCI LE Set Periodic Advertising Data. */
	zassert_equal(pa_writer_write(NULL, raw_trunc, sizeof(raw_trunc)), 0);
	zassert_equal(g_pw_stubs.hci_send_calls, 1);
	zassert_equal(g_pw_stubs.last_hci_opcode, BT_HCI_OP_LE_SET_PER_ADV_DATA);
	const struct bt_hci_cp_le_set_per_adv_data *cp =
		(const struct bt_hci_cp_le_set_per_adv_data *)g_pw_stubs.last_hci_payload;

	zassert_equal(cp->handle, g_pw_stubs.adv_handle);
	zassert_equal(cp->op, BT_HCI_LE_PER_ADV_OP_COMPLETE_DATA);
	zassert_equal(cp->len, (uint8_t)(sizeof(base_svc) + 2u + sizeof(raw_trunc)));
	zassert_mem_equal(&g_pw_stubs.last_hci_payload[sizeof(*cp) + sizeof(base_svc) + 2u],
			  raw_trunc, sizeof(raw_trunc));

	/* Raw HCI error propagation paths. */
	g_pw_stubs.get_handle_ret = -EINVAL;
	zassert_equal(pa_writer_write(NULL, raw_trunc, sizeof(raw_trunc)), -EINVAL);
	g_pw_stubs.get_handle_ret = 0;
	g_pw_stubs.hci_alloc_fail = true;
	zassert_equal(pa_writer_write(NULL, raw_trunc, sizeof(raw_trunc)), -ENOBUFS);
}

ZTEST(pa_writer_tests, test_writer_thread_wake_runs_engine)
{
	if (IS_ENABLED(CONFIG_TEST_PA_WRITER_CRYPTO_FAIL)) {
		ztest_test_skip();
	}
	pa_writer_run();
	zassert_equal(k_sem_take(&g_pw_process_sem, K_MSEC(500)), 0);
	int before = g_pw_stubs.process_calls;

	pa_writer_wake(NULL);
	zassert_equal(k_sem_take(&g_pw_process_sem, K_MSEC(500)), 0);
	zassert_true(g_pw_stubs.process_calls > before);
}
