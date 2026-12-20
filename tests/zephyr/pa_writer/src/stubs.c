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
#include <stdarg.h>
#include <string.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/net_buf.h>

#include "abisa_common.h"
#include "stubs.h"
#include "tx.h"

struct abisa_tx g_tx;
struct pa_writer_stubs g_pw_stubs;
K_SEM_DEFINE(g_pw_process_sem, 0, 16);

NET_BUF_POOL_DEFINE(fake_hci_pool, 2, 255, 0, NULL);

void pa_writer_stubs_reset(void)
{
	int64_t deadline = g_pw_stubs.process_next_deadline;

	memset(&g_pw_stubs, 0, sizeof(g_pw_stubs));
	g_pw_stubs.adv_handle = 0x07u;
	g_pw_stubs.process_next_deadline = deadline ? deadline : ABISA_TX_NO_DEADLINE;
	k_sem_reset(&g_pw_process_sem);
}

static int fake_cmac4(void *ctx, const struct abisa_buf *parts, size_t n_parts,
		      uint8_t out[ABISA_V1_HASH_LEN])
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(parts);
	ARG_UNUSED(n_parts);
	memset(out, 0xab, ABISA_V1_HASH_LEN);
	return 0;
}

static int fake_sha256_8(void *ctx, const struct abisa_buf *parts, size_t n_parts,
			 uint8_t out[ABISA_V2_HASH_LEN])
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(parts);
	ARG_UNUSED(n_parts);
	memset(out, 0xef, ABISA_V2_HASH_LEN);
	return 0;
}

static int fake_sign(void *ctx, const uint8_t *msg, size_t len, uint8_t sig[ABISA_SIG_LEN])
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(msg);
	ARG_UNUSED(len);
	memset(sig, 0xcd, ABISA_SIG_LEN);
	return 0;
}

static int fake_verify(void *ctx, const uint8_t pub[ABISA_KEY_LEN], const uint8_t *msg, size_t len,
		       const uint8_t sig[ABISA_SIG_LEN])
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(pub);
	ARG_UNUSED(msg);
	ARG_UNUSED(len);
	ARG_UNUSED(sig);
	return 0;
}

int abisa_common_crypto_init(struct abisa_psa *psa, struct abisa_crypto *ops, bool sign)
{
	ARG_UNUSED(psa);
	memset(ops, 0, sizeof(*ops));
	if (IS_ENABLED(CONFIG_TEST_PA_WRITER_CRYPTO_FAIL)) {
		return -10;
	}
	ops->cmac4 = fake_cmac4;
	ops->sha256_8 = IS_ENABLED(CONFIG_TEST_PA_WRITER_NO_SHA) ? NULL : fake_sha256_8;
	ops->ed25519_verify = fake_verify;
	ops->ed25519_sign = sign ? fake_sign : NULL;
	return 0;
}

void abisa_log(char side, const char *tag, const char *fmt, ...)
{
	ARG_UNUSED(side);
	ARG_UNUSED(tag);
	ARG_UNUSED(fmt);
}

void abisa_led_pulse(int led, int ms)
{
	ARG_UNUSED(ms);
	g_pw_stubs.led_pulse_calls++;
	g_pw_stubs.last_led = led;
}

int64_t tx_now_us(void)
{
	return g_pw_stubs.now_us;
}

int64_t abisa_tx_process(struct abisa_tx *tx, int64_t now_us)
{
	ARG_UNUSED(tx);
	ARG_UNUSED(now_us);
	g_pw_stubs.process_calls++;
	k_sem_give(&g_pw_process_sem);
	return g_pw_stubs.process_next_deadline;
}

int bt_le_per_adv_set_data(const struct bt_le_ext_adv *adv, const struct bt_data *ad,
			   size_t ad_len)
{
	ARG_UNUSED(adv);
	g_pw_stubs.set_data_calls++;
	g_pw_stubs.last_ad_count = ad_len;
	for (size_t i = 0; i < ad_len && i < 2u; i++) {
		g_pw_stubs.last_ad_types[i] = ad[i].type;
		g_pw_stubs.last_ad_lens[i] = ad[i].data_len;
		if (ad[i].data_len > 0u) {
			memcpy(g_pw_stubs.last_ad_bytes[i], ad[i].data, ad[i].data_len);
		}
	}
	return g_pw_stubs.set_data_ret;
}

int bt_hci_get_adv_handle(const struct bt_le_ext_adv *adv, uint8_t *adv_handle)
{
	ARG_UNUSED(adv);
	if (g_pw_stubs.get_handle_ret != 0) {
		return g_pw_stubs.get_handle_ret;
	}
	*adv_handle = g_pw_stubs.adv_handle;
	return 0;
}

struct net_buf *bt_hci_cmd_create(uint16_t opcode, uint8_t param_len)
{
	struct net_buf *buf;

	g_pw_stubs.last_hci_opcode = opcode;
	if (g_pw_stubs.hci_alloc_fail || (size_t)param_len > 255u) {
		return NULL;
	}
	buf = net_buf_alloc(&fake_hci_pool, K_NO_WAIT);
	if (buf != NULL && param_len < buf->size) {
		buf->size = param_len;
	}
	return buf;
}

int bt_hci_cmd_send_sync(uint16_t opcode, struct net_buf *buf, struct net_buf **rsp)
{
	ARG_UNUSED(rsp);
	g_pw_stubs.hci_send_calls++;
	g_pw_stubs.last_hci_opcode = opcode;
	if (buf != NULL) {
		g_pw_stubs.last_hci_len = buf->len;
		if (buf->len > 0u && buf->len <= sizeof(g_pw_stubs.last_hci_payload)) {
			memcpy(g_pw_stubs.last_hci_payload, buf->data, buf->len);
		}
		net_buf_unref(buf);
	}
	return g_pw_stubs.hci_send_ret;
}
