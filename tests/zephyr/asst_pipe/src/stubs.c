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
#include <string.h>

#include "abisa_common.h"
#include "asst.h"
#include "stubs.h"

struct asst_pipe_stubs g_rx_stubs;
K_SEM_DEFINE(g_rx_payload_sem, 0, 32);
K_SEM_DEFINE(g_rx_alert_sem, 0, 32);
K_SEM_DEFINE(g_rx_credit_out_sem, 0, 8);
K_SEM_DEFINE(g_rx_tick_sem, 0, 64);
K_SEM_DEFINE(g_rx_paused_sem, 0, 1);
K_SEM_DEFINE(g_rx_resume_sem, 0, 1);

static const uint8_t trusted_keys[1][ABISA_KEY_LEN] = {
	{
		0x7c, 0xc4, 0x76, 0x0b, 0x45, 0xc9, 0x9e, 0xbe,
		0xd3, 0x23, 0x2f, 0xf5, 0xda, 0xbd, 0x30, 0xa7,
		0x62, 0x50, 0xd0, 0x7b, 0xd4, 0x68, 0xe7, 0xd5,
		0x3b, 0xd2, 0xd0, 0xb1, 0x98, 0x83, 0x97, 0xce,
	},
};

static int test_cmac4(void *ctx, const struct abisa_buf *parts, size_t n_parts,
		      uint8_t out[ABISA_V1_HASH_LEN])
{
	ARG_UNUSED(ctx);
	uint32_t h = 0x811c9dc5u;

	for (size_t i = 0; i < n_parts; i++) {
		for (size_t j = 0; j < parts[i].len; j++) {
			h ^= parts[i].p[j];
			h *= 16777619u;
		}
	}
	h ^= h >> 16;
	h *= 0x85ebca6bu;
	h ^= h >> 13;
	out[0] = (uint8_t)(h >> 24);
	out[1] = (uint8_t)(h >> 16);
	out[2] = (uint8_t)(h >> 8);
	out[3] = (uint8_t)h;
	return 0;
}

/* A stand-in for the salted SHA-256 of payload version 2: 8 octets that depend on every part. */
static int test_sha256_8(void *ctx, const struct abisa_buf *parts, size_t n_parts,
			 uint8_t out[ABISA_V2_HASH_LEN])
{
	ARG_UNUSED(ctx);
	uint64_t h = 0xcbf29ce484222325ULL;

	for (size_t i = 0; i < n_parts; i++) {
		for (size_t j = 0; j < parts[i].len; j++) {
			h ^= parts[i].p[j];
			h *= 0x100000001b3ULL;
		}
	}
	h ^= h >> 29;
	h *= 0xbf58476d1ce4e5b9ULL;
	h ^= h >> 32;
	for (size_t i = 0; i < ABISA_V2_HASH_LEN; i++) {
		out[i] = (uint8_t)(h >> (56u - 8u * i));
	}
	return 0;
}

static void make_sig(const uint8_t pub[ABISA_KEY_LEN], const uint8_t *msg, size_t len,
		     uint8_t sig[ABISA_SIG_LEN])
{
	uint32_t acc = 0x9e3779b9u ^ (uint32_t)len;

	for (size_t i = 0; i < len; i++) {
		acc = (acc * 1664525u + 1013904223u) ^ msg[i];
	}
	for (size_t i = 0; i < ABISA_SIG_LEN; i++) {
		acc = (acc * 22695477u + 1u) ^ pub[i % ABISA_KEY_LEN];
		sig[i] = (uint8_t)(acc >> 16);
	}
}

static int test_sign(void *ctx, const uint8_t *msg, size_t len, uint8_t sig[ABISA_SIG_LEN])
{
	ARG_UNUSED(ctx);
	make_sig(trusted_keys[0], msg, len, sig);
	return 0;
}

static int test_verify(void *ctx, const uint8_t pub[ABISA_KEY_LEN], const uint8_t *msg, size_t len,
		       const uint8_t sig[ABISA_SIG_LEN])
{
	ARG_UNUSED(ctx);
	uint8_t exp[ABISA_SIG_LEN];

	make_sig(pub, msg, len, exp);
	return memcmp(exp, sig, ABISA_SIG_LEN) == 0 ? 0 : 1;
}

struct abisa_crypto g_rx_test_crypto = {
	.ctx = NULL,
	.cmac4 = test_cmac4,
	.sha256_8 = test_sha256_8,
	.ed25519_verify = test_verify,
	.ed25519_sign = test_sign,
};

void asst_pipe_stubs_reset(void)
{
	memset(&g_rx_stubs, 0, sizeof(g_rx_stubs));
	g_rx_stubs.min_credit = 0xffu;
	k_sem_reset(&g_rx_payload_sem);
	k_sem_reset(&g_rx_alert_sem);
	k_sem_reset(&g_rx_credit_out_sem);
	k_sem_reset(&g_rx_tick_sem);
	k_sem_reset(&g_rx_paused_sem);
	k_sem_reset(&g_rx_resume_sem);
}

int abisa_common_crypto_init(struct abisa_psa *psa, struct abisa_crypto *ops, bool sign)
{
	ARG_UNUSED(psa);
	ARG_UNUSED(sign);
	*ops = g_rx_test_crypto;
	ops->ed25519_sign = NULL;
	return 0;
}

const uint8_t (*abisa_common_trusted_keys(size_t *n))[ABISA_KEY_LEN]
{
	if (IS_ENABLED(CONFIG_TEST_ASST_PIPE_NO_KEYS)) {
		*n = 0;
		return NULL;
	}
	*n = 1;
	return trusted_keys;
}

void abisa_log(char side, const char *tag, const char *fmt, ...)
{
	ARG_UNUSED(side);
	ARG_UNUSED(fmt);
	if (tag != NULL && strcmp(tag, "TRC") == 0) {
		g_rx_stubs.trc_calls++;
	}
}

/* The STAT line, the one that runs longer than abisa_log() takes. */
void abisa_log_long(char side, const char *tag, const char *fmt, ...)
{
	ARG_UNUSED(side);
	if (tag != NULL && strcmp(tag, "STAT") == 0) {
		va_list ap;

		va_start(ap, fmt);
		vsnprintk(g_rx_stubs.last_stat_line, sizeof(g_rx_stubs.last_stat_line), fmt, ap);
		va_end(ap);
		g_rx_stubs.stat_calls++;
	}
}

void abisa_led_set(int led, bool on)
{
	if (led >= 0 && led < 4) {
		g_rx_stubs.led_on[led] = on;
	}
}

void abisa_led_pulse(int led, int ms)
{
	ARG_UNUSED(ms);
	if (led >= 0 && led < 4) {
		g_rx_stubs.led_pulses[led]++;
	}
}

int64_t asst_sync_pa_synced_at(void)
{
	return g_rx_stubs.pa_synced_at_ms;
}

void asst_gate_payload(bool fully_verified, bool tampered)
{
	g_rx_stubs.payload_calls++;
	g_rx_stubs.last_fully_verified = fully_verified;
	g_rx_stubs.last_tampered = tampered;
	k_sem_give(&g_rx_payload_sem);
}

void asst_gate_credit(uint8_t credit)
{
	g_rx_stubs.credit_calls++;
	g_rx_stubs.last_credit = credit;
	if (credit < g_rx_stubs.min_credit) {
		g_rx_stubs.min_credit = credit;
	}
	if (credit == 0u) {
		k_sem_give(&g_rx_credit_out_sem);
	}
}

void asst_gate_alert(void)
{
	g_rx_stubs.alert_calls++;
	k_sem_give(&g_rx_alert_sem);
}

void asst_gate_tick(void)
{
	g_rx_stubs.tick_calls++;
	k_sem_give(&g_rx_tick_sem);
	if (g_rx_stubs.hold_tick) {
		g_rx_stubs.hold_tick = false;
		k_sem_give(&g_rx_paused_sem);
		(void)k_sem_take(&g_rx_resume_sem, K_FOREVER);
	}
}

bool asst_gate_deauthenticated(void)
{
	return g_rx_stubs.deauth;
}
