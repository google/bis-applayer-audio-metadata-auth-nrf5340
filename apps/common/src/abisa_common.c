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

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <dk_buttons_and_leds.h>

#include "abisa/abisa_types.h"
#include "abisa/abisa_wire.h"
#include "abisa_common.h"

/*
 * Acceptance A8: CMAC (payload version 1), SHA-256 (version 2) and Ed25519
 * must run on the CryptoCell-312 (CC3XX driver). Ed25519's SHA-512 comes
 * from the Oberon driver, which is expected.
 */
BUILD_ASSERT(IS_ENABLED(CONFIG_PSA_NEED_CC3XX_CMAC), "CMAC must use the CC3XX driver");
BUILD_ASSERT(IS_ENABLED(CONFIG_PSA_NEED_CC3XX_SHA_256), "SHA-256 must use the CC3XX driver");
BUILD_ASSERT(IS_ENABLED(CONFIG_PSA_NEED_CC3XX_PURE_EDDSA_TWISTED_EDWARDS_255),
	     "Ed25519 must use the CC3XX driver");

#if defined(CONFIG_ABISA_TEST_KEY)
/*
 * The ABISA test key pair, for interoperability in test builds. It is public: a
 * signature with it proves nothing about who sent a broadcast.
 */
static const char test_seed_text[] = "BMR hash PA test key, NOT SECRET";
static const uint8_t test_pub[ABISA_KEY_LEN] = {
	0x7c, 0xc4, 0x76, 0x0b, 0x45, 0xc9, 0x9e, 0xbe, 0xd3, 0x23, 0x2f, 0xf5, 0xda, 0xbd, 0x30, 0xa7,
	0x62, 0x50, 0xd0, 0x7b, 0xd4, 0x68, 0xe7, 0xd5, 0x3b, 0xd2, 0xd0, 0xb1, 0x98, 0x83, 0x97, 0xce,
};

/* tests/vectors b1_n4_sdu40, from tools/xcheck.py: a payload signed with the test key. */
static const uint8_t kat_ad[98] = {
	0x61, 0xff, 0xff, 0xff, 0x01, 0x56, 0x34, 0x12, 0x2d, 0x3c, 0x5b, 0x6a, 0x34, 0x12,
	0x03, 0x80, 0x01, 0x04, 0xe7, 0x8a, 0x42, 0xb7, 0xcf, 0xc3, 0x86, 0x66, 0x49, 0xad,
	0x8b, 0xcc, 0x87, 0x6a, 0x24, 0x0d, 0x64, 0x3e, 0x03, 0x3a, 0xda, 0x83, 0x18, 0xa4,
	0xee, 0xf7, 0x26, 0xd6, 0xdf, 0xd8, 0x80, 0xe9, 0xcd, 0x0d, 0x73, 0xd8, 0x24, 0xd2,
	0xdb, 0xb4, 0x7a, 0xec, 0x0c, 0x0b, 0x5d, 0x01, 0x62, 0x1b, 0x0f, 0x2d, 0xbc, 0x50,
	0xb9, 0x6d, 0x80, 0x82, 0x3d, 0xdc, 0xcd, 0x22, 0xba, 0x89, 0x61, 0xa5, 0x76, 0xc5,
	0xb0, 0xce, 0x01, 0x69, 0x0c, 0x09, 0xbf, 0xae, 0xf9, 0xc2, 0xa2, 0x5c, 0xea, 0x0a,
};

/* tests/vectors b1_n2_sdu40 of payload version 2, signed with the test key. */
static const uint8_t kat_ad_v2[98] = {
	0x61, 0xff, 0xff, 0xff, 0x02, 0x56, 0x34, 0x12, 0x80, 0x7d, 0x2f, 0x69, 0x2a, 0x00,
	0x03, 0x80, 0x01, 0x02, 0xb4, 0xf1, 0xba, 0x15, 0xaf, 0xfb, 0x45, 0x06, 0x09, 0xca,
	0xf1, 0x08, 0xd8, 0xbe, 0xd4, 0x55, 0x44, 0x3c, 0x8c, 0xe1, 0xd8, 0x36, 0x0c, 0x9b,
	0x85, 0x50, 0x1d, 0xe3, 0x43, 0x6d, 0x06, 0x27, 0x83, 0x4a, 0x7a, 0x60, 0x53, 0xdc,
	0x43, 0xa9, 0xdc, 0xe3, 0x74, 0xf3, 0x8b, 0xf4, 0x84, 0xd1, 0x18, 0x78, 0x0d, 0xad,
	0xad, 0x39, 0x8c, 0x24, 0x4b, 0xc0, 0x27, 0x5e, 0x9e, 0x5d, 0xf5, 0x62, 0x09, 0xcc,
	0x7e, 0x05, 0x27, 0x77, 0x5c, 0x41, 0x3a, 0xcd, 0x7d, 0x60, 0x57, 0x88, 0x6f, 0x01,
};
#endif

/*
 * The reference vectors of payload version 2: SHA-256(salt || 400 octets),
 * first 8 octets, for Broadcast_ID 0x123456, Timestamp 0x692F7D80, Counter
 * 42 and BIS_index 1. Window_index 0 over 400 zero octets, Window_index 1
 * over the ramp 00 01 .. FF 00 .. 8F. The third value is what window 0 gives
 * with the salt's Broadcast_ID and Timestamp big-endian: it must not come out.
 */
static const uint8_t sha_win0_expect[ABISA_V2_HASH_LEN] = {
	0x01, 0x15, 0xe0, 0x3a, 0x70, 0xd8, 0x53, 0x17,
};
static const uint8_t sha_win1_expect[ABISA_V2_HASH_LEN] = {
	0xbb, 0x49, 0x29, 0xf3, 0xee, 0xd7, 0x85, 0x5f,
};
static const uint8_t sha_big_endian[ABISA_V2_HASH_LEN] = {
	0x5b, 0x59, 0xf1, 0xcd, 0xbe, 0xb8, 0x53, 0x27,
};

static uint8_t trusted[2][ABISA_KEY_LEN];
static size_t n_trusted;

bool abisa_common_test_key(void)
{
	return IS_ENABLED(CONFIG_ABISA_TEST_KEY);
}

static int nib(char c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	return -1;
}

static void load_trusted(void)
{
	const char *hex = CONFIG_ABISA_EXTRA_TRUSTED_KEY;

	BUILD_ASSERT(sizeof(CONFIG_ABISA_EXTRA_TRUSTED_KEY) == 1u ||
			     sizeof(CONFIG_ABISA_EXTRA_TRUSTED_KEY) == 2u * ABISA_KEY_LEN + 1u,
		     "CONFIG_ABISA_EXTRA_TRUSTED_KEY must be empty or 64 hex chars");
	n_trusted = 0;
#if defined(CONFIG_ABISA_TEST_KEY)
	memcpy(trusted[n_trusted++], test_pub, ABISA_KEY_LEN);
#endif
	if (strlen(hex) == 2 * ABISA_KEY_LEN) {
		bool ok = true;

		for (int i = 0; i < ABISA_KEY_LEN; i++) {
			int hi = nib(hex[2 * i]), lo = nib(hex[2 * i + 1]);

			if (hi < 0 || lo < 0) {
				ok = false;
				break;
			}
			trusted[n_trusted][i] = (uint8_t)((hi << 4) | lo);
		}
		if (ok) {
			n_trusted++;
		} else {
			abisa_log('#', "KAT", "extra_key=invalid");
		}
	}
}

const uint8_t (*abisa_common_trusted_keys(size_t *n))[ABISA_KEY_LEN]
{
	*n = n_trusted;
	return (const uint8_t(*)[ABISA_KEY_LEN])trusted;
}

static uint32_t us_since(uint32_t c0)
{
	return k_cyc_to_us_floor32(k_cycle_get_32() - c0);
}

/* The salted SHA-256 window hash of payload version 2 against its reference vectors. */
static int selftest_sha256(const struct abisa_crypto *ops)
{
	static uint8_t audio[ABISA_V2_FRAMES_PER_WINDOW * 40u]; /* 10 SDUs of LC3 16_2_1 */
	struct abisa_buf frames[ABISA_V2_FRAMES_PER_WINDOW];
	uint8_t salt[ABISA_V2_SALT_LEN], h0[ABISA_V2_HASH_LEN], h1[ABISA_V2_HASH_LEN];
	uint32_t c0, us;
	int r0, r1;

	for (unsigned int i = 0; i < ABISA_V2_FRAMES_PER_WINDOW; i++) {
		frames[i].p = &audio[40u * i];
		frames[i].len = 40;
	}
	memset(audio, 0, sizeof(audio));
	abisa_v2_salt(salt, 0x123456u, 0x692F7D80u, 42, 1, 0);
	c0 = k_cycle_get_32();
	r0 = abisa_v2_window_hash(ops, salt, frames, h0);
	us = us_since(c0);
	for (unsigned int i = 0; i < sizeof(audio); i++) {
		audio[i] = (uint8_t)i;
	}
	abisa_v2_salt(salt, 0x123456u, 0x692F7D80u, 42, 1, 1);
	r1 = abisa_v2_window_hash(ops, salt, frames, h1);
	if (r0 != 0 || r1 != 0 || memcmp(h0, sha_win0_expect, sizeof(h0)) != 0 ||
	    memcmp(h1, sha_win1_expect, sizeof(h1)) != 0 ||
	    memcmp(h0, sha_big_endian, sizeof(h0)) == 0) {
		abisa_log('#', "KAT", "sha256=FAIL %d %d", r0, r1);
		return 1;
	}
	abisa_log('#', "KAT", "sha256=ok us=%u", us);
	return 0;
}

static int selftest(struct abisa_psa *psa, struct abisa_crypto *ops, bool sign)
{
	int fails = 0;
	uint8_t msg[200], h[4];
	struct abisa_buf win[5];
	static const uint8_t cmac_expect[4] = {0x62, 0xa2, 0x79, 0x5c};
	uint32_t c0;

	/* The ABISA hash of five 40-octet SDUs 00 01 .. c7 (zero-key AES-CMAC). */
	for (int i = 0; i < (int)sizeof(msg); i++) {
		msg[i] = (uint8_t)i;
	}
	for (int i = 0; i < 5; i++) {
		win[i].p = &msg[40 * i];
		win[i].len = 40;
	}
	c0 = k_cycle_get_32();
	if (ops->cmac4(ops->ctx, win, 5, h) != 0 || memcmp(h, cmac_expect, 4) != 0) {
		fails++;
		abisa_log('#', "KAT", "cmac=FAIL");
	} else {
		abisa_log('#', "KAT", "cmac=ok us=%u", us_since(c0));
	}
	fails += selftest_sha256(ops);

	/*
	 * RFC 8032 TEST 2 (1-octet message from core/crypto/abisa_crypto_psa.c;
	 * not TEST 1, since ABISA never verifies an empty message): verify, then
	 * a corrupted signature must fail. Each line also gives the PSA status
	 * of the failed checks (st=).
	 */
	uint8_t sig[64];
	int32_t st_ok, st_bad;

	memcpy(sig, abisa_psa_kat_sig, sizeof(sig));
	psa->last_status = 0;
	c0 = k_cycle_get_32();
	int r = ops->ed25519_verify(ops->ctx, abisa_psa_kat_pub, abisa_psa_kat_msg,
				    sizeof(abisa_psa_kat_msg), sig);
	uint32_t t_verify = us_since(c0);

	st_ok = psa->last_status;
	sig[5] ^= 1;
	psa->last_status = 0;
	int r2 = ops->ed25519_verify(ops->ctx, abisa_psa_kat_pub, abisa_psa_kat_msg,
				     sizeof(abisa_psa_kat_msg), sig);

	st_bad = psa->last_status;
	if (r != 0 || r2 != 1) {
		fails++;
		abisa_log('#', "KAT", "rfc8032=FAIL %d %d st=%d,%d", r, r2, (int)st_ok, (int)st_bad);
	} else {
		abisa_log('#', "KAT", "rfc8032=ok verify_us=%u st=%d", t_verify, (int)st_bad);
	}

#if defined(CONFIG_ABISA_TEST_KEY)
	/*
	 * A payload signed with the test key verifies; neither a flipped signed
	 * octet nor a flipped signature bit does.
	 */
	const uint8_t(*keys)[ABISA_KEY_LEN] = (const uint8_t(*)[ABISA_KEY_LEN])test_pub;
	uint8_t ad[sizeof(kat_ad)];
	int32_t st_msg, st_sig;

	memcpy(ad, kat_ad, sizeof(ad));
	psa->last_status = 0;
	r = abisa_verify_ad(ops, keys, 1, ad, sizeof(ad));
	st_ok = psa->last_status;
	ad[10] ^= 1;
	psa->last_status = 0;
	r2 = abisa_verify_ad(ops, keys, 1, ad, sizeof(ad));
	st_msg = psa->last_status;
	ad[10] ^= 1;
	ad[sizeof(ad) - ABISA_SIG_LEN / 2] ^= 1; /* the lowest bit of S */
	psa->last_status = 0;
	int r3 = abisa_verify_ad(ops, keys, 1, ad, sizeof(ad));

	st_sig = psa->last_status;
	if (r != 0 || r2 != -1 || r3 != -1) {
		fails++;
		abisa_log('#', "KAT", "payload=FAIL %d %d %d st=%d,%d,%d", r, r2, r3, (int)st_ok,
			 (int)st_msg, (int)st_sig);
	} else {
		abisa_log('#', "KAT", "payload=ok st=%d,%d", (int)st_msg, (int)st_sig);
	}
	/* The same for a version 2 payload: it verifies, and not with a signed octet flipped. */
	BUILD_ASSERT(sizeof(kat_ad_v2) == sizeof(kat_ad), "both test payloads are 98 octets");
	memcpy(ad, kat_ad_v2, sizeof(ad));
	r = abisa_verify_ad(ops, keys, 1, ad, sizeof(ad));
	ad[20] ^= 1;
	r2 = abisa_verify_ad(ops, keys, 1, ad, sizeof(ad));
	if (r != 0 || r2 != -1) {
		fails++;
		abisa_log('#', "KAT", "payload_v2=FAIL %d %d", r, r2);
	} else {
		abisa_log('#', "KAT", "payload_v2=ok");
	}
	if (sign) {
		uint8_t pub[ABISA_KEY_LEN];

		/* The seed derives the stated public key, and signing reproduces the vector. */
		memcpy(ad, kat_ad, sizeof(ad));
		memset(&ad[sizeof(ad) - ABISA_SIG_LEN], 0, ABISA_SIG_LEN);
		c0 = k_cycle_get_32();
		r = abisa_sign_ad(ops, ad, sizeof(ad));
		uint32_t t_sign = us_since(c0);

		if (abisa_psa_public_key(psa, pub) != 0 || memcmp(pub, test_pub, ABISA_KEY_LEN) != 0 ||
		    r != 0 || memcmp(ad, kat_ad, sizeof(ad)) != 0) {
			fails++;
			abisa_log('#', "KAT", "sign=FAIL %d", r);
		} else {
			abisa_log('#', "KAT", "sign=ok sign_us=%u", t_sign);
		}
	}
#else
	ARG_UNUSED(psa);
	ARG_UNUSED(sign);
#endif
	return fails;
}

int abisa_common_crypto_init(struct abisa_psa *psa, struct abisa_crypto *ops, bool sign)
{
	const uint8_t *seed = NULL;

	load_trusted();
#if defined(CONFIG_ABISA_TEST_KEY)
	if (sign) {
		seed = (const uint8_t *)test_seed_text; /* its 32 ASCII octets */
	}
#endif
	if (sign && seed == NULL) {
		abisa_log('#', "KAT", "no signing key configured");
	}
	int err = abisa_psa_init(psa, ops, seed);

	if (err != 0) {
		abisa_log('#', "KAT", "psa_init=FAIL %d", err);
		return err;
	}
	return selftest(psa, ops, sign && seed != NULL) == 0 ? 0 : -10;
}

void abisa_common_banner(const char *app)
{
	abisa_log('#', "BOOT", "app=%s build=%s %s", app, __DATE__, __TIME__);
	if (abisa_common_test_key()) {
		abisa_log('#', "BOOT",
			 "TEST KEY TRUSTED: the ABISA test key is public, a signature with it "
			 "proves nothing about the sender");
	}
}

static void log_line(char *line, size_t size, char side, const char *tag, const char *fmt,
		     va_list ap)
{
	int n = snprintk(line, size, "%llu %c %s ", (unsigned long long)k_uptime_get(), side, tag);

	if (n < 0 || n >= (int)size) {
		return;
	}
	vsnprintk(line + n, size - (size_t)n, fmt, ap);
	printk("%s\n", line);
}

void abisa_log(char side, const char *tag, const char *fmt, ...)
{
	char line[200];
	va_list ap;

	va_start(ap, fmt);
	log_line(line, sizeof(line), side, tag, fmt, ap);
	va_end(ap);
}

void abisa_log_long(char side, const char *tag, const char *fmt, ...)
{
	char line[352];
	va_list ap;

	va_start(ap, fmt);
	log_line(line, sizeof(line), side, tag, fmt, ap);
	va_end(ap);
}

char *abisa_hex(char *buf, const uint8_t *p, size_t len)
{
	static const char digits[] = "0123456789abcdef";

	for (size_t i = 0; i < len; i++) {
		buf[2 * i] = digits[p[i] >> 4];
		buf[2 * i + 1] = digits[p[i] & 0xF];
	}
	buf[2 * len] = '\0';
	return buf;
}

/* ---- LEDs ---- */

static struct k_work_delayable led_off_work[4];
static const uint8_t led_ids[4] = {DK_LED1, DK_LED2, DK_LED3, DK_LED4};

static void led_off(struct k_work *w)
{
	struct k_work_delayable *d = k_work_delayable_from_work(w);
	int i = (int)(d - led_off_work);

	dk_set_led(led_ids[i], 0);
}

int abisa_led_init(void)
{
	for (int i = 0; i < 4; i++) {
		k_work_init_delayable(&led_off_work[i], led_off);
	}
	return dk_leds_init();
}

void abisa_led_set(int led, bool on)
{
	if (led >= 0 && led < 4) {
		dk_set_led(led_ids[led], on ? 1 : 0);
	}
}

void abisa_led_pulse(int led, int ms)
{
	if (led >= 0 && led < 4) {
		dk_set_led(led_ids[led], 1);
		k_work_reschedule(&led_off_work[led], K_MSEC(ms));
	}
}
