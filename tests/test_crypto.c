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
#include "harness.h"
#include "abisa/abisa_crypto.h"
#include "abisa_crypto_openssl.h"

/*
 * The ABISA test key pair, for interoperability in test builds. It is public: a
 * signature with it proves nothing about who sent a broadcast.
 */
static const char abisa_test_seed[] = "BMR hash PA test key, NOT SECRET";
static const char abisa_test_pub[] =
	"7cc4760b45c99ebed3232ff5dabd30a76250d07bd468e7d53bd2d0b1988397ce";

static void test_cmac_rfc4493(void)
{
	struct abisa_openssl o;
	struct abisa_crypto c;
	uint8_t key[16], msg[64], mac[16], expect[16];
	static const struct {
		size_t len;
		const char *mac;
	} ex[] = {
		{0, "bb1d6929e95937287fa37d129b756746"},
		{16, "070a16b46b4d4144f79bdd9dd04a287c"},
		{40, "dfa66747de9ae63030ca32611497c827"},
		{64, "51f0bebf7e3b9d92fc49741779363cfe"},
	};

	/* RFC 4493, section 4, examples 1-4. */
	harness_hex("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
	harness_hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
		    "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
		    msg, 64);
	CHECK_EQ(abisa_openssl_init(&o, &c, NULL), 0);
	for (size_t i = 0; i < sizeof(ex) / sizeof(ex[0]); i++) {
		/* Uneven parts exercise the scatter-gather path. */
		size_t a = ex[i].len / 3;
		struct abisa_buf parts[3] = {
			{msg, a},
			{msg + a, a},
			{msg + 2 * a, ex[i].len - 2 * a},
		};

		harness_hex(ex[i].mac, expect, 16);
		CHECK_EQ(abisa_openssl_cmac(&o, key, parts, 3, mac), 0);
		CHECK_MEM(mac, expect, 16);
	}
	abisa_openssl_deinit(&o);
}

static void test_ed25519_rfc8032(void)
{
	struct abisa_openssl o;
	struct abisa_crypto c;
	uint8_t sk[32], pk[32], sig[64], expect[64], derived[32];

	/* RFC 8032, 7.1, TEST 1. */
	harness_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", sk, 32);
	harness_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pk, 32);
	harness_hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
		    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
		    expect, 64);
	CHECK_EQ(abisa_openssl_public_key(sk, derived), 0);
	CHECK_MEM(derived, pk, 32);
	CHECK_EQ(abisa_openssl_init(&o, &c, sk), 0);
	CHECK_EQ(c.ed25519_sign(c.ctx, (const uint8_t *)"", 0, sig), 0);
	CHECK_MEM(sig, expect, 64);
	CHECK_EQ(c.ed25519_verify(c.ctx, pk, (const uint8_t *)"", 0, sig), 0);
	sig[10] ^= 0x01;
	CHECK_EQ(c.ed25519_verify(c.ctx, pk, (const uint8_t *)"", 0, sig), 1);
	abisa_openssl_deinit(&o);
}

static void test_abisa_test_key(void)
{
	uint8_t pub[32], expect[32];

	CHECK_EQ(sizeof(abisa_test_seed) - 1, 32);
	harness_hex(abisa_test_pub, expect, 32);
	CHECK_EQ(abisa_openssl_public_key((const uint8_t *)abisa_test_seed, pub), 0);
	CHECK_MEM(pub, expect, 32);
}

static void test_zero_key_cmac_known(void)
{
	/*
	 * The ABISA hash is AES-128-CMAC with an all-zero key, truncated to 4
	 * octets. Known answers computed independently with Python cryptography; the
	 * firmware reuses them as boot self-tests.
	 */
	struct abisa_openssl o;
	struct abisa_crypto c;
	uint8_t msg[200], out[4], expect[4];
	struct abisa_buf none = {NULL, 0};
	struct abisa_buf win[5];

	for (size_t i = 0; i < sizeof(msg); i++) {
		msg[i] = (uint8_t)i;
	}
	for (size_t i = 0; i < 5; i++) {
		win[i].p = &msg[40 * i];
		win[i].len = 40;
	}
	CHECK_EQ(abisa_openssl_init(&o, &c, NULL), 0);
	CHECK_EQ(c.cmac4(c.ctx, &none, 1, out), 0);
	harness_hex("4387c14b", expect, 4);
	CHECK_MEM(out, expect, 4);
	/* Five 40-octet SDUs 00 01 .. c7: one window of 16_2_1 frames. */
	CHECK_EQ(c.cmac4(c.ctx, win, 5, out), 0);
	harness_hex("62a2795c", expect, 4);
	CHECK_MEM(out, expect, 4);
	abisa_openssl_deinit(&o);
}

struct multi_key_ctx {
	int rc[3];
	int calls;
};

static int multi_key_verify(void *ctx, const uint8_t pub[ABISA_KEY_LEN], const uint8_t *msg,
			    size_t len, const uint8_t sig[ABISA_SIG_LEN])
{
	struct multi_key_ctx *m = ctx;
	int idx = m->calls++;

	(void)pub;
	(void)msg;
	(void)len;
	(void)sig;
	return idx < 3 ? m->rc[idx] : 1;
}

static void test_verify_ad_multi_key_backend_error(void)
{
	uint8_t keys[3][ABISA_KEY_LEN];
	uint8_t ad[ABISA_AD_SIZE(1, 1)];
	struct multi_key_ctx m;
	struct abisa_crypto c = {
		.ctx = &m,
		.cmac4 = NULL,
		.ed25519_verify = multi_key_verify,
		.ed25519_sign = NULL,
	};

	memset(keys, 0, sizeof(keys));
	memset(ad, 0, sizeof(ad));

	/* Key 0 hits a backend error (-1), key 1 verifies (0) -> returns 1. */
	m = (struct multi_key_ctx){.rc = {-1, 0, 1}, .calls = 0};
	CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[ABISA_KEY_LEN])keys, 3, ad, sizeof(ad)), 1);
	CHECK_EQ(m.calls, 2);

	/* Key 0 hits a backend error (-1), remaining keys reject (1) -> returns -2. */
	m = (struct multi_key_ctx){.rc = {-1, 1, 1}, .calls = 0};
	CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[ABISA_KEY_LEN])keys, 3, ad, sizeof(ad)), -2);
	CHECK_EQ(m.calls, 3);

	/* All keys reject cleanly (1) -> returns -1. */
	m = (struct multi_key_ctx){.rc = {1, 1, 1}, .calls = 0};
	CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[ABISA_KEY_LEN])keys, 3, ad, sizeof(ad)), -1);
	CHECK_EQ(m.calls, 3);
}

int main(void)
{
	RUN(test_cmac_rfc4493);
	RUN(test_ed25519_rfc8032);
	RUN(test_abisa_test_key);
	RUN(test_zero_key_cmac_known);
	RUN(test_verify_ad_multi_key_backend_error);
	return harness_done();
}
