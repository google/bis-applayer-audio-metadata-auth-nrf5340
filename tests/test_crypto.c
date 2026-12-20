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

static void test_sha256_fips180(void)
{
	/* FIPS 180-4 examples: "abc", the empty message, and the 448-bit message. */
	static const struct {
		const char *msg;
		const char *digest;
	} ex[] = {
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
		 "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
	};
	struct abisa_openssl o;
	struct abisa_crypto c;

	CHECK_EQ(abisa_openssl_init(&o, &c, NULL), 0);
	CHECK(c.sha256_8 != NULL);
	for (size_t i = 0; i < sizeof(ex) / sizeof(ex[0]); i++) {
		const uint8_t *m = (const uint8_t *)ex[i].msg;
		size_t len = strlen(ex[i].msg), a = len / 3;
		/* Uneven parts exercise the scatter-gather path. */
		struct abisa_buf parts[3] = {{m, a}, {m + a, a}, {m + 2 * a, len - 2 * a}};
		uint8_t digest[32], expect[32], first8[ABISA_V2_HASH_LEN];

		harness_hex(ex[i].digest, expect, 32);
		CHECK_EQ(abisa_openssl_sha256(&o, parts, 3, digest), 0);
		CHECK_MEM(digest, expect, 32);
		/* The hash primitive keeps digest[0..7], most significant octet first. */
		CHECK_EQ(c.sha256_8(c.ctx, parts, 3, first8), 0);
		CHECK_MEM(first8, expect, ABISA_V2_HASH_LEN);
	}
	abisa_openssl_deinit(&o);
}

/*
 * The mandatory reference vectors of the version 2 hash (docs/protocol.md):
 * SHA-256(salt || 10 SDUs of 40 octets), first 8 digest octets.
 */
static void test_v2_hash_vectors(void)
{
	static const uint8_t salt_vec1[10] = {0x56, 0x34, 0x12, 0x80, 0x7D,
					      0x2F, 0x69, 0x2A, 0x01, 0x00};
	static const uint8_t salt_vec2[10] = {0x56, 0x34, 0x12, 0x80, 0x7D,
					      0x2F, 0x69, 0x2A, 0x01, 0x01};
	static const uint8_t salt_be[10] = {0x12, 0x34, 0x56, 0x69, 0x2F,
					    0x7D, 0x80, 0x2A, 0x01, 0x00};
	static const uint8_t hash_vec1[8] = {0x01, 0x15, 0xE0, 0x3A, 0x70, 0xD8, 0x53, 0x17};
	static const uint8_t hash_vec2[8] = {0xBB, 0x49, 0x29, 0xF3, 0xEE, 0xD7, 0x85, 0x5F};
	static const uint8_t hash_be[8] = {0x5B, 0x59, 0xF1, 0xCD, 0xBE, 0xB8, 0x53, 0x27};
	struct abisa_openssl o;
	struct abisa_crypto c;
	uint8_t zeros[400], ramp[400], salt[ABISA_V2_SALT_LEN], out[ABISA_V2_HASH_LEN];
	uint8_t whole[410], digest[32];
	struct abisa_buf fz[10], fr[10], one, two[2];

	memset(zeros, 0, sizeof(zeros));
	for (size_t i = 0; i < sizeof(ramp); i++) {
		ramp[i] = (uint8_t)i; /* 00 01 .. FF 00 .. 8F */
	}
	CHECK_EQ(ramp[399], 0x8F);
	for (size_t i = 0; i < 10; i++) {
		fz[i].p = &zeros[40 * i];
		fz[i].len = 40;
		fr[i].p = &ramp[40 * i];
		fr[i].len = 40;
	}
	CHECK_EQ(abisa_openssl_init(&o, &c, NULL), 0);

	/* Vec 1 (window 0): the salt in transmission order, every field little-endian. */
	abisa_v2_salt(salt, 0x123456, 0x692F7D80, 42, 1, 0);
	CHECK_MEM(salt, salt_vec1, 10);
	CHECK_EQ(abisa_v2_window_hash(&c, salt, fz, out), 0);
	CHECK_MEM(out, hash_vec1, 8);
	/* 410 octets are hashed, and the first 8 digest octets are kept unswapped. */
	memcpy(whole, salt, 10);
	memcpy(&whole[10], zeros, 400);
	one.p = whole;
	one.len = sizeof(whole);
	CHECK_EQ(abisa_openssl_sha256(&o, &one, 1, digest), 0);
	CHECK_MEM(out, digest, 8);

	/* Vec 2 (window 1): the same header, the ramp. */
	abisa_v2_salt(salt, 0x123456, 0x692F7D80, 42, 1, 1);
	CHECK_MEM(salt, salt_vec2, 10);
	CHECK_EQ(abisa_v2_window_hash(&c, salt, fr, out), 0);
	CHECK_MEM(out, hash_vec2, 8);

	/*
	 * Byte-order guard: Vec 1's fields encoded big-endian give another
	 * hash. An implementation that swaps the salt computes that one, so
	 * neither the salt nor the hash may equal it.
	 */
	two[0].p = salt_be;
	two[0].len = sizeof(salt_be);
	two[1].p = zeros;
	two[1].len = sizeof(zeros);
	CHECK_EQ(c.sha256_8(c.ctx, two, 2, out), 0);
	CHECK_MEM(out, hash_be, 8);
	abisa_v2_salt(salt, 0x123456, 0x692F7D80, 42, 1, 0);
	CHECK(memcmp(salt, salt_be, 10) != 0);
	CHECK_EQ(abisa_v2_window_hash(&c, salt, fz, out), 0);
	CHECK(memcmp(out, hash_be, 8) != 0);
	CHECK(memcmp(hash_vec1, hash_be, 8) != 0);

	/* Each salt field changes the hash: identical audio never repeats a hash. */
	static const struct {
		uint32_t bid, ts;
		uint8_t ctr, bis, win;
	} other[] = {
		{0x123457, 0x692F7D80, 42, 1, 0}, {0x123456, 0x692F7D81, 42, 1, 0},
		{0x123456, 0x692F7D80, 43, 1, 0}, {0x123456, 0x692F7D80, 42, 2, 0},
		{0x123456, 0x692F7D80, 42, 1, 1},
	};

	for (size_t i = 0; i < sizeof(other) / sizeof(other[0]); i++) {
		abisa_v2_salt(salt, other[i].bid, other[i].ts, other[i].ctr, other[i].bis,
			      other[i].win);
		CHECK_EQ(abisa_v2_window_hash(&c, salt, fz, out), 0);
		CHECK(memcmp(out, hash_vec1, 8) != 0);
	}
	/* The fields sit at salt offsets 0..2, 3..6, 7, 8 and 9; only 24 bits of the ID count. */
	abisa_v2_salt(salt, 0xFFA1B2C3, 0xD4E5F607, 0x18, 0x29, 0x3A);
	CHECK_MEM(salt,
		  ((const uint8_t[10]){0xC3, 0xB2, 0xA1, 0x07, 0xF6, 0xE5, 0xD4, 0x18, 0x29, 0x3A}),
		  10);

	/* Without the SHA-256 operation the hash fails rather than return garbage. */
	c.sha256_8 = NULL;
	CHECK_EQ(abisa_v2_window_hash(&c, salt_vec1, fz, out), -1);
	CHECK_EQ(abisa_v2_window_hash(NULL, salt_vec1, fz, out), -1);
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
	uint8_t ad[ABISA_V1_AD_SIZE(1, 1)];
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
	RUN(test_sha256_fips180);
	RUN(test_v2_hash_vectors);
	RUN(test_verify_ad_multi_key_backend_error);
	return harness_done();
}
