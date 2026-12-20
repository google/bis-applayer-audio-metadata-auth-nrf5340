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
#include <string.h>

#include <zephyr/ztest.h>

#include "fake_psa.h"
#include "abisa/abisa_wire.h"
#include "abisa_crypto_psa.h"
#include "abisa_v2_vectors.h"

static void reset_before(void *fixture)
{
	ARG_UNUSED(fixture);
	fake_psa_reset();
}

ZTEST_SUITE(crypto_psa_tests, NULL, NULL, reset_before, NULL, NULL);

ZTEST(crypto_psa_tests, test_init_and_error_paths)
{
	struct abisa_psa psa;
	struct abisa_crypto ops;
	uint8_t pub[ABISA_KEY_LEN];
	uint8_t seed[ABISA_KEY_LEN];

	g_fake_psa.init_status = PSA_ERROR_BAD_STATE;
	zassert_equal(abisa_psa_init(&psa, &ops, NULL), -1);

	fake_psa_reset();
	g_fake_psa.fail_import_on_call = 1;
	zassert_equal(abisa_psa_init(&psa, &ops, NULL), -2);
	zassert_equal(g_fake_psa.active_keys, 0);

	fake_psa_reset();
	g_fake_psa.fail_import_on_call = 2;
	memset(seed, 0x11, sizeof(seed));
	zassert_equal(abisa_psa_init(&psa, &ops, seed), -3);
	zassert_equal(g_fake_psa.active_keys, 0);

	/* Receive-only init: zero CMAC key imported, no signing key. */
	fake_psa_reset();
	zassert_equal(abisa_psa_init(&psa, &ops, NULL), 0);
	zassert_not_null(ops.cmac4);
	zassert_not_null(ops.ed25519_verify);
	zassert_is_null(ops.ed25519_sign);
	zassert_equal(abisa_psa_public_key(&psa, pub), -1);

	const struct fake_psa_key *cmac_k = fake_psa_find_key(psa.cmac_key);

	zassert_not_null(cmac_k);
	zassert_equal(cmac_k->attr.alg, PSA_ALG_CMAC);
	zassert_equal(cmac_k->attr.type, PSA_KEY_TYPE_AES);
	zassert_equal(cmac_k->attr.bits, 128u);
	zassert_equal(cmac_k->len, 16u);
	for (size_t i = 0; i < 16u; i++) {
		zassert_equal(cmac_k->data[i], 0u);
	}
}

ZTEST(crypto_psa_tests, test_cmac_scatter_and_abort_paths)
{
	struct abisa_psa psa;
	struct abisa_crypto ops;
	uint8_t a[] = {1, 2, 3};
	uint8_t b[] = {4, 5};
	struct abisa_buf parts[] = {
		{.p = a, .len = sizeof(a)},
		{.p = NULL, .len = 0},
		{.p = b, .len = sizeof(b)},
	};
	uint8_t out1[ABISA_V1_HASH_LEN], out2[ABISA_V1_HASH_LEN];
	uint8_t flat[] = {1, 2, 3, 4, 5};
	struct abisa_buf single = {.p = flat, .len = sizeof(flat)};

	zassert_equal(abisa_psa_init(&psa, &ops, NULL), 0);
	zassert_equal(ops.cmac4(ops.ctx, parts, ARRAY_SIZE(parts), out1), 0);
	/* Zero-length slice must be skipped without calling psa_mac_update. */
	zassert_equal(g_fake_psa.mac_update_calls, 2);
	zassert_equal(g_fake_psa.last_mac_len, sizeof(flat));
	zassert_mem_equal(g_fake_psa.last_mac_msg, flat, sizeof(flat));

	zassert_equal(ops.cmac4(ops.ctx, &single, 1, out2), 0);
	zassert_mem_equal(out1, out2, ABISA_V1_HASH_LEN);
	zassert_equal(g_fake_psa.active_mac_ops, 0);

	g_fake_psa.mac_setup_status = PSA_ERROR_BAD_STATE;
	zassert_equal(ops.cmac4(ops.ctx, &single, 1, out1), -1);
	zassert_equal(g_fake_psa.mac_abort_calls, 0);
	zassert_equal(psa.last_status, PSA_ERROR_BAD_STATE);

	g_fake_psa.mac_setup_status = PSA_SUCCESS;
	g_fake_psa.mac_update_status = PSA_ERROR_GENERIC_ERROR;
	zassert_equal(ops.cmac4(ops.ctx, &single, 1, out1), -1);
	zassert_equal(g_fake_psa.mac_abort_calls, 1);
	zassert_equal(g_fake_psa.active_mac_ops, 0);

	g_fake_psa.mac_update_status = PSA_SUCCESS;
	g_fake_psa.mac_finish_status = PSA_ERROR_GENERIC_ERROR;
	zassert_equal(ops.cmac4(ops.ctx, &single, 1, out1), -1);
	zassert_equal(g_fake_psa.mac_abort_calls, 2);
	zassert_equal(g_fake_psa.active_mac_ops, 0);

	g_fake_psa.mac_finish_status = PSA_SUCCESS;
	g_fake_psa.override_mac_len = 8u;
	zassert_equal(ops.cmac4(ops.ctx, &single, 1, out1), -1);
	zassert_equal(g_fake_psa.mac_abort_calls, 3);
	zassert_equal(g_fake_psa.active_mac_ops, 0);
}

/* The frames of a window: 10 SDUs of sdu_len octets, concatenated in audio. */
static void window_of(struct abisa_buf frames[ABISA_V2_FRAMES_PER_WINDOW], const uint8_t *audio,
		      size_t sdu_len)
{
	for (unsigned int i = 0; i < ABISA_V2_FRAMES_PER_WINDOW; i++) {
		frames[i].p = &audio[sdu_len * i];
		frames[i].len = sdu_len;
	}
}

/*
 * The reference vectors of payload version 2 through the PSA backend
 * (PSA_ALG_SHA_256): SHA-256(salt || 400 octets), first 8 octets, for
 * Broadcast_ID 0x123456, Timestamp 0x692F7D80, Counter 42, BIS_index 1.
 */
ZTEST(crypto_psa_tests, test_sha256_reference_vectors)
{
	static const uint8_t salt_win0[ABISA_V2_SALT_LEN] = {
		0x56, 0x34, 0x12, 0x80, 0x7d, 0x2f, 0x69, 0x2a, 0x01, 0x00,
	};
	static const uint8_t salt_win1[ABISA_V2_SALT_LEN] = {
		0x56, 0x34, 0x12, 0x80, 0x7d, 0x2f, 0x69, 0x2a, 0x01, 0x01,
	};
	/* The salt of window 0 with its Broadcast_ID and Timestamp big-endian: wrong. */
	static const uint8_t salt_big_endian[ABISA_V2_SALT_LEN] = {
		0x12, 0x34, 0x56, 0x69, 0x2f, 0x7d, 0x80, 0x2a, 0x01, 0x00,
	};
	static const uint8_t vec1[ABISA_V2_HASH_LEN] = {
		0x01, 0x15, 0xe0, 0x3a, 0x70, 0xd8, 0x53, 0x17,
	};
	static const uint8_t vec2[ABISA_V2_HASH_LEN] = {
		0xbb, 0x49, 0x29, 0xf3, 0xee, 0xd7, 0x85, 0x5f,
	};
	static const uint8_t guard[ABISA_V2_HASH_LEN] = {
		0x5b, 0x59, 0xf1, 0xcd, 0xbe, 0xb8, 0x53, 0x27,
	};
	static uint8_t audio[400];
	struct abisa_buf frames[ABISA_V2_FRAMES_PER_WINDOW];
	uint8_t salt[ABISA_V2_SALT_LEN], h[ABISA_V2_HASH_LEN];
	struct abisa_psa psa;
	struct abisa_crypto ops;

	zassert_equal(abisa_psa_init(&psa, &ops, NULL), 0);
	zassert_not_null(ops.sha256_8);
	window_of(frames, audio, 40);

	/* Vec 1: window 0 over 400 zero octets. */
	memset(audio, 0, sizeof(audio));
	abisa_v2_salt(salt, 0x123456u, 0x692F7D80u, 42, 1, 0);
	zassert_mem_equal(salt, salt_win0, sizeof(salt));
	zassert_equal(abisa_v2_window_hash(&ops, salt, frames, h), 0);
	zassert_mem_equal(h, vec1, sizeof(h));
	/* The 410 octets went to the driver in one call: the salt, then the audio. */
	zassert_equal(g_fake_psa.hash_compute_calls, 1);
	zassert_equal(g_fake_psa.hash_setup_calls, 0);
	zassert_equal(g_fake_psa.last_hash_len, 410u);
	zassert_mem_equal(g_fake_psa.last_hash_msg, salt_win0, sizeof(salt_win0));
	zassert_mem_equal(&g_fake_psa.last_hash_msg[10], audio, sizeof(audio));

	/* Vec 2: window 1 over the ramp 00 01 .. FF 00 .. 8F. */
	for (size_t i = 0; i < sizeof(audio); i++) {
		audio[i] = (uint8_t)i;
	}
	abisa_v2_salt(salt, 0x123456u, 0x692F7D80u, 42, 1, 1);
	zassert_mem_equal(salt, salt_win1, sizeof(salt));
	zassert_equal(abisa_v2_window_hash(&ops, salt, frames, h), 0);
	zassert_mem_equal(h, vec2, sizeof(h));
	zassert_mem_equal(&g_fake_psa.last_hash_msg[10], audio, sizeof(audio));

	/*
	 * The byte-order guard: a big-endian salt gives another hash, which
	 * must never be taken for Vec 1.
	 */
	memset(audio, 0, sizeof(audio));
	zassert_equal(abisa_v2_window_hash(&ops, salt_big_endian, frames, h), 0);
	zassert_mem_equal(h, guard, sizeof(h));
	zassert_true(memcmp(h, vec1, sizeof(h)) != 0);
	zassert_true(memcmp(salt_win0, salt_big_endian, sizeof(salt_win0)) != 0);
	zassert_equal(g_fake_psa.active_hash_ops, 0);
	abisa_psa_deinit(&psa);
}

/* Every SHA-256, window-hash and salt-guard vector of tests/vectors, through the backend. */
ZTEST(crypto_psa_tests, test_sha256_vector_file)
{
	struct abisa_psa psa;
	struct abisa_crypto ops;
	uint8_t h[ABISA_V2_HASH_LEN];

	zassert_equal(abisa_psa_init(&psa, &ops, NULL), 0);
	for (size_t i = 0; i < ARRAY_SIZE(xv2_sha256_vectors); i++) {
		const struct xv2_sha256 *x = &xv2_sha256_vectors[i];
		const struct abisa_buf part = {.p = x->msg, .len = x->msg_len};

		zassert_equal(ops.sha256_8(ops.ctx, &part, 1, h), 0);
		zassert_mem_equal(h, x->digest, sizeof(h), "sha256 vector %zu", i);
	}
	for (size_t i = 0; i < ARRAY_SIZE(xv2_hash_vectors); i++) {
		const struct xv2_hash *x = &xv2_hash_vectors[i];
		struct abisa_buf frames[ABISA_V2_FRAMES_PER_WINDOW];
		uint8_t salt[ABISA_V2_SALT_LEN];

		abisa_v2_salt(salt, x->broadcast_id, x->timestamp, x->counter, x->bis_index,
			      x->window_index);
		zassert_mem_equal(salt, x->salt, sizeof(salt), "%s", x->name);
		window_of(frames, x->audio, x->sdu_len);
		zassert_equal(abisa_v2_window_hash(&ops, salt, frames, h), 0, "%s", x->name);
		zassert_mem_equal(h, x->hash, sizeof(h), "%s", x->name);
		zassert_equal(g_fake_psa.last_hash_len, sizeof(salt) + x->audio_len, "%s", x->name);
	}
	for (size_t i = 0; i < ARRAY_SIZE(xv2_guard_vectors); i++) {
		const struct xv2_guard *x = &xv2_guard_vectors[i];
		struct abisa_buf frames[ABISA_V2_FRAMES_PER_WINDOW];

		window_of(frames, x->audio, x->audio_len / ABISA_V2_FRAMES_PER_WINDOW);
		zassert_equal(abisa_v2_window_hash(&ops, x->right_salt, frames, h), 0);
		zassert_mem_equal(h, x->right_hash, sizeof(h), "%s", x->name);
		zassert_equal(abisa_v2_window_hash(&ops, x->wrong_salt, frames, h), 0);
		zassert_mem_equal(h, x->wrong_hash, sizeof(h), "%s", x->name);
		zassert_true(memcmp(x->wrong_hash, x->right_hash, sizeof(h)) != 0, "%s", x->name);
	}
	zassert_equal(g_fake_psa.active_hash_ops, 0);
	abisa_psa_deinit(&psa);
}

/*
 * Input that fits the backend's buffer goes to the driver in one call;
 * longer input part by part, skipping empty parts. Both give the same hash,
 * and every failure is reported with no hash operation left open.
 */
ZTEST(crypto_psa_tests, test_sha256_scatter_and_error_paths)
{
	static uint8_t big[ABISA_PSA_HASH_IN + 37u];
	uint8_t a[] = {1, 2, 3};
	uint8_t b[] = {4, 5};
	uint8_t flat[] = {1, 2, 3, 4, 5};
	struct abisa_buf parts[] = {
		{.p = a, .len = sizeof(a)},
		{.p = NULL, .len = 0},
		{.p = b, .len = sizeof(b)},
	};
	struct abisa_buf single = {.p = flat, .len = sizeof(flat)};
	struct abisa_buf halves[3];
	uint8_t out1[ABISA_V2_HASH_LEN], out2[ABISA_V2_HASH_LEN], digest[32];
	struct abisa_psa psa;
	struct abisa_crypto ops;

	zassert_equal(abisa_psa_init(&psa, &ops, NULL), 0);

	/* Short input: gathered, one psa_hash_compute. */
	zassert_equal(ops.sha256_8(ops.ctx, parts, ARRAY_SIZE(parts), out1), 0);
	zassert_equal(g_fake_psa.hash_compute_calls, 1);
	zassert_equal(g_fake_psa.hash_update_calls, 0);
	zassert_equal(g_fake_psa.last_hash_len, sizeof(flat));
	zassert_mem_equal(g_fake_psa.last_hash_msg, flat, sizeof(flat));
	zassert_equal(ops.sha256_8(ops.ctx, &single, 1, out2), 0);
	zassert_mem_equal(out1, out2, sizeof(out1));
	fake_psa_sha256(flat, sizeof(flat), digest);
	zassert_mem_equal(out1, digest, sizeof(out1)); /* the first 8 octets, in digest order */

	/* Exactly the buffer's size still goes in one call. */
	for (size_t i = 0; i < sizeof(big); i++) {
		big[i] = (uint8_t)(i * 7u + 1u);
	}
	halves[0] = (struct abisa_buf){.p = big, .len = 100};
	halves[1] = (struct abisa_buf){.p = NULL, .len = 0};
	halves[2] = (struct abisa_buf){.p = &big[100], .len = ABISA_PSA_HASH_IN - 100u};
	zassert_equal(ops.sha256_8(ops.ctx, halves, 3, out1), 0);
	zassert_equal(g_fake_psa.hash_compute_calls, 3);
	zassert_equal(g_fake_psa.hash_setup_calls, 0);
	fake_psa_sha256(big, ABISA_PSA_HASH_IN, digest);
	zassert_mem_equal(out1, digest, sizeof(out1));

	/* One octet more: setup, an update per part that isn't empty, finish. */
	halves[2].len = sizeof(big) - 100u;
	zassert_equal(ops.sha256_8(ops.ctx, halves, 3, out1), 0);
	zassert_equal(g_fake_psa.hash_compute_calls, 3);
	zassert_equal(g_fake_psa.hash_setup_calls, 1);
	zassert_equal(g_fake_psa.hash_update_calls, 2);
	zassert_equal(g_fake_psa.hash_finish_calls, 1);
	zassert_equal(g_fake_psa.last_hash_len, sizeof(big));
	fake_psa_sha256(big, sizeof(big), digest);
	zassert_mem_equal(out1, digest, sizeof(out1));
	zassert_equal(g_fake_psa.active_hash_ops, 0);

	/* The one-call path: a failing driver, and a digest of the wrong length. */
	g_fake_psa.hash_compute_status = PSA_ERROR_HARDWARE_FAILURE;
	zassert_equal(ops.sha256_8(ops.ctx, &single, 1, out1), -1);
	zassert_equal(psa.last_status, PSA_ERROR_HARDWARE_FAILURE);
	g_fake_psa.hash_compute_status = PSA_SUCCESS;
	g_fake_psa.override_hash_len = 20u;
	zassert_equal(ops.sha256_8(ops.ctx, &single, 1, out1), -1);
	g_fake_psa.override_hash_len = 0u;

	/* The part-by-part path: setup, update and finish failures, each without a leak. */
	g_fake_psa.hash_setup_status = PSA_ERROR_BAD_STATE;
	zassert_equal(ops.sha256_8(ops.ctx, halves, 3, out1), -1);
	zassert_equal(psa.last_status, PSA_ERROR_BAD_STATE);
	zassert_equal(g_fake_psa.hash_abort_calls, 0);
	g_fake_psa.hash_setup_status = PSA_SUCCESS;
	g_fake_psa.hash_update_status = PSA_ERROR_GENERIC_ERROR;
	zassert_equal(ops.sha256_8(ops.ctx, halves, 3, out1), -1);
	zassert_equal(g_fake_psa.hash_abort_calls, 1);
	zassert_equal(g_fake_psa.active_hash_ops, 0);
	g_fake_psa.hash_update_status = PSA_SUCCESS;
	g_fake_psa.hash_finish_status = PSA_ERROR_GENERIC_ERROR;
	zassert_equal(ops.sha256_8(ops.ctx, halves, 3, out1), -1);
	zassert_equal(g_fake_psa.hash_abort_calls, 2);
	zassert_equal(g_fake_psa.active_hash_ops, 0);
	g_fake_psa.hash_finish_status = PSA_SUCCESS;
	g_fake_psa.override_hash_len = 20u;
	zassert_equal(ops.sha256_8(ops.ctx, halves, 3, out1), -1);
	zassert_equal(g_fake_psa.hash_abort_calls, 3);
	zassert_equal(g_fake_psa.active_hash_ops, 0);
	g_fake_psa.override_hash_len = 0u;

	/* And it works again afterwards. */
	zassert_equal(ops.sha256_8(ops.ctx, &single, 1, out2), 0);
	fake_psa_sha256(flat, sizeof(flat), digest);
	zassert_mem_equal(out2, digest, sizeof(out2));
	abisa_psa_deinit(&psa);
}

ZTEST(crypto_psa_tests, test_pub_cache_lru_and_verify_statuses)
{
	struct abisa_psa psa;
	struct abisa_crypto ops;
	uint8_t pubs[5][ABISA_KEY_LEN];
	uint8_t msg[8] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};
	uint8_t sig[ABISA_SIG_LEN];
	psa_key_id_t ids[4];

	zassert_equal(abisa_psa_init(&psa, &ops, NULL), 0);
	for (int i = 0; i < 5; i++) {
		memset(pubs[i], (uint8_t)(0x20 + i), ABISA_KEY_LEN);
	}
	memset(sig, 0, sizeof(sig));

	/* Fill all 4 cache slots cleanly (1 import per distinct key). */
	for (int i = 0; i < 4; i++) {
		sig[0] = (uint8_t)(pubs[i][0] ^ (uint8_t)sizeof(msg));
		zassert_equal(ops.ed25519_verify(ops.ctx, pubs[i], msg, sizeof(msg), sig), 0);
		ids[i] = g_fake_psa.last_verify_id;
	}
	zassert_equal(g_fake_psa.import_calls, 5); /* 1 CMAC + 4 pub keys */
	zassert_equal(g_fake_psa.active_keys, 5);

	/* Re-using key 0 hits cache and bumps its recency past key 1. */
	sig[0] = (uint8_t)(pubs[0][0] ^ (uint8_t)sizeof(msg));
	zassert_equal(ops.ed25519_verify(ops.ctx, pubs[0], msg, sizeof(msg), sig), 0);
	zassert_equal(g_fake_psa.import_calls, 5);
	zassert_equal(g_fake_psa.destroy_calls, 0);

	/* Importing 5th key must evict LRU key 1, leaving key 0 alive. */
	sig[0] = (uint8_t)(pubs[4][0] ^ (uint8_t)sizeof(msg));
	zassert_equal(ops.ed25519_verify(ops.ctx, pubs[4], msg, sizeof(msg), sig), 0);
	zassert_equal(g_fake_psa.destroy_calls, 1);
	zassert_equal(g_fake_psa.last_destroyed_id, ids[1]);
	zassert_not_null(fake_psa_find_key(ids[0]));
	zassert_is_null(fake_psa_find_key(ids[1]));
	zassert_equal(g_fake_psa.active_keys, 5);

	/* Invalid signature returns 1; other PSA failure returns -1. Both keep the status. */
	sig[0] ^= 1u;
	zassert_equal(ops.ed25519_verify(ops.ctx, pubs[0], msg, sizeof(msg), sig), 1);
	zassert_equal(psa.last_status, PSA_ERROR_INVALID_SIGNATURE);

	g_fake_psa.verify_status = PSA_ERROR_GENERIC_ERROR;
	zassert_equal(ops.ed25519_verify(ops.ctx, pubs[0], msg, sizeof(msg), sig), -1);
	zassert_equal(psa.last_status, PSA_ERROR_GENERIC_ERROR);

	g_fake_psa.verify_status = PSA_SUCCESS;
	psa.last_status = PSA_SUCCESS;
	g_fake_psa.fail_import_on_call = g_fake_psa.import_calls + 1;
	zassert_equal(ops.ed25519_verify(ops.ctx, pubs[1], msg, sizeof(msg), sig), -1);
	zassert_not_equal(psa.last_status, PSA_SUCCESS);
}

/*
 * The CryptoCell-312 driver reports a non-verifying signature as a hardware
 * failure: the backend checks the known-good signature to tell the 2 apart.
 */
ZTEST(crypto_psa_tests, test_verify_hardware_failure_status)
{
	struct abisa_psa psa;
	struct abisa_crypto ops;
	uint8_t pub[ABISA_KEY_LEN];
	uint8_t msg[4] = {1, 2, 3, 4};
	uint8_t sig[ABISA_SIG_LEN];
	int calls;

	zassert_equal(abisa_psa_init(&psa, &ops, NULL), 0);
	memset(pub, 0x31, sizeof(pub));
	memset(sig, 0, sizeof(sig));
	g_fake_psa.invalid_status = PSA_ERROR_HARDWARE_FAILURE;
	g_fake_psa.good_pub = abisa_psa_kat_pub;

	sig[0] = (uint8_t)(pub[0] ^ (uint8_t)sizeof(msg));
	zassert_equal(ops.ed25519_verify(ops.ctx, pub, msg, sizeof(msg), sig), 0);

	/* Invalid: the known-good signature still verifies (one extra call). */
	sig[0] ^= 1u;
	calls = g_fake_psa.verify_calls;
	zassert_equal(ops.ed25519_verify(ops.ctx, pub, msg, sizeof(msg), sig), 1);
	zassert_equal(g_fake_psa.verify_calls, calls + 2);
	zassert_equal(psa.last_status, PSA_ERROR_HARDWARE_FAILURE);
	zassert_mem_equal(g_fake_psa.last_verify_sig, abisa_psa_kat_sig, ABISA_SIG_LEN);

	/* A real fault: the known-good signature fails too. */
	g_fake_psa.verify_status = PSA_ERROR_HARDWARE_FAILURE;
	zassert_equal(ops.ed25519_verify(ops.ctx, pub, msg, sizeof(msg), sig), -1);
	zassert_equal(psa.last_status, PSA_ERROR_HARDWARE_FAILURE);

	/* A standard driver: no extra call. */
	g_fake_psa.verify_status = PSA_SUCCESS;
	g_fake_psa.invalid_status = PSA_SUCCESS;
	calls = g_fake_psa.verify_calls;
	zassert_equal(ops.ed25519_verify(ops.ctx, pub, msg, sizeof(msg), sig), 1);
	zassert_equal(g_fake_psa.verify_calls, calls + 1);
}

ZTEST(crypto_psa_tests, test_sign_export_and_wire_roundtrip)
{
	struct abisa_psa psa;
	struct abisa_crypto ops;
	uint8_t seed[ABISA_KEY_LEN];
	uint8_t pub[ABISA_KEY_LEN];
	uint8_t ad[ABISA_MAX_AD_SIZE];
	struct abisa_fields f = {
		.version = ABISA_VERSION_1,
		.broadcast_id = 0x123456u,
		.counter = 7u,
		.timestamp = 123u,
		.lag_field = 0x8002u,
		.num_bis = 1u,
		.hashes_per_bis = 2u,
	};
	const uint8_t hashes[2 * ABISA_V1_HASH_LEN] = {
		0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44,
	};

	memset(seed, 0x44, sizeof(seed));
	zassert_equal(abisa_psa_init(&psa, &ops, seed), 0);
	zassert_equal(abisa_psa_public_key(&psa, pub), 0);
	size_t ad_len = abisa_wire_encode(&f, hashes, ad, sizeof(ad));

	zassert_true(ad_len > 0u);
	zassert_equal(abisa_sign_ad(&ops, ad, ad_len), 0);
	zassert_equal(abisa_verify_ad(&ops, (const uint8_t(*)[ABISA_KEY_LEN])pub, 1u, ad, ad_len),
		      0);

	/* Export/sign error handling. */
	g_fake_psa.override_export_len = 16u;
	zassert_equal(abisa_psa_public_key(&psa, pub), -1);
	g_fake_psa.override_export_len = 0u;
	g_fake_psa.export_status = PSA_ERROR_GENERIC_ERROR;
	zassert_equal(abisa_psa_public_key(&psa, pub), -1);

	uint8_t sig[ABISA_SIG_LEN];

	g_fake_psa.override_sig_len = 32u;
	zassert_equal(ops.ed25519_sign(ops.ctx, pub, sizeof(pub), sig), -1);
	g_fake_psa.override_sig_len = 0u;
	g_fake_psa.sign_status = PSA_ERROR_GENERIC_ERROR;
	zassert_equal(ops.ed25519_sign(ops.ctx, pub, sizeof(pub), sig), -1);

	abisa_psa_deinit(&psa);
	zassert_equal(g_fake_psa.active_keys, 0);
	abisa_psa_deinit(NULL);
}

ZTEST(crypto_psa_tests, test_kat_key_does_not_evict_pub_cache)
{
	struct abisa_psa psa;
	struct abisa_crypto ops;
	uint8_t pubs[ABISA_PSA_PUB_CACHE][ABISA_KEY_LEN];
	uint8_t msg[4] = {1, 2, 3, 4};
	uint8_t sig[ABISA_SIG_LEN];
	psa_key_id_t ids[ABISA_PSA_PUB_CACHE];

	zassert_equal(abisa_psa_init(&psa, &ops, NULL), 0);
	g_fake_psa.invalid_status = PSA_ERROR_HARDWARE_FAILURE;
	g_fake_psa.good_pub = abisa_psa_kat_pub;
	memset(sig, 0, sizeof(sig));
	for (int i = 0; i < ABISA_PSA_PUB_CACHE; i++) {
		memset(pubs[i], (uint8_t)(0x50 + i), ABISA_KEY_LEN);
		sig[0] = (uint8_t)(pubs[i][0] ^ (uint8_t)sizeof(msg));
		zassert_equal(ops.ed25519_verify(ops.ctx, pubs[i], msg, sizeof(msg), sig), 0);
		ids[i] = g_fake_psa.last_verify_id;
	}
	int imports_before = g_fake_psa.import_calls;

	/* Repeated forged signatures across all 4 cached keys must never evict them. */
	sig[0] = 0xffu;
	for (int round = 0; round < 2; round++) {
		for (int i = 0; i < ABISA_PSA_PUB_CACHE; i++) {
			zassert_equal(ops.ed25519_verify(ops.ctx, pubs[i], msg, sizeof(msg), sig),
				      1);
		}
	}
	/* Only 1 extra import for kat_key; 0 cache evictions. */
	zassert_equal(g_fake_psa.import_calls, imports_before + 1);
	zassert_equal(g_fake_psa.destroy_calls, 0);
	for (int i = 0; i < ABISA_PSA_PUB_CACHE; i++) {
		zassert_not_null(fake_psa_find_key(ids[i]));
	}
	abisa_psa_deinit(&psa);
	zassert_equal(g_fake_psa.active_keys, 0);
}
