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

#include "fake_psa.h"

struct fake_psa_state g_fake_psa;

static uint8_t mac_acc[FAKE_PSA_MAX_MSG];
static size_t mac_acc_len;
static uint8_t hash_acc[FAKE_PSA_MAX_HASH_MSG];
static size_t hash_acc_len;

void fake_psa_reset(void)
{
	memset(&g_fake_psa, 0, sizeof(g_fake_psa));
	memset(mac_acc, 0, sizeof(mac_acc));
	mac_acc_len = 0;
	memset(hash_acc, 0, sizeof(hash_acc));
	hash_acc_len = 0;
	g_fake_psa.next_id = 1;
}

/* ---- SHA-256 (FIPS 180-4), so that the reference vectors can be checked through PSA ---- */

static uint32_t rotr(uint32_t x, unsigned int n)
{
	return (x >> n) | (x << (32u - n));
}

static void sha256_block(uint32_t h[8], const uint8_t *p)
{
	static const uint32_t k[64] = {
		0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
		0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
		0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
		0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
		0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
		0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
		0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
		0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
		0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
		0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
		0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
	};
	uint32_t w[64], v[8];

	for (int t = 0; t < 16; t++) {
		w[t] = ((uint32_t)p[4 * t] << 24) | ((uint32_t)p[4 * t + 1] << 16) |
		       ((uint32_t)p[4 * t + 2] << 8) | (uint32_t)p[4 * t + 3];
	}
	for (int t = 16; t < 64; t++) {
		const uint32_t s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3);
		const uint32_t s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10);

		w[t] = w[t - 16] + s0 + w[t - 7] + s1;
	}
	memcpy(v, h, sizeof(v));
	for (int t = 0; t < 64; t++) {
		const uint32_t s1 = rotr(v[4], 6) ^ rotr(v[4], 11) ^ rotr(v[4], 25);
		const uint32_t ch = (v[4] & v[5]) ^ (~v[4] & v[6]);
		const uint32_t t1 = v[7] + s1 + ch + k[t] + w[t];
		const uint32_t s0 = rotr(v[0], 2) ^ rotr(v[0], 13) ^ rotr(v[0], 22);
		const uint32_t maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
		const uint32_t t2 = s0 + maj;

		v[7] = v[6];
		v[6] = v[5];
		v[5] = v[4];
		v[4] = v[3] + t1;
		v[3] = v[2];
		v[2] = v[1];
		v[1] = v[0];
		v[0] = t1 + t2;
	}
	for (int i = 0; i < 8; i++) {
		h[i] += v[i];
	}
}

void fake_psa_sha256(const uint8_t *msg, size_t len, uint8_t digest[32])
{
	uint32_t h[8] = {
		0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
		0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
	};
	uint8_t tail[128] = {0};
	const size_t rest = len % 64u;
	const size_t tail_len = rest < 56u ? 64u : 128u;
	const uint64_t bits = (uint64_t)len * 8u;
	size_t i;

	for (i = 0; i + 64u <= len; i += 64u) {
		sha256_block(h, &msg[i]);
	}
	if (rest > 0) {
		memcpy(tail, &msg[i], rest);
	}
	tail[rest] = 0x80u;
	for (int b = 0; b < 8; b++) {
		tail[tail_len - 1u - (size_t)b] = (uint8_t)(bits >> (8 * b));
	}
	sha256_block(h, tail);
	if (tail_len == 128u) {
		sha256_block(h, &tail[64]);
	}
	for (i = 0; i < 8u; i++) {
		digest[4u * i] = (uint8_t)(h[i] >> 24);
		digest[4u * i + 1u] = (uint8_t)(h[i] >> 16);
		digest[4u * i + 2u] = (uint8_t)(h[i] >> 8);
		digest[4u * i + 3u] = (uint8_t)h[i];
	}
}

const struct fake_psa_key *fake_psa_find_key(psa_key_id_t id)
{
	for (int i = 0; i < FAKE_PSA_MAX_KEYS; i++) {
		if (g_fake_psa.keys[i].used && g_fake_psa.keys[i].id == id) {
			return &g_fake_psa.keys[i];
		}
	}
	return NULL;
}

static struct fake_psa_key *find_mut(psa_key_id_t id)
{
	for (int i = 0; i < FAKE_PSA_MAX_KEYS; i++) {
		if (g_fake_psa.keys[i].used && g_fake_psa.keys[i].id == id) {
			return &g_fake_psa.keys[i];
		}
	}
	return NULL;
}

psa_status_t psa_crypto_init(void)
{
	g_fake_psa.init_calls++;
	if (g_fake_psa.init_status != PSA_SUCCESS) {
		return g_fake_psa.init_status;
	}
	g_fake_psa.initialized = true;
	return PSA_SUCCESS;
}

psa_status_t psa_import_key(const psa_key_attributes_t *attributes, const uint8_t *data,
			    size_t data_length, psa_key_id_t *key)
{
	g_fake_psa.import_calls++;
	if (!g_fake_psa.initialized || attributes == NULL || data == NULL || key == NULL) {
		return PSA_ERROR_BAD_STATE;
	}
	if (g_fake_psa.fail_import_on_call != 0 &&
	    g_fake_psa.import_calls == g_fake_psa.fail_import_on_call) {
		return g_fake_psa.import_fail_status != PSA_SUCCESS
			       ? g_fake_psa.import_fail_status
			       : PSA_ERROR_INSUFFICIENT_MEMORY;
	}
	if (data_length > sizeof(g_fake_psa.keys[0].data)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	for (int i = 0; i < FAKE_PSA_MAX_KEYS; i++) {
		if (!g_fake_psa.keys[i].used) {
			g_fake_psa.keys[i].used = true;
			g_fake_psa.keys[i].id = g_fake_psa.next_id++;
			g_fake_psa.keys[i].attr = *attributes;
			g_fake_psa.keys[i].len = data_length;
			memcpy(g_fake_psa.keys[i].data, data, data_length);
			*key = g_fake_psa.keys[i].id;
			g_fake_psa.active_keys++;
			return PSA_SUCCESS;
		}
	}
	return PSA_ERROR_INSUFFICIENT_MEMORY;
}

psa_status_t psa_destroy_key(psa_key_id_t key)
{
	g_fake_psa.destroy_calls++;
	struct fake_psa_key *k = find_mut(key);

	if (k == NULL) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	g_fake_psa.last_destroyed_id = key;
	k->used = false;
	g_fake_psa.active_keys--;
	return PSA_SUCCESS;
}

psa_status_t psa_export_public_key(psa_key_id_t key, uint8_t *data, size_t data_size,
				   size_t *data_length)
{
	g_fake_psa.export_calls++;
	const struct fake_psa_key *k = fake_psa_find_key(key);

	if (k == NULL || data == NULL || data_length == NULL) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (g_fake_psa.export_status != PSA_SUCCESS) {
		return g_fake_psa.export_status;
	}
	size_t n = g_fake_psa.override_export_len ? g_fake_psa.override_export_len : 32u;

	if (data_size < n) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	/* Deterministic derived public bytes from private seed. */
	for (size_t i = 0; i < n; i++) {
		data[i] = (uint8_t)(k->data[i % k->len] ^ 0xa5u ^ (uint8_t)i);
	}
	*data_length = n;
	return PSA_SUCCESS;
}

psa_status_t psa_mac_sign_setup(psa_mac_operation_t *operation, psa_key_id_t key,
				psa_algorithm_t alg)
{
	g_fake_psa.mac_setup_calls++;
	const struct fake_psa_key *k = fake_psa_find_key(key);

	if (!g_fake_psa.initialized || operation == NULL || k == NULL || alg != PSA_ALG_CMAC) {
		return PSA_ERROR_BAD_STATE;
	}
	if (g_fake_psa.mac_setup_status != PSA_SUCCESS) {
		return g_fake_psa.mac_setup_status;
	}
	operation->handle = 1;
	mac_acc_len = 0;
	g_fake_psa.active_mac_ops++;
	return PSA_SUCCESS;
}

psa_status_t psa_mac_update(psa_mac_operation_t *operation, const uint8_t *input,
			    size_t input_length)
{
	g_fake_psa.mac_update_calls++;
	if (operation == NULL || operation->handle == 0) {
		return PSA_ERROR_BAD_STATE;
	}
	if (g_fake_psa.mac_update_status != PSA_SUCCESS) {
		return g_fake_psa.mac_update_status;
	}
	if (mac_acc_len + input_length > sizeof(mac_acc)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (input_length > 0) {
		memcpy(&mac_acc[mac_acc_len], input, input_length);
		mac_acc_len += input_length;
	}
	return PSA_SUCCESS;
}

psa_status_t psa_mac_sign_finish(psa_mac_operation_t *operation, uint8_t *mac, size_t mac_size,
				 size_t *mac_length)
{
	g_fake_psa.mac_finish_calls++;
	if (operation == NULL || operation->handle == 0 || mac == NULL || mac_length == NULL) {
		return PSA_ERROR_BAD_STATE;
	}
	if (g_fake_psa.mac_finish_status != PSA_SUCCESS) {
		return g_fake_psa.mac_finish_status;
	}
	size_t n = g_fake_psa.override_mac_len ? g_fake_psa.override_mac_len : 16u;

	if (mac_size < n) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	memcpy(g_fake_psa.last_mac_msg, mac_acc, mac_acc_len);
	g_fake_psa.last_mac_len = mac_acc_len;

	uint32_t h = 0x811c9dc5u;

	for (size_t i = 0; i < mac_acc_len; i++) {
		h ^= mac_acc[i];
		h *= 16777619u;
	}
	memset(mac, 0x5au, n);
	mac[0] = (uint8_t)(h >> 24);
	mac[1] = (uint8_t)(h >> 16);
	mac[2] = (uint8_t)(h >> 8);
	mac[3] = (uint8_t)h;
	*mac_length = n;
	operation->handle = 0;
	g_fake_psa.active_mac_ops--;
	return PSA_SUCCESS;
}

psa_status_t psa_mac_abort(psa_mac_operation_t *operation)
{
	g_fake_psa.mac_abort_calls++;
	if (operation != NULL && operation->handle != 0) {
		operation->handle = 0;
		g_fake_psa.active_mac_ops--;
	}
	return PSA_SUCCESS;
}

/* The digest of msg, as psa_hash_finish() and psa_hash_compute() hand it out. */
static psa_status_t hash_out(const uint8_t *msg, size_t len, uint8_t *hash, size_t hash_size,
			     size_t *hash_length)
{
	const size_t n = g_fake_psa.override_hash_len ? g_fake_psa.override_hash_len : 32u;
	uint8_t digest[32];

	if (hash_size < n) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (len > 0) {
		memcpy(g_fake_psa.last_hash_msg, msg, len);
	}
	g_fake_psa.last_hash_len = len;
	fake_psa_sha256(msg, len, digest);
	memcpy(hash, digest, n < sizeof(digest) ? n : sizeof(digest));
	*hash_length = n;
	return PSA_SUCCESS;
}

psa_status_t psa_hash_setup(psa_hash_operation_t *operation, psa_algorithm_t alg)
{
	g_fake_psa.hash_setup_calls++;
	if (!g_fake_psa.initialized || operation == NULL || operation->handle != 0 ||
	    alg != PSA_ALG_SHA_256) {
		return PSA_ERROR_BAD_STATE;
	}
	if (g_fake_psa.hash_setup_status != PSA_SUCCESS) {
		return g_fake_psa.hash_setup_status;
	}
	operation->handle = 1;
	hash_acc_len = 0;
	g_fake_psa.active_hash_ops++;
	return PSA_SUCCESS;
}

psa_status_t psa_hash_update(psa_hash_operation_t *operation, const uint8_t *input,
			     size_t input_length)
{
	g_fake_psa.hash_update_calls++;
	if (operation == NULL || operation->handle == 0) {
		return PSA_ERROR_BAD_STATE;
	}
	if (g_fake_psa.hash_update_status != PSA_SUCCESS) {
		return g_fake_psa.hash_update_status;
	}
	if (hash_acc_len + input_length > sizeof(hash_acc)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (input_length > 0) {
		memcpy(&hash_acc[hash_acc_len], input, input_length);
		hash_acc_len += input_length;
	}
	return PSA_SUCCESS;
}

psa_status_t psa_hash_finish(psa_hash_operation_t *operation, uint8_t *hash, size_t hash_size,
			     size_t *hash_length)
{
	psa_status_t st;

	g_fake_psa.hash_finish_calls++;
	if (operation == NULL || operation->handle == 0 || hash == NULL || hash_length == NULL) {
		return PSA_ERROR_BAD_STATE;
	}
	if (g_fake_psa.hash_finish_status != PSA_SUCCESS) {
		return g_fake_psa.hash_finish_status;
	}
	st = hash_out(hash_acc, hash_acc_len, hash, hash_size, hash_length);
	if (st == PSA_SUCCESS) {
		operation->handle = 0;
		g_fake_psa.active_hash_ops--;
	}
	return st;
}

psa_status_t psa_hash_abort(psa_hash_operation_t *operation)
{
	g_fake_psa.hash_abort_calls++;
	if (operation != NULL && operation->handle != 0) {
		operation->handle = 0;
		g_fake_psa.active_hash_ops--;
	}
	return PSA_SUCCESS;
}

psa_status_t psa_hash_compute(psa_algorithm_t alg, const uint8_t *input, size_t input_length,
			      uint8_t *hash, size_t hash_size, size_t *hash_length)
{
	g_fake_psa.hash_compute_calls++;
	if (!g_fake_psa.initialized || alg != PSA_ALG_SHA_256 || hash == NULL ||
	    hash_length == NULL || (input == NULL && input_length != 0) ||
	    input_length > sizeof(g_fake_psa.last_hash_msg)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (g_fake_psa.hash_compute_status != PSA_SUCCESS) {
		return g_fake_psa.hash_compute_status;
	}
	return hash_out(input, input_length, hash, hash_size, hash_length);
}

psa_status_t psa_verify_message(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input,
				size_t input_length, const uint8_t *signature,
				size_t signature_length)
{
	g_fake_psa.verify_calls++;
	const struct fake_psa_key *k = fake_psa_find_key(key);

	if (k == NULL || alg != PSA_ALG_PURE_EDDSA || signature == NULL || signature_length != 64u) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	g_fake_psa.last_verify_id = key;
	size_t copy_n = input_length <= sizeof(g_fake_psa.last_verify_msg)
				? input_length
				: sizeof(g_fake_psa.last_verify_msg);

	if (copy_n > 0 && input != NULL) {
		memcpy(g_fake_psa.last_verify_msg, input, copy_n);
	}
	g_fake_psa.last_verify_len = input_length;
	memcpy(g_fake_psa.last_verify_sig, signature, 64u);

	if (g_fake_psa.verify_status != PSA_SUCCESS) {
		return g_fake_psa.verify_status;
	}
	if (g_fake_psa.good_pub != NULL && memcmp(k->data, g_fake_psa.good_pub, 32u) == 0) {
		return PSA_SUCCESS;
	}
	/* Deterministic signature rule in test: first byte matches pub[0] ^ len_low. */
	if (signature[0] == (uint8_t)(k->data[0] ^ (uint8_t)input_length)) {
		return PSA_SUCCESS;
	}
	return g_fake_psa.invalid_status != PSA_SUCCESS ? g_fake_psa.invalid_status
							 : PSA_ERROR_INVALID_SIGNATURE;
}

psa_status_t psa_sign_message(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input,
			      size_t input_length, uint8_t *signature, size_t signature_size,
			      size_t *signature_length)
{
	g_fake_psa.sign_calls++;
	const struct fake_psa_key *k = fake_psa_find_key(key);

	if (k == NULL || alg != PSA_ALG_PURE_EDDSA || signature == NULL || signature_length == NULL) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (g_fake_psa.sign_status != PSA_SUCCESS) {
		return g_fake_psa.sign_status;
	}
	size_t copy_n = input_length <= sizeof(g_fake_psa.last_sign_msg)
				? input_length
				: sizeof(g_fake_psa.last_sign_msg);

	if (copy_n > 0 && input != NULL) {
		memcpy(g_fake_psa.last_sign_msg, input, copy_n);
	}
	g_fake_psa.last_sign_len = input_length;
	size_t n = g_fake_psa.override_sig_len ? g_fake_psa.override_sig_len : 64u;

	if (signature_size < n) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	memset(signature, 0x33u, n);
	signature[0] = (uint8_t)((uint8_t)(k->data[0] ^ 0xa5u) ^ (uint8_t)input_length);
	*signature_length = n;
	return PSA_SUCCESS;
}
