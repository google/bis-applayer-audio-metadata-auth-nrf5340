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

void fake_psa_reset(void)
{
	memset(&g_fake_psa, 0, sizeof(g_fake_psa));
	memset(mac_acc, 0, sizeof(mac_acc));
	mac_acc_len = 0;
	g_fake_psa.next_id = 1;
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
