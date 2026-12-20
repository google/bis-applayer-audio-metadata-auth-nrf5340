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
#ifndef FAKE_PSA_H
#define FAKE_PSA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>

#define FAKE_PSA_MAX_KEYS 16
#define FAKE_PSA_MAX_MSG  512
#define FAKE_PSA_MAX_HASH_MSG 2048

struct fake_psa_key {
	bool used;
	psa_key_id_t id;
	psa_key_attributes_t attr;
	uint8_t data[32];
	size_t len;
};

struct fake_psa_state {
	bool initialized;
	psa_key_id_t next_id;
	struct fake_psa_key keys[FAKE_PSA_MAX_KEYS];

	/* Fault / response controls. */
	psa_status_t init_status;
	int fail_import_on_call; /* 1-based; 0 = disabled */
	psa_status_t import_fail_status;
	psa_status_t mac_setup_status;
	psa_status_t mac_update_status;
	psa_status_t mac_finish_status;
	size_t override_mac_len; /* 0 = normal 16 */
	psa_status_t hash_setup_status;
	psa_status_t hash_update_status;
	psa_status_t hash_finish_status;
	psa_status_t hash_compute_status;
	size_t override_hash_len; /* 0 = normal 32 */
	psa_status_t verify_status;
	psa_status_t invalid_status; /* status for a non-verifying signature; 0 = INVALID_SIGNATURE */
	const uint8_t *good_pub;     /* any signature by this 32-octet key verifies; NULL = none */
	psa_status_t sign_status;
	size_t override_sig_len; /* 0 = normal 64 */
	psa_status_t export_status;
	size_t override_export_len; /* 0 = normal 32 */

	/* Counters and invariant trackers. */
	int init_calls;
	int import_calls;
	int destroy_calls;
	int export_calls;
	int mac_setup_calls;
	int mac_update_calls;
	int mac_finish_calls;
	int mac_abort_calls;
	int hash_setup_calls;
	int hash_update_calls;
	int hash_finish_calls;
	int hash_abort_calls;
	int hash_compute_calls;
	int active_hash_ops;
	int verify_calls;
	int sign_calls;
	int active_keys;
	int active_mac_ops;

	/* Observed payloads and keys. */
	uint8_t last_mac_msg[FAKE_PSA_MAX_MSG];
	size_t last_mac_len;
	uint8_t last_hash_msg[FAKE_PSA_MAX_HASH_MSG]; /* the input of the last SHA-256 */
	size_t last_hash_len;
	psa_key_id_t last_destroyed_id;
	psa_key_id_t last_verify_id;
	uint8_t last_verify_msg[FAKE_PSA_MAX_MSG];
	size_t last_verify_len;
	uint8_t last_verify_sig[64];
	uint8_t last_sign_msg[FAKE_PSA_MAX_MSG];
	size_t last_sign_len;
};

extern struct fake_psa_state g_fake_psa;

void fake_psa_reset(void);
/* SHA-256 (FIPS 180-4) of len octets: the fake's hash is the real one. */
void fake_psa_sha256(const uint8_t *msg, size_t len, uint8_t digest[32]);
const struct fake_psa_key *fake_psa_find_key(psa_key_id_t id);

#endif /* FAKE_PSA_H */
