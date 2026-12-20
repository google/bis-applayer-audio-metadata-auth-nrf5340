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
 *
 * Firmware crypto backend for the ABISA core: PSA Crypto on the nRF5340,
 * with AES-CMAC, SHA-256 and Ed25519 on the CryptoCell-312 (nrf_security).
 *
 * The PSA core isn't assumed to be thread-safe: call all of one backend's
 * operations from a single thread.
 */
#ifndef ABISA_CRYPTO_PSA_H
#define ABISA_CRYPTO_PSA_H

#include <stdbool.h>
#include "abisa/abisa_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ABISA_PSA_PUB_CACHE 4
/*
 * Octets a version 2 window hash gathers for one SHA-256 call: the 10-octet
 * salt and 10 SDUs of up to 43 octets (LC3 16_2_1 has 40, so 410 in all).
 * Longer input is hashed part by part.
 */
#define ABISA_PSA_HASH_IN   440u

struct abisa_psa {
	uint32_t cmac_key;  /* psa_key_id_t */
	uint32_t sign_key;  /* psa_key_id_t, 0 if none */
	uint32_t kat_key;   /* psa_key_id_t for known-good check, 0 until needed */
	struct {
		bool used;
		uint32_t id;
		uint32_t last_use;
		uint8_t pub[ABISA_KEY_LEN];
	} pub_cache[ABISA_PSA_PUB_CACHE];
	uint32_t uses;
	int32_t last_status; /* psa_status_t of the last failed operation, for diagnostics */
	uint8_t hash_in[ABISA_PSA_HASH_IN]; /* the input of the SHA-256 call under way */
};

/*
 * Initialize PSA and bind ops. seed is the 32-octet Ed25519 private key for
 * signing (broadcaster), or NULL (receiver). Returns 0 on success.
 */
int abisa_psa_init(struct abisa_psa *s, struct abisa_crypto *ops, const uint8_t *seed);

/* Destroy all PSA volatile key handles owned by s. */
void abisa_psa_deinit(struct abisa_psa *s);

/* The public key of the signing key. Returns 0 on success. */
int abisa_psa_public_key(struct abisa_psa *s, uint8_t pub[ABISA_KEY_LEN]);

/*
 * A known-good Ed25519 signature: RFC 8032, 7.1, TEST 2 (the one-octet
 * message 0x72). The backend verifies it to tell an invalid signature from a
 * hardware fault, and the apps' boot self-tests use it.
 */
extern const uint8_t abisa_psa_kat_msg[1];
extern const uint8_t abisa_psa_kat_pub[ABISA_KEY_LEN];
extern const uint8_t abisa_psa_kat_sig[ABISA_SIG_LEN];

#ifdef __cplusplus
}
#endif

#endif /* ABISA_CRYPTO_PSA_H */
