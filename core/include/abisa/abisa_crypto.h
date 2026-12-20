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
 * Crypto operations the core needs, bound per build: OpenSSL on the host,
 * PSA Crypto (CryptoCell-312) on the nRF5340.
 */
#ifndef ABISA_CRYPTO_H
#define ABISA_CRYPTO_H

#include "abisa/abisa_types.h"

#ifdef __cplusplus
extern "C" {
#endif

struct abisa_crypto {
	void *ctx;
	/*
	 * The ABISA v1 window hash: the first 4 octets of AES-128-CMAC (RFC 4493)
	 * with an all-zero key over the concatenated parts. Unkeyed all-zero-key
	 * 4-octet AES-128-CMAC is an intentional v1 choice (AES-128, the block
	 * cipher under AES-CMAC, is widely available in Bluetooth Controllers, not
	 * an implementation bug). See SECURITY.md for its threat-model limit;
	 * version 2 replaces it with the salted truncated SHA-256 below, a change
	 * that is transparent to the underlying Bluetooth transport and
	 * architecture. Returns 0 on success.
	 */
	int (*cmac4)(void *ctx, const struct abisa_buf *parts, size_t n_parts,
		     uint8_t out[ABISA_V1_HASH_LEN]);
	/*
	 * The ABISA v2 window hash primitive: the first 8 octets digest[0..7] of
	 * SHA-256 (FIPS 180-4) over the concatenated parts, in the order SHA-256
	 * outputs them (no byte swap). abisa_v2_window_hash() passes the 10-octet
	 * salt and the window's 10 SDUs. Returns 0 on success.
	 */
	int (*sha256_8)(void *ctx, const struct abisa_buf *parts, size_t n_parts,
			uint8_t out[ABISA_V2_HASH_LEN]);
	/*
	 * Ed25519 (RFC 8032, pure EdDSA). Returns 0 if valid, 1 if invalid,
	 * negative on error.
	 */
	int (*ed25519_verify)(void *ctx, const uint8_t pub[ABISA_KEY_LEN], const uint8_t *msg,
			      size_t len, const uint8_t sig[ABISA_SIG_LEN]);
	/* Sign with the backend's private key. Returns 0 on success. NULL if none. */
	int (*ed25519_sign)(void *ctx, const uint8_t *msg, size_t len,
			    uint8_t sig[ABISA_SIG_LEN]);
};

/*
 * The 10-octet salt of a version 2 window hash, little-endian fields in
 * transmission order: Broadcast_ID (3 octets), Timestamp (4), Counter (1),
 * BIS_index (1, 1-based) and Window_index (1, 0 = oldest window).
 */
void abisa_v2_salt(uint8_t salt[ABISA_V2_SALT_LEN], uint32_t broadcast_id, uint32_t timestamp,
		  uint8_t counter, uint8_t bis_index, uint8_t window_index);

/*
 * The version 2 hash of one window: SHA-256(salt || SDU_0 || ... || SDU_9),
 * first 8 octets. frames holds the window's ABISA_V2_FRAMES_PER_WINDOW SDUs
 * of one BIS in transmission order (400 octets in all for LC3 16_2_1, so 410
 * octets are hashed). Returns 0 on success.
 */
int abisa_v2_window_hash(const struct abisa_crypto *c, const uint8_t salt[ABISA_V2_SALT_LEN],
			const struct abisa_buf *frames, uint8_t out[ABISA_V2_HASH_LEN]);

/* Sign an encoded AD in place (its signed region into its last 64 octets). */
int abisa_sign_ad(const struct abisa_crypto *c, uint8_t *ad, size_t ad_len);

/*
 * Verify an encoded, parsed AD against a list of trusted public keys.
 * Returns the index of the first key that verifies it; -1 if every key
 * rejects it or the AD is shorter than the fixed header plus the 64-octet
 * signature; -2 if no key verifies it and at least 1 check failed with a
 * crypto error.
 */
int abisa_verify_ad(const struct abisa_crypto *c, const uint8_t (*keys)[ABISA_KEY_LEN],
		   size_t n_keys, const uint8_t *ad, size_t ad_len);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_CRYPTO_H */
