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
 * Host crypto backend for the ABISA core, on OpenSSL 3.
 */
#ifndef ABISA_CRYPTO_OPENSSL_H
#define ABISA_CRYPTO_OPENSSL_H

#include "abisa/abisa_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

struct abisa_openssl {
	void *mac;      /* EVP_MAC * */
	void *mac_ctx;  /* EVP_MAC_CTX * */
	void *md;       /* EVP_MD *, SHA-256 */
	void *md_ctx;   /* EVP_MD_CTX * */
	void *sign_key; /* EVP_PKEY *, or NULL */
};

/*
 * Bind ops to OpenSSL. seed is the 32-octet Ed25519 private key for
 * signing, or NULL for a verify-only backend. Returns 0 on success.
 */
int abisa_openssl_init(struct abisa_openssl *o, struct abisa_crypto *ops,
		      const uint8_t *seed);
void abisa_openssl_deinit(struct abisa_openssl *o);

/* Derive the Ed25519 public key from a 32-octet seed. Returns 0 on success. */
int abisa_openssl_public_key(const uint8_t seed[ABISA_KEY_LEN], uint8_t pub[ABISA_KEY_LEN]);

/* Full AES-128-CMAC with any key, for known-answer tests. Returns 0 on success. */
int abisa_openssl_cmac(struct abisa_openssl *o, const uint8_t key[16], const struct abisa_buf *parts,
		      size_t n_parts, uint8_t mac[16]);

/* Full 32-octet SHA-256 digest, for known-answer tests. Returns 0 on success. */
int abisa_openssl_sha256(struct abisa_openssl *o, const struct abisa_buf *parts, size_t n_parts,
			uint8_t digest[32]);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_CRYPTO_OPENSSL_H */
