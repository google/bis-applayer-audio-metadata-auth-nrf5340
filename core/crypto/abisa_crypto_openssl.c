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

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "abisa_crypto_openssl.h"

/* Intentional ABISA v1 all-zero AES-128-CMAC key (see abisa_crypto.h and SECURITY.md). */
static const uint8_t zero_key[16];

/* Compute full 16-octet AES-128-CMAC (RFC 4493) over scatter-gather buffer parts. */
static int cmac_with_key(EVP_MAC_CTX *m, const uint8_t key[16], const struct abisa_buf *parts,
			 size_t n_parts, uint8_t mac[16])
{
	size_t mac_len = 0;
	OSSL_PARAM params[] = {
		OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, (char *)"AES-128-CBC", 0),
		OSSL_PARAM_construct_end(),
	};

	if (EVP_MAC_init(m, key, 16, params) != 1) {
		return -1;
	}
	for (size_t i = 0; i < n_parts; i++) {
		if (parts[i].len > 0 && EVP_MAC_update(m, parts[i].p, parts[i].len) != 1) {
			return -1;
		}
	}
	if (EVP_MAC_final(m, mac, &mac_len, 16) != 1 || mac_len != 16) {
		return -1;
	}
	return 0;
}

/*
 * Compute the 4-octet ABISA v1 window hash using unkeyed all-zero-key
 * AES-128-CMAC. This is an intentional v1 choice (AES-128, the block cipher
 * under AES-CMAC, is widely available in Bluetooth Controllers), not an
 * implementation bug: see the cmac4 comment in abisa_crypto.h, and
 * SECURITY.md for the threat-model limit that version 2's salted truncated
 * SHA-256 removes.
 */
static int os_cmac4(void *ctx, const struct abisa_buf *parts, size_t n_parts,
		    uint8_t out[ABISA_V1_HASH_LEN])
{
	struct abisa_openssl *o = ctx;
	uint8_t mac[16];

	if (cmac_with_key(o->mac_ctx, zero_key, parts, n_parts, mac) != 0) {
		return -1;
	}
	memcpy(out, mac, ABISA_V1_HASH_LEN);
	return 0;
}

/* Compute the full SHA-256 digest (FIPS 180-4) over scatter-gather buffer parts. */
int abisa_openssl_sha256(struct abisa_openssl *o, const struct abisa_buf *parts, size_t n_parts,
			uint8_t digest[32])
{
	unsigned int len = 0;

	if (o->md == NULL || o->md_ctx == NULL ||
	    EVP_DigestInit_ex2(o->md_ctx, o->md, NULL) != 1) {
		return -1;
	}
	for (size_t i = 0; i < n_parts; i++) {
		if (parts[i].len > 0 &&
		    EVP_DigestUpdate(o->md_ctx, parts[i].p, parts[i].len) != 1) {
			return -1;
		}
	}
	if (EVP_DigestFinal_ex(o->md_ctx, digest, &len) != 1 || len != 32u) {
		return -1;
	}
	return 0;
}

/*
 * Compute the 8-octet ABISA v2 window hash primitive: the first 8 octets of
 * SHA-256 over the parts (the salt, then the window's SDUs), in digest order.
 */
static int os_sha256_8(void *ctx, const struct abisa_buf *parts, size_t n_parts,
		       uint8_t out[ABISA_V2_HASH_LEN])
{
	uint8_t digest[32];

	if (abisa_openssl_sha256(ctx, parts, n_parts, digest) != 0) {
		return -1;
	}
	memcpy(out, digest, ABISA_V2_HASH_LEN);
	return 0;
}

/* Keyed AES-128-CMAC entry point used by RFC 4493 known-answer tests. */
int abisa_openssl_cmac(struct abisa_openssl *o, const uint8_t key[16], const struct abisa_buf *parts,
		      size_t n_parts, uint8_t mac[16])
{
	return cmac_with_key(o->mac_ctx, key, parts, n_parts, mac);
}

/* Verify a pure Ed25519 signature (returns 0 valid, 1 invalid, -1 backend error). */
static int os_verify(void *ctx, const uint8_t pub[ABISA_KEY_LEN], const uint8_t *msg, size_t len,
		     const uint8_t sig[ABISA_SIG_LEN])
{
	(void)ctx;
	int ret = -1;
	EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, ABISA_KEY_LEN);
	EVP_MD_CTX *md = EVP_MD_CTX_new();

	if (key != NULL && md != NULL &&
	    EVP_DigestVerifyInit(md, NULL, NULL, NULL, key) == 1) {
		int r = EVP_DigestVerify(md, sig, ABISA_SIG_LEN, msg, len);

		ret = (r == 1) ? 0 : (r == 0 ? 1 : -1);
	}
	EVP_MD_CTX_free(md);
	EVP_PKEY_free(key);
	return ret;
}

/* Sign a message with the backend's 32-octet Ed25519 private seed. */
static int os_sign(void *ctx, const uint8_t *msg, size_t len, uint8_t sig[ABISA_SIG_LEN])
{
	struct abisa_openssl *o = ctx;
	int ret = -1;
	size_t sig_len = ABISA_SIG_LEN;
	EVP_MD_CTX *md;

	if (o->sign_key == NULL) {
		return -1;
	}
	md = EVP_MD_CTX_new();
	if (md != NULL && EVP_DigestSignInit(md, NULL, NULL, NULL, o->sign_key) == 1 &&
	    EVP_DigestSign(md, sig, &sig_len, msg, len) == 1 && sig_len == ABISA_SIG_LEN) {
		ret = 0;
	}
	EVP_MD_CTX_free(md);
	return ret;
}

/* Initialize OpenSSL CMAC and SHA-256 contexts and the optional Ed25519 signing key. */
int abisa_openssl_init(struct abisa_openssl *o, struct abisa_crypto *ops, const uint8_t *seed)
{
	memset(o, 0, sizeof(*o));
	o->mac = EVP_MAC_fetch(NULL, "CMAC", NULL);
	if (o->mac == NULL) {
		return -1;
	}
	o->mac_ctx = EVP_MAC_CTX_new(o->mac);
	if (o->mac_ctx == NULL) {
		abisa_openssl_deinit(o);
		return -1;
	}
	o->md = EVP_MD_fetch(NULL, "SHA256", NULL);
	o->md_ctx = EVP_MD_CTX_new();
	if (o->md == NULL || o->md_ctx == NULL) {
		abisa_openssl_deinit(o);
		return -1;
	}
	if (seed != NULL) {
		o->sign_key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed,
							   ABISA_KEY_LEN);
		if (o->sign_key == NULL) {
			abisa_openssl_deinit(o);
			return -1;
		}
	}
	ops->ctx = o;
	ops->cmac4 = os_cmac4;
	ops->sha256_8 = os_sha256_8;
	ops->ed25519_verify = os_verify;
	ops->ed25519_sign = (seed != NULL) ? os_sign : NULL;
	return 0;
}

/* Release OpenSSL key, MAC and digest handles and zero the state struct. */
void abisa_openssl_deinit(struct abisa_openssl *o)
{
	EVP_PKEY_free(o->sign_key);
	EVP_MD_CTX_free(o->md_ctx);
	EVP_MD_free(o->md);
	EVP_MAC_CTX_free(o->mac_ctx);
	EVP_MAC_free(o->mac);
	memset(o, 0, sizeof(*o));
}

/* Derive the 32-octet Ed25519 public key from a 32-octet private seed. */
int abisa_openssl_public_key(const uint8_t seed[ABISA_KEY_LEN], uint8_t pub[ABISA_KEY_LEN])
{
	size_t len = ABISA_KEY_LEN;
	EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, ABISA_KEY_LEN);
	int ret = -1;

	if (key != NULL && EVP_PKEY_get_raw_public_key(key, pub, &len) == 1 &&
	    len == ABISA_KEY_LEN) {
		ret = 0;
	}
	EVP_PKEY_free(key);
	return ret;
}
