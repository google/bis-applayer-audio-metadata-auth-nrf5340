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

#include <psa/crypto.h>

#include "abisa_crypto_psa.h"

/* Intentional ABISA v1 all-zero AES-128-CMAC key (see abisa_crypto.h and SECURITY.md). */
static const uint8_t zero_key[16];

const uint8_t abisa_psa_kat_msg[1] = {0x72};
const uint8_t abisa_psa_kat_pub[ABISA_KEY_LEN] = {
	0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
	0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
};
const uint8_t abisa_psa_kat_sig[ABISA_SIG_LEN] = {
	0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8, 0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64, 0x25, 0x40,
	0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f, 0xb3, 0x76, 0x22, 0x23, 0xeb, 0xdb, 0x69, 0xda,
	0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e, 0x45, 0x8f, 0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c,
	0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee, 0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00,
};

/* Keep the status of a failed PSA call for diagnostics; returns true if it failed. */
static bool failed(struct abisa_psa *s, psa_status_t st)
{
	if (st != PSA_SUCCESS) {
		s->last_status = st;
		return true;
	}
	return false;
}

/*
 * Compute the 4-octet ABISA v1 window hash using unkeyed all-zero-key
 * AES-128-CMAC. This is an intentional v1 choice (AES-128, the block cipher
 * under AES-CMAC, is widely available in Bluetooth Controllers), not an
 * implementation bug: see the cmac4 comment in abisa_crypto.h, and
 * SECURITY.md for the threat-model limit that version 2's salted truncated
 * SHA-256 removes.
 */
static int psa_cmac4(void *ctx, const struct abisa_buf *parts, size_t n_parts,
		     uint8_t out[ABISA_V1_HASH_LEN])
{
	struct abisa_psa *s = ctx;
	psa_mac_operation_t op = PSA_MAC_OPERATION_INIT;
	uint8_t mac[16];
	size_t mac_len = 0;

	if (failed(s, psa_mac_sign_setup(&op, s->cmac_key, PSA_ALG_CMAC))) {
		return -1;
	}
	for (size_t i = 0; i < n_parts; i++) {
		if (parts[i].len > 0 && failed(s, psa_mac_update(&op, parts[i].p, parts[i].len))) {
			psa_mac_abort(&op);
			return -1;
		}
	}
	if (failed(s, psa_mac_sign_finish(&op, mac, sizeof(mac), &mac_len)) ||
	    mac_len != sizeof(mac)) {
		psa_mac_abort(&op);
		return -1;
	}
	memcpy(out, mac, ABISA_V1_HASH_LEN);
	return 0;
}

/*
 * Compute the 8-octet ABISA v2 window hash primitive with PSA_ALG_SHA_256
 * (hardware-accelerated on the nRF5340's CryptoCell-312): the first 8 octets
 * of the digest over the parts (the salt, then the window's SDUs), in digest
 * order. The 410 octets of a 16_2_1 window are gathered and hashed in one
 * call, which costs the driver one hardware operation instead of 11; longer
 * input goes part by part.
 */
static int psa_sha256_8(void *ctx, const struct abisa_buf *parts, size_t n_parts,
			uint8_t out[ABISA_V2_HASH_LEN])
{
	struct abisa_psa *s = ctx;
	psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
	uint8_t digest[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];
	size_t digest_len = 0, total = 0;

	for (size_t i = 0; i < n_parts; i++) {
		total += parts[i].len;
	}
	if (total <= sizeof(s->hash_in)) {
		size_t at = 0;

		for (size_t i = 0; i < n_parts; i++) {
			if (parts[i].len > 0) {
				memcpy(&s->hash_in[at], parts[i].p, parts[i].len);
				at += parts[i].len;
			}
		}
		if (failed(s, psa_hash_compute(PSA_ALG_SHA_256, s->hash_in, total, digest,
					       sizeof(digest), &digest_len)) ||
		    digest_len != sizeof(digest)) {
			return -1;
		}
		memcpy(out, digest, ABISA_V2_HASH_LEN);
		return 0;
	}
	if (failed(s, psa_hash_setup(&op, PSA_ALG_SHA_256))) {
		return -1;
	}
	for (size_t i = 0; i < n_parts; i++) {
		if (parts[i].len > 0 &&
		    failed(s, psa_hash_update(&op, parts[i].p, parts[i].len))) {
			psa_hash_abort(&op);
			return -1;
		}
	}
	if (failed(s, psa_hash_finish(&op, digest, sizeof(digest), &digest_len)) ||
	    digest_len != sizeof(digest)) {
		psa_hash_abort(&op);
		return -1;
	}
	memcpy(out, digest, ABISA_V2_HASH_LEN);
	return 0;
}

/* Import a volatile 32-octet Ed25519 public key into PSA Crypto; 0 on failure. */
static psa_key_id_t import_pub_key(struct abisa_psa *s, const uint8_t pub[ABISA_KEY_LEN])
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t id = 0;

	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE);
	psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
	psa_set_key_algorithm(&attr, PSA_ALG_PURE_EDDSA);
	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_TWISTED_EDWARDS));
	psa_set_key_bits(&attr, 255);
	if (failed(s, psa_import_key(&attr, pub, ABISA_KEY_LEN, &id))) {
		return 0;
	}
	return id;
}

/* Imported public keys are cached; the least recently used one is replaced. */
static psa_key_id_t pub_key_id(struct abisa_psa *s, const uint8_t pub[ABISA_KEY_LEN])
{
	int slot = -1;

	s->uses++;
	for (int i = 0; i < ABISA_PSA_PUB_CACHE; i++) {
		if (s->pub_cache[i].used && memcmp(s->pub_cache[i].pub, pub, ABISA_KEY_LEN) == 0) {
			s->pub_cache[i].last_use = s->uses;
			return s->pub_cache[i].id;
		}
	}
	for (int i = 0; i < ABISA_PSA_PUB_CACHE; i++) {
		if (!s->pub_cache[i].used) {
			slot = i;
			break;
		}
		if (slot < 0 || s->pub_cache[i].last_use < s->pub_cache[slot].last_use) {
			slot = i;
		}
	}
	if (s->pub_cache[slot].used) {
		psa_destroy_key(s->pub_cache[slot].id);
		s->pub_cache[slot].used = false;
	}
	psa_key_id_t id = import_pub_key(s, pub);

	if (id == 0) {
		return 0;
	}
	s->pub_cache[slot].used = true;
	s->pub_cache[slot].id = id;
	s->pub_cache[slot].last_use = s->uses;
	memcpy(s->pub_cache[slot].pub, pub, ABISA_KEY_LEN);
	return id;
}

/* The hardware verifies the known-good signature (kept outside pub_cache). */
static bool known_good_verifies(struct abisa_psa *s)
{
	if (s->kat_key == 0) {
		s->kat_key = import_pub_key(s, abisa_psa_kat_pub);
	}
	return s->kat_key != 0 &&
	       psa_verify_message(s->kat_key, PSA_ALG_PURE_EDDSA, abisa_psa_kat_msg,
				  sizeof(abisa_psa_kat_msg), abisa_psa_kat_sig,
				  ABISA_SIG_LEN) == PSA_SUCCESS;
}

/* Verify an Ed25519 signature via PSA (0 valid, 1 invalid, -1 hardware/backend error). */
static int psa_ed25519_verify(void *ctx, const uint8_t pub[ABISA_KEY_LEN], const uint8_t *msg,
			      size_t len, const uint8_t sig[ABISA_SIG_LEN])
{
	struct abisa_psa *s = ctx;
	psa_key_id_t id = pub_key_id(s, pub);

	if (id == 0) {
		return -1;
	}
	psa_status_t st = psa_verify_message(id, PSA_ALG_PURE_EDDSA, msg, len, sig, ABISA_SIG_LEN);

	if (!failed(s, st)) {
		return 0;
	}
	if (st == PSA_ERROR_INVALID_SIGNATURE) {
		return 1;
	}
	/*
	 * The CryptoCell-312 driver reports a signature that doesn't verify as
	 * PSA_ERROR_HARDWARE_FAILURE (measured on the nRF5340 DK with NCS v2.9.0).
	 * If the known-good signature still verifies, the hardware works and this
	 * signature is invalid; otherwise it is a fault.
	 */
	if (st == PSA_ERROR_HARDWARE_FAILURE) {
		bool invalid = known_good_verifies(s);

		s->last_status = st;
		return invalid ? 1 : -1;
	}
	return -1;
}

/* Sign a message with the imported Ed25519 private key via PSA. */
static int psa_ed25519_sign(void *ctx, const uint8_t *msg, size_t len,
			    uint8_t sig[ABISA_SIG_LEN])
{
	struct abisa_psa *s = ctx;
	size_t sig_len = 0;

	if (s->sign_key == 0 ||
	    failed(s, psa_sign_message(s->sign_key, PSA_ALG_PURE_EDDSA, msg, len, sig,
				       ABISA_SIG_LEN, &sig_len)) ||
	    sig_len != ABISA_SIG_LEN) {
		return -1;
	}
	return 0;
}

/* Initialize PSA Crypto, import the CMAC key and optional Ed25519 seed, and bind ops. */
int abisa_psa_init(struct abisa_psa *s, struct abisa_crypto *ops, const uint8_t *seed)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t id = 0;

	memset(s, 0, sizeof(*s));
	if (psa_crypto_init() != PSA_SUCCESS) {
		return -1;
	}
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
	psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
	psa_set_key_algorithm(&attr, PSA_ALG_CMAC);
	psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attr, 128);
	if (psa_import_key(&attr, zero_key, sizeof(zero_key), &id) != PSA_SUCCESS) {
		return -2;
	}
	s->cmac_key = id;
	psa_reset_key_attributes(&attr);
	if (seed != NULL) {
		psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
		psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
		psa_set_key_algorithm(&attr, PSA_ALG_PURE_EDDSA);
		psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS));
		psa_set_key_bits(&attr, 255);
		if (psa_import_key(&attr, seed, ABISA_KEY_LEN, &id) != PSA_SUCCESS) {
			psa_destroy_key(s->cmac_key);
			s->cmac_key = 0;
			return -3;
		}
		s->sign_key = id;
	}
	ops->ctx = s;
	ops->cmac4 = psa_cmac4;
	ops->sha256_8 = psa_sha256_8;
	ops->ed25519_verify = psa_ed25519_verify;
	ops->ed25519_sign = seed != NULL ? psa_ed25519_sign : NULL;
	return 0;
}

/* Destroy all volatile PSA key handles and clear the backend struct. */
void abisa_psa_deinit(struct abisa_psa *s)
{
	if (s == NULL) {
		return;
	}
	if (s->cmac_key != 0) {
		psa_destroy_key(s->cmac_key);
	}
	if (s->sign_key != 0) {
		psa_destroy_key(s->sign_key);
	}
	if (s->kat_key != 0) {
		psa_destroy_key(s->kat_key);
	}
	for (int i = 0; i < ABISA_PSA_PUB_CACHE; i++) {
		if (s->pub_cache[i].used) {
			psa_destroy_key(s->pub_cache[i].id);
		}
	}
	memset(s, 0, sizeof(*s));
}

/* Export the 32-octet Ed25519 public key matching the imported signing key. */
int abisa_psa_public_key(struct abisa_psa *s, uint8_t pub[ABISA_KEY_LEN])
{
	size_t len = 0;

	if (s->sign_key == 0 ||
	    psa_export_public_key(s->sign_key, pub, ABISA_KEY_LEN, &len) != PSA_SUCCESS ||
	    len != ABISA_KEY_LEN) {
		return -1;
	}
	return 0;
}
