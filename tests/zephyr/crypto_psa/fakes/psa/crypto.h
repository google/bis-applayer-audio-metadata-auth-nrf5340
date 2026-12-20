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
 * Minimal PSA Cryptography 1.1 declarations for testing abisa_crypto_psa on
 * native_sim against a deterministic contract-checking fake.
 */
#ifndef PSA_CRYPTO_H
#define PSA_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

typedef int32_t psa_status_t;
typedef uint32_t psa_key_id_t;
typedef uint32_t psa_key_usage_t;
typedef uint32_t psa_key_lifetime_t;
typedef uint32_t psa_algorithm_t;
typedef uint16_t psa_key_type_t;
typedef uint8_t psa_ecc_family_t;

#define PSA_SUCCESS                     ((psa_status_t)0)
#define PSA_ERROR_GENERIC_ERROR         ((psa_status_t)-132)
#define PSA_ERROR_NOT_SUPPORTED         ((psa_status_t)-134)
#define PSA_ERROR_INVALID_ARGUMENT      ((psa_status_t)-135)
#define PSA_ERROR_BAD_STATE             ((psa_status_t)-137)
#define PSA_ERROR_INSUFFICIENT_MEMORY   ((psa_status_t)-141)
#define PSA_ERROR_HARDWARE_FAILURE      ((psa_status_t)-147)
#define PSA_ERROR_INVALID_SIGNATURE     ((psa_status_t)-149)

#define PSA_KEY_LIFETIME_VOLATILE       ((psa_key_lifetime_t)0x00000000u)

#define PSA_KEY_USAGE_SIGN_MESSAGE      ((psa_key_usage_t)0x00000400u)
#define PSA_KEY_USAGE_VERIFY_MESSAGE    ((psa_key_usage_t)0x00000800u)

#define PSA_ALG_CMAC                    ((psa_algorithm_t)0x03c00200u)
#define PSA_ALG_SHA_256                 ((psa_algorithm_t)0x02000009u)
#define PSA_HASH_LENGTH(alg)            ((alg) == PSA_ALG_SHA_256 ? 32u : 0u)
#define PSA_ALG_PURE_EDDSA              ((psa_algorithm_t)0x06000800u)

#define PSA_ECC_FAMILY_TWISTED_EDWARDS  ((psa_ecc_family_t)0x42u)
#define PSA_KEY_TYPE_AES                ((psa_key_type_t)0x2400u)
#define PSA_KEY_TYPE_ECC_KEY_PAIR(c)    ((psa_key_type_t)(0x7100u | (c)))
#define PSA_KEY_TYPE_ECC_PUBLIC_KEY(c)  ((psa_key_type_t)(0x4100u | (c)))

typedef struct {
	psa_key_usage_t usage;
	psa_key_lifetime_t lifetime;
	psa_algorithm_t alg;
	psa_key_type_t type;
	size_t bits;
} psa_key_attributes_t;

#define PSA_KEY_ATTRIBUTES_INIT {0, 0, 0, 0, 0}

typedef struct {
	uint32_t handle;
} psa_mac_operation_t;

#define PSA_MAC_OPERATION_INIT {0}

typedef struct {
	uint32_t handle;
} psa_hash_operation_t;

#define PSA_HASH_OPERATION_INIT {0}

static inline void psa_reset_key_attributes(psa_key_attributes_t *a)
{
	a->usage = 0;
	a->lifetime = 0;
	a->alg = 0;
	a->type = 0;
	a->bits = 0;
}

static inline void psa_set_key_usage_flags(psa_key_attributes_t *a, psa_key_usage_t usage)
{
	a->usage = usage;
}

static inline void psa_set_key_lifetime(psa_key_attributes_t *a, psa_key_lifetime_t lifetime)
{
	a->lifetime = lifetime;
}

static inline void psa_set_key_algorithm(psa_key_attributes_t *a, psa_algorithm_t alg)
{
	a->alg = alg;
}

static inline void psa_set_key_type(psa_key_attributes_t *a, psa_key_type_t type)
{
	a->type = type;
}

static inline void psa_set_key_bits(psa_key_attributes_t *a, size_t bits)
{
	a->bits = bits;
}

psa_status_t psa_crypto_init(void);
psa_status_t psa_import_key(const psa_key_attributes_t *attributes, const uint8_t *data,
			    size_t data_length, psa_key_id_t *key);
psa_status_t psa_destroy_key(psa_key_id_t key);
psa_status_t psa_export_public_key(psa_key_id_t key, uint8_t *data, size_t data_size,
				   size_t *data_length);

psa_status_t psa_mac_sign_setup(psa_mac_operation_t *operation, psa_key_id_t key,
				psa_algorithm_t alg);
psa_status_t psa_mac_update(psa_mac_operation_t *operation, const uint8_t *input,
			    size_t input_length);
psa_status_t psa_mac_sign_finish(psa_mac_operation_t *operation, uint8_t *mac, size_t mac_size,
				 size_t *mac_length);
psa_status_t psa_mac_abort(psa_mac_operation_t *operation);

psa_status_t psa_hash_setup(psa_hash_operation_t *operation, psa_algorithm_t alg);
psa_status_t psa_hash_update(psa_hash_operation_t *operation, const uint8_t *input,
			     size_t input_length);
psa_status_t psa_hash_finish(psa_hash_operation_t *operation, uint8_t *hash, size_t hash_size,
			     size_t *hash_length);
psa_status_t psa_hash_abort(psa_hash_operation_t *operation);
psa_status_t psa_hash_compute(psa_algorithm_t alg, const uint8_t *input, size_t input_length,
			      uint8_t *hash, size_t hash_size, size_t *hash_length);

psa_status_t psa_verify_message(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input,
				size_t input_length, const uint8_t *signature,
				size_t signature_length);
psa_status_t psa_sign_message(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input,
			      size_t input_length, uint8_t *signature, size_t signature_size,
			      size_t *signature_length);

#endif /* PSA_CRYPTO_H */
