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
 * ABISA payload version 1: finding, parsing and encoding the AD structure.
 */
#ifndef ABISA_WIRE_H
#define ABISA_WIRE_H

#include <stdbool.h>
#include "abisa/abisa_types.h"

#ifdef __cplusplus
extern "C" {
#endif

enum abisa_wire_result {
	ABISA_WIRE_OK = 0,
	ABISA_WIRE_NOT_ABISA,             /* no ABISA AD: ignore */
	ABISA_WIRE_PLACEHOLDER,          /* hashing off: ignore */
	ABISA_WIRE_UNSUPPORTED_VERSION,  /* can't verify */
	ABISA_WIRE_MALFORMED_LENGTH,
	ABISA_WIRE_MALFORMED_COUNTS,
	ABISA_WIRE_MALFORMED_DUPLICATE,
};

/* The fields of one payload, as written by a broadcaster. */
struct abisa_fields {
	uint32_t broadcast_id; /* 24 bits */
	uint32_t timestamp;
	uint16_t counter;
	uint16_t lag_field;    /* bit 15 = present, bits 0-14 = frames */
	uint8_t num_bis;       /* B */
	uint8_t hashes_per_bis; /* N */
};

/* A parsed payload. The hashes and the signature stay inside ad[]. */
struct abisa_payload {
	struct abisa_fields f;
	uint8_t version;
	uint16_t ad_len;
	uint8_t ad[ABISA_MAX_AD_SIZE];
};

static inline const uint8_t *abisa_payload_hash(const struct abisa_payload *p, unsigned int bis,
					       unsigned int window)
{
	return &p->ad[ABISA_OFF_HASHES +
		      ABISA_HASH_LEN * (bis * p->f.hashes_per_bis + window)];
}

static inline const uint8_t *abisa_payload_signature(const struct abisa_payload *p)
{
	return &p->ad[p->ad_len - ABISA_SIG_LEN];
}

static inline const uint8_t *abisa_payload_signed(const struct abisa_payload *p)
{
	return &p->ad[ABISA_SIGNED_OFF];
}

static inline size_t abisa_payload_signed_len(const struct abisa_payload *p)
{
	return ABISA_SIGNED_LEN(p->f.num_bis, p->f.hashes_per_bis);
}

static inline bool abisa_lag_present(uint16_t lag_field)
{
	return (lag_field & ABISA_LAG_PRESENT) != 0;
}

/*
 * Scan PA data (a sequence of AD structures) for the ABISA AD (company
 * ABISA_COMPANY_ID, default 0xFFFF) or a placeholder (company 0xFFFF,
 * zero-filled). On OK, MALFORMED_* and PLACEHOLDER, *ad_off and *ad_len
 * locate the AD (its length octet first, clipped to the data if it runs past
 * the end).
 */
enum abisa_wire_result abisa_wire_find(const uint8_t *pa, size_t pa_len, size_t *ad_off,
				     size_t *ad_len);

/* Parse and validate one AD structure (starting with its length octet). */
enum abisa_wire_result abisa_wire_parse(const uint8_t *ad, size_t ad_len,
				      struct abisa_payload *out);

/*
 * Encode an unsigned payload (signature octets zero). hashes holds B x N
 * hashes in AD order. Returns the AD size, or 0 if out is too small or the
 * counts are invalid.
 */
size_t abisa_wire_encode(const struct abisa_fields *f, const uint8_t *hashes, uint8_t *out,
			size_t out_size);

/* Encode the placeholder AD with the size of a B x N payload. Returns its size or 0. */
size_t abisa_wire_placeholder(uint8_t num_bis, uint8_t hashes_per_bis, uint8_t *out,
			     size_t out_size);

const char *abisa_wire_result_str(enum abisa_wire_result r);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_WIRE_H */
