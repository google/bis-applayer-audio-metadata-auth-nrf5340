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

#include "abisa/abisa_wire.h"

/* Return true when all len octets are 0x00 (used to recognize placeholder ADs). */
static bool zero_filled(const uint8_t *p, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		if (p[i] != 0) {
			return false;
		}
	}
	return true;
}

/*
 * A placeholder has the size of some payload: 82 + 4k octets, 1 <= k <= 43.
 * That is every version 1 size, and it includes every version 2 size
 * (82 + 8k octets, 1 <= k <= 21), so one rule serves both versions.
 */
static bool placeholder_size(size_t total)
{
	size_t min = ABISA_V1_AD_SIZE(1, 1);

	return total >= min && total <= ABISA_MAX_AD_SIZE &&
	       (total - min) % ABISA_V1_HASH_LEN == 0;
}

/*
 * Scan PA AD structures for an ABISA Manufacturer Specific Data AD (0xFF),
 * ending at a 0 Length octet per the Core Specification. A second ABISA AD,
 * or an ABISA AD whose Length runs past the end of the PA data, is reported
 * as malformed; falls back to an unsigned placeholder AD (Company ID 0xFFFF)
 * when no ABISA AD is present.
 */
enum abisa_wire_result abisa_wire_find(const uint8_t *pa, size_t pa_len, size_t *ad_off,
				     size_t *ad_len)
{
	size_t i = 0;
	unsigned int abisa_count = 0;
	bool abisa_truncated = false;
	size_t abisa_off = 0, abisa_len = 0;
	bool have_placeholder = false;
	size_t ph_off = 0, ph_len = 0;

	while (i < pa_len) {
		size_t len = pa[i];

		if (len == 0) {
			break; /* end of the significant part */
		}
		size_t avail = pa_len - i - 1;
		bool truncated = len > avail;
		size_t body = truncated ? avail : len; /* type + data octets present */

		if (body >= 3 && pa[i + 1] == ABISA_AD_TYPE_MSD) {
			uint16_t company = abisa_get_le16(&pa[i + 2]);

			if (company == ABISA_COMPANY_PLACEHOLDER && !truncated &&
			    placeholder_size(len + 1) && zero_filled(&pa[i + 4], len - 3)) {
				if (!have_placeholder) {
					have_placeholder = true;
					ph_off = i;
					ph_len = len + 1;
				}
			} else if (company == ABISA_COMPANY_ID) {
				if (abisa_count++ == 0) {
					abisa_off = i;
					abisa_len = body + 1;
					abisa_truncated = truncated;
				}
			}
		}
		if (truncated) {
			break;
		}
		i += len + 1;
	}

	if (abisa_count > 0) {
		*ad_off = abisa_off;
		*ad_len = abisa_len;
		if (abisa_count > 1) {
			return ABISA_WIRE_MALFORMED_DUPLICATE;
		}
		return abisa_truncated ? ABISA_WIRE_MALFORMED_LENGTH : ABISA_WIRE_OK;
	}
	if (have_placeholder) {
		*ad_off = ph_off;
		*ad_len = ph_len;
		return ABISA_WIRE_PLACEHOLDER;
	}
	return ABISA_WIRE_NOT_ABISA;
}

/*
 * Validate AD length, Company ID, version (1 or 2), version 2's reserved
 * octet, and the B x N hash bounds and AD size of that version, then unpack
 * header fields and copy the raw AD octets into out.
 */
enum abisa_wire_result abisa_wire_parse(const uint8_t *ad, size_t ad_len,
				      struct abisa_payload *out)
{
	if (ad_len < 4 || ad[ABISA_OFF_TYPE] != ABISA_AD_TYPE_MSD) {
		return ABISA_WIRE_NOT_ABISA;
	}
	uint16_t company = abisa_get_le16(&ad[ABISA_OFF_COMPANY]);

	if (company == ABISA_COMPANY_PLACEHOLDER &&
	    (size_t)ad[ABISA_OFF_LEN] + 1 == ad_len && placeholder_size(ad_len) &&
	    zero_filled(&ad[4], ad_len - 4)) {
		return ABISA_WIRE_PLACEHOLDER;
	}
	if (company != ABISA_COMPANY_ID) {
		return ABISA_WIRE_NOT_ABISA;
	}
	if ((size_t)ad[ABISA_OFF_LEN] + 1 != ad_len || ad_len <= ABISA_OFF_VERSION) {
		return ABISA_WIRE_MALFORMED_LENGTH;
	}
	const uint8_t version = ad[ABISA_OFF_VERSION];

	if (!abisa_version_supported(version)) {
		return ABISA_WIRE_UNSUPPORTED_VERSION;
	}
	if (ad_len < ABISA_OFF_HASHES) {
		return ABISA_WIRE_MALFORMED_LENGTH;
	}
	if (version == ABISA_VERSION_2 && ad[ABISA_OFF_V2_RESERVED] != 0) {
		return ABISA_WIRE_MALFORMED_RESERVED;
	}
	uint8_t b = ad[ABISA_OFF_NUM_BIS];
	uint8_t n = ad[ABISA_OFF_NUM_HASH];

	if (b == 0 || n == 0 || (unsigned int)b * n > abisa_max_hashes(version)) {
		return ABISA_WIRE_MALFORMED_COUNTS;
	}
	if (ad_len != abisa_ad_size(version, b, n)) {
		return ABISA_WIRE_MALFORMED_LENGTH;
	}
	memcpy(out->ad, ad, ad_len);
	out->ad_len = (uint16_t)ad_len;
	out->f.version = version;
	out->f.broadcast_id = abisa_get_le24(&ad[ABISA_OFF_BCAST_ID]);
	out->f.timestamp = abisa_get_le32(&ad[ABISA_OFF_TIMESTAMP]);
	out->f.counter = version == ABISA_VERSION_2 ? ad[ABISA_OFF_COUNTER]
						    : abisa_get_le16(&ad[ABISA_OFF_COUNTER]);
	out->f.lag_field = abisa_get_le16(&ad[ABISA_OFF_LAG]);
	out->f.num_bis = b;
	out->f.hashes_per_bis = n;
	return ABISA_WIRE_OK;
}

/* Serialize ABISA header fields and hashes with a zeroed 64-octet signature slot. */
size_t abisa_wire_encode(const struct abisa_fields *f, const uint8_t *hashes, uint8_t *out,
			size_t out_size)
{
	if (!abisa_version_supported(f->version) || f->num_bis == 0 || f->hashes_per_bis == 0 ||
	    (unsigned int)f->num_bis * f->hashes_per_bis > abisa_max_hashes(f->version)) {
		return 0;
	}
	size_t size = abisa_ad_size(f->version, f->num_bis, f->hashes_per_bis);
	size_t hash_octets = (size_t)f->num_bis * f->hashes_per_bis * abisa_hash_len(f->version);

	if (out_size < size) {
		return 0;
	}
	out[ABISA_OFF_LEN] = (uint8_t)(size - 1);
	out[ABISA_OFF_TYPE] = ABISA_AD_TYPE_MSD;
	abisa_put_le16(&out[ABISA_OFF_COMPANY], ABISA_COMPANY_ID);
	out[ABISA_OFF_VERSION] = f->version;
	abisa_put_le24(&out[ABISA_OFF_BCAST_ID], f->broadcast_id & 0xFFFFFFu);
	abisa_put_le32(&out[ABISA_OFF_TIMESTAMP], f->timestamp);
	if (f->version == ABISA_VERSION_2) {
		out[ABISA_OFF_COUNTER] = (uint8_t)f->counter;
		out[ABISA_OFF_V2_RESERVED] = 0;
	} else {
		abisa_put_le16(&out[ABISA_OFF_COUNTER], f->counter);
	}
	abisa_put_le16(&out[ABISA_OFF_LAG], f->lag_field);
	out[ABISA_OFF_NUM_BIS] = f->num_bis;
	out[ABISA_OFF_NUM_HASH] = f->hashes_per_bis;
	memcpy(&out[ABISA_OFF_HASHES], hashes, hash_octets);
	memset(&out[ABISA_OFF_HASHES + hash_octets], 0, ABISA_SIG_LEN);
	return size;
}

/* Build a zero-filled unsigned placeholder AD (Company ID 0xFFFF) matching B x N size. */
size_t abisa_wire_placeholder(uint8_t version, uint8_t num_bis, uint8_t hashes_per_bis,
			     uint8_t *out, size_t out_size)
{
	if (!abisa_version_supported(version) || num_bis == 0 || hashes_per_bis == 0 ||
	    (unsigned int)num_bis * hashes_per_bis > abisa_max_hashes(version)) {
		return 0;
	}
	size_t size = abisa_ad_size(version, num_bis, hashes_per_bis);

	if (out_size < size) {
		return 0;
	}
	memset(out, 0, size);
	out[ABISA_OFF_LEN] = (uint8_t)(size - 1);
	out[ABISA_OFF_TYPE] = ABISA_AD_TYPE_MSD;
	abisa_put_le16(&out[ABISA_OFF_COMPANY], ABISA_COMPANY_PLACEHOLDER);
	return size;
}

/* Return a short log label for an AD parse result code. */
const char *abisa_wire_result_str(enum abisa_wire_result r)
{
	switch (r) {
	case ABISA_WIRE_OK:
		return "ok";
	case ABISA_WIRE_NOT_ABISA:
		return "not_abisa";
	case ABISA_WIRE_PLACEHOLDER:
		return "placeholder";
	case ABISA_WIRE_UNSUPPORTED_VERSION:
		return "unsupported_version";
	case ABISA_WIRE_MALFORMED_LENGTH:
		return "malformed_length";
	case ABISA_WIRE_MALFORMED_COUNTS:
		return "malformed_counts";
	case ABISA_WIRE_MALFORMED_DUPLICATE:
		return "malformed_duplicate";
	case ABISA_WIRE_MALFORMED_RESERVED:
		return "malformed_reserved";
	}
	return "?";
}
