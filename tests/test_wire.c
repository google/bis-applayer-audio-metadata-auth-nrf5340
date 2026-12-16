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
#include "harness.h"
#include "abisa/abisa_wire.h"

static size_t make_ad(uint8_t b, uint8_t n, uint8_t *out, size_t size)
{
	uint8_t hashes[ABISA_MAX_HASHES * ABISA_HASH_LEN];
	struct abisa_fields f = {
		.broadcast_id = 0xABCDEF,
		.timestamp = 0x01020304,
		.counter = 0xFFFE,
		.lag_field = ABISA_LAG_PRESENT | 7,
		.num_bis = b,
		.hashes_per_bis = n,
	};

	for (size_t i = 0; i < sizeof(hashes); i++) {
		hashes[i] = (uint8_t)(i * 7 + 1);
	}
	return abisa_wire_encode(&f, hashes, out, size);
}

static void test_roundtrip(void)
{
	static const uint8_t shapes[][2] = {{1, 1}, {1, 4}, {2, 4}, {1, 43}, {2, 21}};

	for (size_t s = 0; s < sizeof(shapes) / sizeof(shapes[0]); s++) {
		uint8_t ad[ABISA_MAX_AD_SIZE];
		struct abisa_payload p;
		uint8_t b = shapes[s][0], n = shapes[s][1];
		size_t len = make_ad(b, n, ad, sizeof(ad));

		CHECK_EQ(len, ABISA_AD_SIZE(b, n));
		CHECK_EQ(ad[0], len - 1);
		CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_OK);
		CHECK_EQ(p.f.broadcast_id, 0xABCDEF);
		CHECK_EQ(p.f.timestamp, 0x01020304);
		CHECK_EQ(p.f.counter, 0xFFFE);
		CHECK_EQ(p.f.lag_field, ABISA_LAG_PRESENT | 7);
		CHECK_EQ(p.f.num_bis, b);
		CHECK_EQ(p.f.hashes_per_bis, n);
		CHECK_EQ(abisa_payload_signed_len(&p), 16u + 4u * b * n);
		/* The last hash sits just before the signature. */
		CHECK(abisa_payload_hash(&p, b - 1u, n - 1u) + ABISA_HASH_LEN ==
		      abisa_payload_signature(&p));
	}
	/* B=1, N=4 is the specification's 98-octet example. */
	CHECK_EQ(ABISA_AD_SIZE(1, 4), 98);
}

static void test_parse_errors(void)
{
	uint8_t ad[ABISA_MAX_AD_SIZE + 8];
	struct abisa_payload p;
	size_t len = make_ad(1, 4, ad, sizeof(ad));

	/* Length octet off by one, either way. */
	ad[0] = (uint8_t)len;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_LENGTH);
	ad[0] = (uint8_t)(len - 2);
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_LENGTH);
	ad[0] = (uint8_t)(len - 1);
	/* Consistent length octet, but not the size B and N imply. */
	ad[0] = (uint8_t)(len - 2);
	CHECK_EQ(abisa_wire_parse(ad, len - 1, &p), ABISA_WIRE_MALFORMED_LENGTH);
	ad[0] = (uint8_t)(len - 1);
	/* Counts. */
	ad[ABISA_OFF_NUM_BIS] = 0;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_COUNTS);
	ad[ABISA_OFF_NUM_BIS] = 1;
	ad[ABISA_OFF_NUM_HASH] = 0;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_COUNTS);
	ad[ABISA_OFF_NUM_BIS] = 4;
	ad[ABISA_OFF_NUM_HASH] = 11;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_COUNTS);
	ad[ABISA_OFF_NUM_BIS] = 2;
	ad[ABISA_OFF_NUM_HASH] = 4;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_LENGTH);
	ad[ABISA_OFF_NUM_BIS] = 1;
	ad[ABISA_OFF_NUM_HASH] = 4;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_OK);
	/* Unknown version: can't verify, not malformed. */
	ad[ABISA_OFF_VERSION] = 2;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_UNSUPPORTED_VERSION);
	ad[ABISA_OFF_VERSION] = 1;
	/* Short ADs. */
	ad[0] = 10;
	CHECK_EQ(abisa_wire_parse(ad, 11, &p), ABISA_WIRE_MALFORMED_LENGTH);
	ad[0] = (uint8_t)(len - 1);
	/* Other AD types and companies. */
	ad[ABISA_OFF_TYPE] = 0x16;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_NOT_ABISA);
	ad[ABISA_OFF_TYPE] = 0xFF;
	ad[ABISA_OFF_COMPANY] = 0x59;
	ad[ABISA_OFF_COMPANY + 1] = 0x00;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_NOT_ABISA);
}

static void test_placeholder(void)
{
	uint8_t ad[ABISA_MAX_AD_SIZE];
	struct abisa_payload p;
	size_t len = abisa_wire_placeholder(1, 4, ad, sizeof(ad));

	CHECK_EQ(len, 98);
	CHECK_EQ(ad[0], 97);
	CHECK_EQ(ad[1], 0xFF);
	CHECK_EQ(abisa_get_le16(&ad[2]), 0xFFFF);
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_PLACEHOLDER);
	ad[50] = 1; /* not zero-filled: not a placeholder (version 0 when company == 0xFFFF) */
	CHECK_EQ(abisa_wire_parse(ad, len, &p),
		 ABISA_COMPANY_ID == ABISA_COMPANY_PLACEHOLDER ? ABISA_WIRE_UNSUPPORTED_VERSION
							       : ABISA_WIRE_NOT_ABISA);
}

static size_t put_base(uint8_t *out)
{
	/* A service data AD for UUID 0x1851 (Basic Audio Announcement) with dummy content. */
	static const uint8_t base[] = {0x0C, 0x16, 0x51, 0x18, 0x28, 0x00, 0x00, 0x01,
				       0x01, 0x06, 0x00, 0x00, 0x00};
	memcpy(out, base, sizeof(base));
	return sizeof(base);
}

static void test_find(void)
{
	uint8_t pa[600];
	uint8_t ad[ABISA_MAX_AD_SIZE];
	size_t ad_len = make_ad(1, 4, ad, sizeof(ad));
	size_t off, len, n;
	static const uint8_t other_msd[] = {0x05, 0xFF, 0x59, 0x00, 0xAA, 0xBB};

	/* BASE then ABISA. */
	n = put_base(pa);
	memcpy(&pa[n], ad, ad_len);
	CHECK_EQ(abisa_wire_find(pa, n + ad_len, &off, &len), ABISA_WIRE_OK);
	CHECK_EQ(off, n);
	CHECK_EQ(len, ad_len);
	/* ABISA then BASE. */
	memcpy(pa, ad, ad_len);
	n = ad_len + put_base(&pa[ad_len]);
	CHECK_EQ(abisa_wire_find(pa, n, &off, &len), ABISA_WIRE_OK);
	CHECK_EQ(off, 0);
	/* Two ABISA ADs. */
	n = put_base(pa);
	memcpy(&pa[n], ad, ad_len);
	memcpy(&pa[n + ad_len], ad, ad_len);
	CHECK_EQ(abisa_wire_find(pa, n + 2 * ad_len, &off, &len), ABISA_WIRE_MALFORMED_DUPLICATE);
	/* Other company only; then ABISA after it. */
	n = put_base(pa);
	memcpy(&pa[n], other_msd, sizeof(other_msd));
	CHECK_EQ(abisa_wire_find(pa, n + sizeof(other_msd), &off, &len), ABISA_WIRE_NOT_ABISA);
	memcpy(&pa[n + sizeof(other_msd)], ad, ad_len);
	CHECK_EQ(abisa_wire_find(pa, n + sizeof(other_msd) + ad_len, &off, &len), ABISA_WIRE_OK);
	CHECK_EQ(off, n + sizeof(other_msd));
	/* Placeholder only. */
	n = put_base(pa);
	n += abisa_wire_placeholder(1, 4, &pa[n], sizeof(pa) - n);
	CHECK_EQ(abisa_wire_find(pa, n, &off, &len), ABISA_WIRE_PLACEHOLDER);
	CHECK_EQ(len, 98);
	/* ABISA AD running past the end of the data. */
	n = put_base(pa);
	memcpy(&pa[n], ad, ad_len);
	CHECK_EQ(abisa_wire_find(pa, n + ad_len - 10, &off, &len), ABISA_WIRE_MALFORMED_LENGTH);
	CHECK_EQ(len, ad_len - 10);
	/* A zero length octet ends the significant part. */
	n = put_base(pa);
	pa[n] = 0;
	memcpy(&pa[n + 1], ad, ad_len);
	CHECK_EQ(abisa_wire_find(pa, n + 1 + ad_len, &off, &len), ABISA_WIRE_NOT_ABISA);
	/* Empty data. */
	CHECK_EQ(abisa_wire_find(pa, 0, &off, &len), ABISA_WIRE_NOT_ABISA);
}

int main(void)
{
	RUN(test_roundtrip);
	RUN(test_parse_errors);
	RUN(test_placeholder);
	RUN(test_find);
	return harness_done();
}
