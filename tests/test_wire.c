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

static size_t make_ad_v(uint8_t version, uint16_t counter, uint8_t b, uint8_t n, uint8_t *out,
			size_t size)
{
	uint8_t hashes[ABISA_MAX_HASH_OCTETS];
	struct abisa_fields f = {
		.version = version,
		.broadcast_id = 0xABCDEF,
		.timestamp = 0x01020304,
		.counter = counter,
		.lag_field = ABISA_LAG_PRESENT | 7,
		.num_bis = b,
		.hashes_per_bis = n,
	};

	for (size_t i = 0; i < sizeof(hashes); i++) {
		hashes[i] = (uint8_t)(i * 7 + 1);
	}
	return abisa_wire_encode(&f, hashes, out, size);
}

static size_t make_ad(uint8_t b, uint8_t n, uint8_t *out, size_t size)
{
	return make_ad_v(ABISA_VERSION_1, 0xFFFE, b, n, out, size);
}

static size_t make_ad2(uint8_t b, uint8_t n, uint8_t *out, size_t size)
{
	return make_ad_v(ABISA_VERSION_2, 0xFE, b, n, out, size);
}

static void test_roundtrip(void)
{
	static const uint8_t shapes[][2] = {{1, 1}, {1, 4}, {2, 4}, {1, 43}, {2, 21}};

	for (size_t s = 0; s < sizeof(shapes) / sizeof(shapes[0]); s++) {
		uint8_t ad[ABISA_MAX_AD_SIZE];
		struct abisa_payload p;
		uint8_t b = shapes[s][0], n = shapes[s][1];
		size_t len = make_ad(b, n, ad, sizeof(ad));

		CHECK_EQ(len, ABISA_V1_AD_SIZE(b, n));
		CHECK_EQ(ad[0], len - 1);
		CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_OK);
		CHECK_EQ(p.f.version, ABISA_VERSION_1);
		CHECK_EQ(p.f.broadcast_id, 0xABCDEF);
		CHECK_EQ(p.f.timestamp, 0x01020304);
		CHECK_EQ(p.f.counter, 0xFFFE);
		CHECK_EQ(p.f.lag_field, ABISA_LAG_PRESENT | 7);
		CHECK_EQ(p.f.num_bis, b);
		CHECK_EQ(p.f.hashes_per_bis, n);
		CHECK_EQ(abisa_payload_signed_len(&p), 16u + 4u * b * n);
		CHECK_EQ(abisa_payload_frames(&p), 5u * n);
		/* The last hash sits just before the signature. */
		CHECK(abisa_payload_hash(&p, b - 1u, n - 1u) + ABISA_V1_HASH_LEN ==
		      abisa_payload_signature(&p));
	}
	/* B=1, N=4 is the specification's 98-octet example. */
	CHECK_EQ(ABISA_V1_AD_SIZE(1, 4), 98);
}

/* Version 2: 8-octet hashes, an 8-bit counter and a reserved octet, same header offsets. */
static void test_roundtrip_v2(void)
{
	static const uint8_t shapes[][2] = {{1, 1},  {1, 2}, {2, 2}, {4, 2},
					    {1, 21}, {3, 7}, {21, 1}};

	for (size_t s = 0; s < sizeof(shapes) / sizeof(shapes[0]); s++) {
		uint8_t ad[ABISA_MAX_AD_SIZE];
		struct abisa_payload p;
		uint8_t b = shapes[s][0], n = shapes[s][1];
		size_t len = make_ad2(b, n, ad, sizeof(ad));

		CHECK_EQ(len, 82u + 8u * b * n);
		CHECK_EQ(len, ABISA_V2_AD_SIZE(b, n));
		CHECK_EQ(len, abisa_ad_size(ABISA_VERSION_2, b, n));
		CHECK_EQ(ad[ABISA_OFF_LEN], 81u + 8u * b * n);
		CHECK_EQ(ad[ABISA_OFF_TYPE], 0xFF);
		CHECK_EQ(abisa_get_le16(&ad[ABISA_OFF_COMPANY]), ABISA_COMPANY_ID);
		CHECK_EQ(ad[ABISA_OFF_VERSION], 2);
		/* Broadcast_ID and Timestamp little-endian, at octets 5..7 and 8..11. */
		CHECK_EQ(ad[5], 0xEF);
		CHECK_EQ(ad[6], 0xCD);
		CHECK_EQ(ad[7], 0xAB);
		CHECK_EQ(ad[8], 0x04);
		CHECK_EQ(ad[9], 0x03);
		CHECK_EQ(ad[10], 0x02);
		CHECK_EQ(ad[11], 0x01);
		CHECK_EQ(ad[12], 0xFE); /* Counter, 1 octet */
		CHECK_EQ(ad[13], 0x00); /* Reserved */
		CHECK_EQ(abisa_get_le16(&ad[14]), ABISA_LAG_PRESENT | 7);
		CHECK_EQ(ad[16], b);
		CHECK_EQ(ad[17], n);
		CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_OK);
		CHECK_EQ(p.f.version, ABISA_VERSION_2);
		CHECK_EQ(p.f.broadcast_id, 0xABCDEF);
		CHECK_EQ(p.f.timestamp, 0x01020304);
		CHECK_EQ(p.f.counter, 0xFE);
		CHECK_EQ(p.f.lag_field, ABISA_LAG_PRESENT | 7);
		CHECK_EQ(p.f.num_bis, b);
		CHECK_EQ(p.f.hashes_per_bis, n);
		/* The signed region runs from octet 2 through the last hash: 16 + 8BN octets. */
		CHECK(abisa_payload_signed(&p) == &p.ad[2]);
		CHECK_EQ(abisa_payload_signed_len(&p), 16u + 8u * b * n);
		CHECK_EQ(abisa_payload_frames(&p), 10u * n);
		/* Hash (b, w), b 1-based, sits at octet 18 + 8 * (N * (b - 1) + w). */
		for (unsigned int bis = 1; bis <= b; bis++) {
			for (unsigned int w = 0; w < n; w++) {
				CHECK(abisa_payload_hash(&p, bis - 1u, w) ==
				      &p.ad[18u + 8u * (n * (bis - 1u) + w)]);
			}
		}
		CHECK(abisa_payload_hash(&p, b - 1u, n - 1u) + ABISA_V2_HASH_LEN ==
		      abisa_payload_signature(&p));
		CHECK(abisa_payload_signature(&p) == &p.ad[18u + 8u * b * n]);
	}
	/* The sizes the specification names: 98, 114 and 146 octets; at most 250. */
	CHECK_EQ(ABISA_V2_AD_SIZE(1, 2), 98);
	CHECK_EQ(ABISA_V2_AD_SIZE(2, 2), 114);
	CHECK_EQ(ABISA_V2_AD_SIZE(4, 2), 146);
	CHECK_EQ(ABISA_V2_AD_SIZE(1, 21), 250);
	CHECK_EQ(ABISA_V2_AD_SIZE(1, 2), ABISA_V1_AD_SIZE(1, 4));
	CHECK(ABISA_MAX_AD_SIZE >= ABISA_V2_AD_SIZE(1, 21));
	CHECK(ABISA_MAX_HASH_OCTETS >= ABISA_V2_MAX_HASHES * ABISA_V2_HASH_LEN);
}

static void test_encode_limits(void)
{
	uint8_t ad[ABISA_MAX_AD_SIZE];

	/* Version 2 sends the low 8 bits of the counter and a zero reserved octet. */
	CHECK_EQ(make_ad_v(ABISA_VERSION_2, 0x1234, 1, 2, ad, sizeof(ad)), 98);
	CHECK_EQ(ad[ABISA_OFF_COUNTER], 0x34);
	CHECK_EQ(ad[ABISA_OFF_V2_RESERVED], 0x00);
	/* Versions it doesn't build. */
	CHECK_EQ(make_ad_v(0, 1, 1, 2, ad, sizeof(ad)), 0);
	CHECK_EQ(make_ad_v(3, 1, 1, 2, ad, sizeof(ad)), 0);
	/* Counts: B x N <= 43 in version 1, <= 21 in version 2. */
	CHECK_EQ(make_ad_v(ABISA_VERSION_1, 1, 1, 43, ad, sizeof(ad)), 254);
	CHECK_EQ(make_ad_v(ABISA_VERSION_1, 1, 1, 44, ad, sizeof(ad)), 0);
	CHECK_EQ(make_ad_v(ABISA_VERSION_2, 1, 1, 21, ad, sizeof(ad)), 250);
	CHECK_EQ(make_ad_v(ABISA_VERSION_2, 1, 1, 22, ad, sizeof(ad)), 0);
	CHECK_EQ(make_ad_v(ABISA_VERSION_2, 1, 11, 2, ad, sizeof(ad)), 0);
	CHECK_EQ(make_ad_v(ABISA_VERSION_2, 1, 0, 2, ad, sizeof(ad)), 0);
	CHECK_EQ(make_ad_v(ABISA_VERSION_2, 1, 1, 0, ad, sizeof(ad)), 0);
	/* Too small a buffer. */
	CHECK_EQ(make_ad_v(ABISA_VERSION_2, 1, 1, 2, ad, 97), 0);
	/* The helpers by version. */
	CHECK_EQ(abisa_hash_len(ABISA_VERSION_1), 4);
	CHECK_EQ(abisa_hash_len(ABISA_VERSION_2), 8);
	CHECK_EQ(abisa_frames_per_window(ABISA_VERSION_1), 5);
	CHECK_EQ(abisa_frames_per_window(ABISA_VERSION_2), 10);
	CHECK_EQ(abisa_max_hashes(ABISA_VERSION_1), 43);
	CHECK_EQ(abisa_max_hashes(ABISA_VERSION_2), 21);
	CHECK(abisa_version_supported(1) && abisa_version_supported(2));
	CHECK(!abisa_version_supported(0) && !abisa_version_supported(3));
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
	/* A version that is neither 1 nor 2: can't verify, not malformed. */
	ad[ABISA_OFF_VERSION] = 3;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_UNSUPPORTED_VERSION);
	ad[ABISA_OFF_VERSION] = 0;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_UNSUPPORTED_VERSION);
	ad[ABISA_OFF_VERSION] = 0xFF;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_UNSUPPORTED_VERSION);
	/*
	 * This version 1 AD relabelled version 2: the high octet of its counter
	 * (0xFF) sits where version 2 has the reserved octet.
	 */
	ad[ABISA_OFF_VERSION] = 2;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_RESERVED);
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

static void test_parse_errors_v2(void)
{
	uint8_t ad[ABISA_MAX_AD_SIZE + 8];
	struct abisa_payload p;
	size_t len = make_ad2(1, 2, ad, sizeof(ad));

	CHECK_EQ(len, 98);
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_OK);
	/* The reserved octet 13 must be 0x00: any other value is malformed. */
	for (unsigned int v = 1; v < 256; v++) {
		ad[ABISA_OFF_V2_RESERVED] = (uint8_t)v;
		if (abisa_wire_parse(ad, len, &p) != ABISA_WIRE_MALFORMED_RESERVED) {
			CHECK(!"a non-zero reserved octet parsed");
		}
	}
	/* ... and it is checked before the counts and the size. */
	ad[ABISA_OFF_V2_RESERVED] = 0x01;
	ad[ABISA_OFF_NUM_BIS] = 0;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_RESERVED);
	ad[ABISA_OFF_NUM_BIS] = 2;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_RESERVED);
	/* ... but after the version: version 3 with that octet set is unsupported. */
	ad[ABISA_OFF_VERSION] = 3;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_UNSUPPORTED_VERSION);
	ad[ABISA_OFF_VERSION] = 2;
	ad[ABISA_OFF_V2_RESERVED] = 0x00;
	ad[ABISA_OFF_NUM_BIS] = 1;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_OK);
	/* Counts: B >= 1, N >= 1, B x N <= 21. */
	ad[ABISA_OFF_NUM_BIS] = 0;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_COUNTS);
	ad[ABISA_OFF_NUM_BIS] = 1;
	ad[ABISA_OFF_NUM_HASH] = 0;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_COUNTS);
	ad[ABISA_OFF_NUM_HASH] = 22;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_COUNTS);
	ad[ABISA_OFF_NUM_BIS] = 2;
	ad[ABISA_OFF_NUM_HASH] = 11;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_COUNTS);
	/* Valid counts that don't give this size (82 + 8BN). */
	ad[ABISA_OFF_NUM_BIS] = 1;
	ad[ABISA_OFF_NUM_HASH] = 4;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_LENGTH);
	ad[ABISA_OFF_NUM_HASH] = 1;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_LENGTH);
	ad[ABISA_OFF_NUM_HASH] = 2;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_OK);
	/* Relabelled version 1, it has the size of B = 1, N = 4 but says N = 2. */
	ad[ABISA_OFF_VERSION] = 1;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_LENGTH);
	ad[ABISA_OFF_VERSION] = 2;
	/* Version 3 (and any other): unsupported, whatever else it holds. */
	for (unsigned int v = 0; v < 256; v++) {
		ad[ABISA_OFF_VERSION] = (uint8_t)v;
		enum abisa_wire_result r = abisa_wire_parse(ad, len, &p);

		if ((v == 2) != (r == ABISA_WIRE_OK) ||
		    (v != 1 && v != 2 && r != ABISA_WIRE_UNSUPPORTED_VERSION)) {
			CHECK(!"version octet misread");
		}
	}
	ad[ABISA_OFF_VERSION] = 2;
	/* Length octet off by one; an AD shorter than its header. */
	ad[0] = (uint8_t)len;
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_MALFORMED_LENGTH);
	ad[0] = 16;
	CHECK_EQ(abisa_wire_parse(ad, 17, &p), ABISA_WIRE_MALFORMED_LENGTH);
	ad[0] = (uint8_t)(len - 1);
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_OK);
	CHECK(strcmp(abisa_wire_result_str(ABISA_WIRE_MALFORMED_RESERVED), "malformed_reserved") ==
	      0);
	CHECK(strcmp(abisa_wire_result_str(ABISA_WIRE_UNSUPPORTED_VERSION),
		     "unsupported_version") == 0);
}

static void test_placeholder(void)
{
	uint8_t ad[ABISA_MAX_AD_SIZE];
	struct abisa_payload p;
	size_t len = abisa_wire_placeholder(ABISA_VERSION_1, 1, 4, ad, sizeof(ad));

	CHECK_EQ(len, 98);
	CHECK_EQ(ad[0], 97);
	CHECK_EQ(ad[1], 0xFF);
	CHECK_EQ(abisa_get_le16(&ad[2]), 0xFFFF);
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_PLACEHOLDER);
	ad[50] = 1; /* not zero-filled: not a placeholder (version 0 when company == 0xFFFF) */
	CHECK_EQ(abisa_wire_parse(ad, len, &p),
		 ABISA_COMPANY_ID == ABISA_COMPANY_PLACEHOLDER ? ABISA_WIRE_UNSUPPORTED_VERSION
							       : ABISA_WIRE_NOT_ABISA);
	/* The placeholder of a version 2 payload has that payload's size. */
	static const uint8_t shapes[][2] = {{1, 2}, {2, 2}, {4, 2}, {1, 21}};

	for (size_t s = 0; s < sizeof(shapes) / sizeof(shapes[0]); s++) {
		len = abisa_wire_placeholder(ABISA_VERSION_2, shapes[s][0], shapes[s][1], ad,
					    sizeof(ad));
		CHECK_EQ(len, ABISA_V2_AD_SIZE(shapes[s][0], shapes[s][1]));
		CHECK_EQ(ad[0], len - 1);
		CHECK_EQ(abisa_get_le16(&ad[2]), 0xFFFF);
		CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_PLACEHOLDER);
	}
	CHECK_EQ(abisa_wire_placeholder(ABISA_VERSION_2, 1, 22, ad, sizeof(ad)), 0);
	CHECK_EQ(abisa_wire_placeholder(3, 1, 2, ad, sizeof(ad)), 0);
	CHECK_EQ(abisa_wire_placeholder(ABISA_VERSION_2, 1, 2, ad, 97), 0);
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
	n += abisa_wire_placeholder(ABISA_VERSION_1, 1, 4, &pa[n], sizeof(pa) - n);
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

/* The finder doesn't look at the version: a version 2 AD is found the same way. */
static void test_find_v2(void)
{
	static const uint8_t shapes[][2] = {{1, 2}, {2, 2}, {4, 2}, {1, 21}};
	uint8_t pa[600];
	uint8_t ad[ABISA_MAX_AD_SIZE];
	size_t off, len, n;

	for (size_t s = 0; s < sizeof(shapes) / sizeof(shapes[0]); s++) {
		struct abisa_payload p;
		size_t ad_len = make_ad2(shapes[s][0], shapes[s][1], ad, sizeof(ad));

		n = put_base(pa);
		memcpy(&pa[n], ad, ad_len);
		CHECK_EQ(abisa_wire_find(pa, n + ad_len, &off, &len), ABISA_WIRE_OK);
		CHECK_EQ(off, n);
		CHECK_EQ(len, ad_len);
		CHECK_EQ(abisa_wire_parse(&pa[off], len, &p), ABISA_WIRE_OK);
		CHECK_EQ(p.f.version, ABISA_VERSION_2);
		/* A version 1 and a version 2 AD together: still 2 ABISA ADs. */
		size_t l1 = make_ad(1, 4, &pa[n + ad_len], sizeof(pa) - n - ad_len);

		CHECK_EQ(abisa_wire_find(pa, n + ad_len + l1, &off, &len),
			 ABISA_WIRE_MALFORMED_DUPLICATE);
		/* The placeholder of that size. */
		n = put_base(pa);
		n += abisa_wire_placeholder(ABISA_VERSION_2, shapes[s][0], shapes[s][1], &pa[n],
					   sizeof(pa) - n);
		CHECK_EQ(abisa_wire_find(pa, n, &off, &len), ABISA_WIRE_PLACEHOLDER);
		CHECK_EQ(len, ad_len);
	}
}

int main(void)
{
	RUN(test_roundtrip);
	RUN(test_roundtrip_v2);
	RUN(test_encode_limits);
	RUN(test_parse_errors);
	RUN(test_parse_errors_v2);
	RUN(test_placeholder);
	RUN(test_find);
	RUN(test_find_v2);
	return harness_done();
}
