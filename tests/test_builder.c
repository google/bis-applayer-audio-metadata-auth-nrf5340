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
#include "abisa/abisa_builder.h"
#include "abisa/abisa_crypto.h"
#include "abisa/abisa_wire.h"
#include "abisa_crypto_openssl.h"

/* The ABISA test key pair, for interoperability in test builds. */
static const char seed[] = "BMR hash PA test key, NOT SECRET";
static uint8_t pub[ABISA_KEY_LEN];

static struct abisa_openssl o;
static struct abisa_crypto c;

static void frame_bytes(uint32_t ordinal, uint8_t bis, uint8_t *out, size_t len)
{
	uint32_t x = ordinal * 2654435761u + bis * 40503u + 1u;

	for (size_t i = 0; i < len; i++) {
		x ^= x << 13;
		x ^= x >> 17;
		x ^= x << 5;
		out[i] = (uint8_t)x;
	}
}

static int push_frame(struct abisa_builder *b, uint32_t ordinal)
{
	uint8_t sdu[ABISA_MAX_BIS][40];
	struct abisa_buf bufs[ABISA_MAX_BIS];

	for (uint8_t i = 0; i < b->cfg.num_bis; i++) {
		frame_bytes(ordinal, i, sdu[i], 40);
		bufs[i].p = sdu[i];
		bufs[i].len = 40;
	}
	return abisa_builder_push(b, ordinal, bufs);
}

static void expected_hash(uint32_t first, uint8_t bis, uint8_t out[4])
{
	uint8_t sdu[5][40];
	struct abisa_buf parts[5];

	for (int k = 0; k < 5; k++) {
		frame_bytes(first + (uint32_t)k, bis, sdu[k], 40);
		parts[k].p = sdu[k];
		parts[k].len = 40;
	}
	CHECK_EQ(c.cmac4(c.ctx, parts, 5, out), 0);
}

static void test_payload_b1n4(void)
{
	struct abisa_builder b;
	struct abisa_builder_cfg cfg = {.version = ABISA_VERSION_1,
					.broadcast_id = 0x123456,
					.num_bis = 1,
					.hashes_per_bis = 4};
	struct abisa_unsigned u;
	struct abisa_payload p;
	uint8_t ad[ABISA_MAX_AD_SIZE];

	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 100), 0);
	for (uint32_t f = 1000; f < 1019; f++) {
		CHECK_EQ(push_frame(&b, f), 0);
	}
	CHECK_EQ(abisa_builder_take(&b, &u), -1);
	CHECK_EQ(push_frame(&b, 1019), 1);
	CHECK_EQ(abisa_builder_take(&b, &u), 0);
	CHECK_EQ(u.counter, 100);
	CHECK_EQ(u.first_frame, 1000);
	CHECK_EQ(u.newest_frame, 1019);
	for (uint8_t w = 0; w < 4; w++) {
		uint8_t h[4];

		expected_hash(1000 + 5u * w, 0, h);
		CHECK_MEM(abisa_unsigned_hash(&u, w), h, 4);
	}
	size_t len = abisa_builder_finalize(&b, &u, cfg.broadcast_id, 777, ABISA_LAG_PRESENT | 3, ad,
					   sizeof(ad));
	CHECK_EQ(len, 98);
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_OK);
	CHECK_EQ(p.f.broadcast_id, 0x123456);
	CHECK_EQ(p.f.timestamp, 777);
	CHECK_EQ(p.f.counter, 100);
	CHECK_EQ(p.f.lag_field, ABISA_LAG_PRESENT | 3);
	CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[32])pub, 1, ad, len), 0);
	CHECK_MEM(abisa_payload_hash(&p, 0, 2), abisa_unsigned_hash(&u, 2), 4);
	CHECK_EQ(u.version, ABISA_VERSION_1);
	CHECK_EQ(u.hashes_per_bis, 4);
	CHECK_EQ(p.f.version, ABISA_VERSION_1);
}

static void test_payload_b2_order(void)
{
	struct abisa_builder b;
	struct abisa_builder_cfg cfg = {.version = ABISA_VERSION_1,
					.broadcast_id = 1, .num_bis = 2, .hashes_per_bis = 4};
	struct abisa_unsigned u;
	struct abisa_payload p;
	uint8_t ad[ABISA_MAX_AD_SIZE];

	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0), 0);
	for (uint32_t f = 0; f < 20; f++) {
		CHECK_EQ(push_frame(&b, f), f == 19 ? 1 : 0);
	}
	CHECK_EQ(abisa_builder_take(&b, &u), 0);
	size_t len = abisa_builder_finalize(&b, &u, 1, 1, 0, ad, sizeof(ad));

	CHECK_EQ(len, ABISA_V1_AD_SIZE(2, 4));
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_OK);
	for (uint8_t bis = 0; bis < 2; bis++) {
		for (uint8_t w = 0; w < 4; w++) {
			uint8_t h[4];

			expected_hash(5u * w, bis, h);
			CHECK_MEM(abisa_payload_hash(&p, bis, w), h, 4);
		}
	}
}

static void test_counter_policy(void)
{
	struct abisa_builder b;
	struct abisa_builder_cfg cfg = {.version = ABISA_VERSION_1,
					.broadcast_id = 9, .num_bis = 1, .hashes_per_bis = 4};
	struct abisa_unsigned u;
	uint32_t f = 0;

	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0xFFFE), 0);
	/* A partial payload dropped at an audio gap uses no counter value. */
	for (int i = 0; i < 12; i++) {
		CHECK_EQ(push_frame(&b, f++), 0);
	}
	abisa_builder_drop_partial(&b);
	for (int i = 0; i < 20; i++) {
		CHECK_EQ(push_frame(&b, f++), i == 19 ? 1 : 0);
	}
	CHECK_EQ(abisa_builder_take(&b, &u), 0);
	CHECK_EQ(u.counter, 0xFFFE);
	CHECK_EQ(u.first_frame, 12);
	/* A completed payload that is never taken still uses its value. */
	for (int i = 0; i < 40; i++) {
		CHECK_EQ(push_frame(&b, f++), (i % 20) == 19 ? 1 : 0);
	}
	CHECK_EQ(abisa_builder_take(&b, &u), 0);
	CHECK_EQ(u.counter, 0x0000); /* 0xFFFF was skipped; the counter wraps at 16 bits */
	CHECK_EQ(abisa_builder_take(&b, &u), -1);
}

static void test_bit_flips_fail(void)
{
	struct abisa_builder b;
	struct abisa_builder_cfg cfg = {.version = ABISA_VERSION_1,
					.broadcast_id = 0xFFFFFF,
					.num_bis = 1,
					.hashes_per_bis = 4};
	struct abisa_unsigned u;
	uint8_t ad[ABISA_MAX_AD_SIZE];

	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 5), 0);
	for (uint32_t f = 0; f < 20; f++) {
		push_frame(&b, f);
	}
	CHECK_EQ(abisa_builder_take(&b, &u), 0);
	size_t len = abisa_builder_finalize(&b, &u, cfg.broadcast_id, 42, 0, ad, sizeof(ad));

	CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[32])pub, 1, ad, len), 0);
	/* Every bit of the signed region and of the signature matters. */
	for (size_t i = ABISA_SIGNED_OFF; i < len; i++) {
		for (int bit = 0; bit < 8; bit++) {
			ad[i] ^= (uint8_t)(1u << bit);
			if (abisa_verify_ad(&c, (const uint8_t(*)[32])pub, 1, ad, len) != -1) {
				CHECK(!"flip accepted");
			}
			ad[i] ^= (uint8_t)(1u << bit);
		}
	}
	/* A wrong Broadcast ID gives a valid signature over different fields. */
	len = abisa_builder_finalize(&b, &u, cfg.broadcast_id ^ 1u, 42, 0, ad, sizeof(ad));
	CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[32])pub, 1, ad, len), 0);
	CHECK_EQ(abisa_get_le24(&ad[ABISA_OFF_BCAST_ID]), 0xFFFFFE);
}

static void test_bad_config(void)
{
	struct abisa_builder b;
	struct abisa_builder_cfg cfg = {.version = ABISA_VERSION_1,
					.broadcast_id = 1, .num_bis = 0, .hashes_per_bis = 4};

	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0), -1);
	cfg.num_bis = ABISA_MAX_BIS + 1;
	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0), -1);
	cfg.num_bis = 1;
	cfg.hashes_per_bis = 44;
	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0), -1);

	/* Zero-length SDU with NULL pointer must succeed without UB; non-zero NULL must fail. */
	cfg.hashes_per_bis = 1;
	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0), 0);
	struct abisa_buf bad_null = {.p = NULL, .len = 8};

	CHECK_EQ(abisa_builder_push(&b, 0, &bad_null), -1);
	struct abisa_buf empty_sdu = {.p = NULL, .len = 0};

	for (uint32_t f = 0; f < 5; f++) {
		CHECK_EQ(abisa_builder_push(&b, f, &empty_sdu), f == 4 ? 1 : 0);
	}
	struct abisa_unsigned u;

	CHECK_EQ(abisa_builder_take(&b, &u), 0);
}

/* ---- version 2 ---- */

/* The version 2 hash of 10 frames from `first`, computed apart from the builder. */
static void expected_hash_v2(uint32_t bid, uint32_t ts, uint8_t ctr, uint32_t first, uint8_t bis,
			     uint8_t window, uint8_t out[8])
{
	uint8_t msg[10 + 400], digest[32];
	struct abisa_buf one = {msg, sizeof(msg)};

	/* The salt, octet by octet: every field little-endian. */
	msg[0] = (uint8_t)bid;
	msg[1] = (uint8_t)(bid >> 8);
	msg[2] = (uint8_t)(bid >> 16);
	msg[3] = (uint8_t)ts;
	msg[4] = (uint8_t)(ts >> 8);
	msg[5] = (uint8_t)(ts >> 16);
	msg[6] = (uint8_t)(ts >> 24);
	msg[7] = ctr;
	msg[8] = (uint8_t)(bis + 1u); /* BIS_index is 1-based */
	msg[9] = window;
	for (uint32_t k = 0; k < 10; k++) {
		frame_bytes(first + k, bis, &msg[10 + 40 * k], 40);
	}
	CHECK_EQ(abisa_openssl_sha256(&o, &one, 1, digest), 0);
	memcpy(out, digest, 8);
}

static void test_v2_payload_b1n2(void)
{
	struct abisa_builder b;
	struct abisa_builder_cfg cfg = {.version = ABISA_VERSION_2,
					.broadcast_id = 0x123456,
					.num_bis = 1,
					.hashes_per_bis = 2};
	struct abisa_unsigned u;
	struct abisa_payload p;
	uint8_t ad[ABISA_MAX_AD_SIZE];

	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0x12A), 0);
	abisa_builder_set_clock(&b, 0x692F7D80);
	for (uint32_t f = 1000; f < 1019; f++) {
		CHECK_EQ(abisa_builder_pos(&b), f - 1000);
		CHECK_EQ(push_frame(&b, f), 0);
	}
	CHECK_EQ(abisa_builder_take(&b, &u), -1);
	/* The clock at completion counts: the hashes are salted when the payload completes. */
	abisa_builder_set_clock(&b, 0x692F7D81);
	CHECK_EQ(push_frame(&b, 1019), 1);
	CHECK_EQ(abisa_builder_pos(&b), 0);
	CHECK_EQ(abisa_builder_take(&b, &u), 0);
	CHECK_EQ(u.version, ABISA_VERSION_2);
	CHECK_EQ(u.hashes_per_bis, 2);
	CHECK_EQ(u.counter, 0x12A);
	CHECK_EQ(u.timestamp, 0x692F7D81);
	CHECK_EQ(u.first_frame, 1000);
	CHECK_EQ(u.newest_frame, 1019);
	for (uint8_t w = 0; w < 2; w++) {
		uint8_t h[8];

		/* The salt carries the 8-bit counter as sent. */
		expected_hash_v2(0x123456, 0x692F7D81, 0x2A, 1000 + 10u * w, 0, w, h);
		CHECK_MEM(abisa_unsigned_hash(&u, w), h, 8);
	}
	/* A version 2 payload keeps its own timestamp: the argument (777) is version 1's. */
	size_t len = abisa_builder_finalize(&b, &u, cfg.broadcast_id, 777, ABISA_LAG_PRESENT | 3,
					    ad, sizeof(ad));
	CHECK_EQ(len, 98);
	CHECK_EQ(ad[ABISA_OFF_VERSION], 2);
	CHECK_EQ(ad[ABISA_OFF_COUNTER], 0x2A);
	CHECK_EQ(ad[ABISA_OFF_V2_RESERVED], 0);
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_OK);
	CHECK_EQ(p.f.version, ABISA_VERSION_2);
	CHECK_EQ(p.f.broadcast_id, 0x123456);
	CHECK_EQ(p.f.timestamp, 0x692F7D81);
	CHECK_EQ(p.f.counter, 0x2A);
	CHECK_EQ(p.f.lag_field, ABISA_LAG_PRESENT | 3);
	CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[32])pub, 1, ad, len), 0);
	CHECK_MEM(abisa_payload_hash(&p, 0, 1), abisa_unsigned_hash(&u, 1), 8);
	/* The lag is stamped at write time: only it and the signature differ between stampings. */
	uint8_t ad2[ABISA_MAX_AD_SIZE];

	CHECK_EQ(abisa_builder_finalize(&b, &u, cfg.broadcast_id, 0, 0, ad2, sizeof(ad2)), 98);
	CHECK_MEM(ad, ad2, ABISA_OFF_LAG);
	CHECK_EQ(abisa_get_le16(&ad2[ABISA_OFF_LAG]), 0);
	CHECK_MEM(&ad[ABISA_OFF_NUM_BIS], &ad2[ABISA_OFF_NUM_BIS], 2 + 16);
	CHECK(memcmp(&ad[98 - 64], &ad2[98 - 64], 64) != 0);
	CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[32])pub, 1, ad2, 98), 0);
}

static void test_v2_b2_order(void)
{
	struct abisa_builder b;
	struct abisa_builder_cfg cfg = {.version = ABISA_VERSION_2,
					.broadcast_id = 0xA5C3E1,
					.num_bis = 2,
					.hashes_per_bis = 2};
	struct abisa_unsigned u;
	struct abisa_payload p;
	uint8_t ad[ABISA_MAX_AD_SIZE];

	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 7), 0);
	abisa_builder_set_clock(&b, 5);
	for (uint32_t f = 0; f < 20; f++) {
		CHECK_EQ(push_frame(&b, f), f == 19 ? 1 : 0);
	}
	CHECK_EQ(abisa_builder_take(&b, &u), 0);
	size_t len = abisa_builder_finalize(&b, &u, cfg.broadcast_id, 0, 0, ad, sizeof(ad));

	CHECK_EQ(len, 114);
	CHECK_EQ(abisa_wire_parse(ad, len, &p), ABISA_WIRE_OK);
	/* Ascending BIS, oldest window first; BIS_index 1 and 2, Window_index 0 and 1. */
	for (uint8_t bis = 0; bis < 2; bis++) {
		for (uint8_t w = 0; w < 2; w++) {
			uint8_t h[8];

			expected_hash_v2(0xA5C3E1, 5, 7, 10u * w, bis, w, h);
			CHECK_MEM(abisa_payload_hash(&p, bis, w), h, 8);
			CHECK_MEM(&ad[18 + 8 * (2 * bis + w)], h, 8);
		}
	}
}

/* Timestamp and Counter: the 8-bit counter wraps, and the timestamp never repeats a pair. */
static void test_v2_stamps(void)
{
	struct abisa_builder b;
	struct abisa_builder_cfg cfg = {
		.version = ABISA_VERSION_2, .broadcast_id = 9, .num_bis = 1, .hashes_per_bis = 1};
	struct abisa_unsigned u;
	uint32_t f = 0, last_ts = 0;
	uint8_t last_ctr = 0;
	unsigned int same = 0;

	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0xFD), 0);
	abisa_builder_set_clock(&b, 1000);
	/* A partial payload dropped at a pause uses no counter value and no timestamp. */
	for (int i = 0; i < 7; i++) {
		CHECK_EQ(push_frame(&b, f++), 0);
	}
	abisa_builder_drop_partial(&b);
	CHECK_EQ(abisa_builder_pos(&b), 0);
	/* 600 payloads on a clock that stands still: 0xFD, 0xFE, 0xFF, then 0x00 and on. */
	for (int n = 0; n < 600; n++) {
		for (int i = 0; i < 10; i++) {
			CHECK_EQ(push_frame(&b, f++), i == 9 ? 1 : 0);
		}
		CHECK_EQ(abisa_builder_take(&b, &u), 0);
		const uint8_t ctr = (uint8_t)u.counter;

		if (n == 0) {
			CHECK_EQ(u.counter, 0xFD);
			CHECK_EQ(u.timestamp, 1000);
			CHECK_EQ(u.first_frame, 7);
			same = 1;
		} else {
			if ((uint8_t)(ctr - last_ctr) != 1 || u.timestamp < last_ts) {
				CHECK(!"counter or timestamp out of step");
			}
			/* The wrap 0xFF -> 0x00 comes with a later timestamp. */
			if (ctr == 0x00 && u.timestamp <= last_ts) {
				CHECK(!"timestamp didn't advance at the counter wrap");
			}
			same = u.timestamp == last_ts ? same + 1 : 1;
			/* At most 127 payloads share a timestamp. */
			if (same > ABISA_V2_SAME_TS_MAX) {
				CHECK(!"more than 127 payloads on one timestamp");
			}
		}
		last_ts = u.timestamp;
		last_ctr = ctr;
	}
	/* 600 payloads: 3 on 1000 up to the first wrap, then advances by wraps and the 127 rule. */
	CHECK(last_ts > 1000 && last_ts <= 1000 + 8);

	/* The clock going back never takes the timestamp back; going forward is followed. */
	abisa_builder_set_clock(&b, 5);
	for (int i = 0; i < 10; i++) {
		push_frame(&b, f++);
	}
	CHECK_EQ(abisa_builder_take(&b, &u), 0);
	CHECK(u.timestamp >= last_ts);
	last_ts = u.timestamp;
	abisa_builder_set_clock(&b, last_ts + 50);
	for (int i = 0; i < 10; i++) {
		push_frame(&b, f++);
	}
	CHECK_EQ(abisa_builder_take(&b, &u), 0);
	CHECK_EQ(u.timestamp, last_ts + 50);
}

static void test_v2_set_version(void)
{
	struct abisa_builder b;
	struct abisa_builder_cfg cfg = {
		.version = ABISA_VERSION_1, .broadcast_id = 3, .num_bis = 1, .hashes_per_bis = 4};
	struct abisa_unsigned u;
	uint32_t f = 0;

	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 300), 0);
	abisa_builder_set_clock(&b, 77);
	for (int i = 0; i < 20; i++) {
		CHECK_EQ(push_frame(&b, f++), i == 19 ? 1 : 0);
	}
	CHECK_EQ(abisa_builder_take(&b, &u), 0);
	CHECK_EQ(u.version, ABISA_VERSION_1);
	CHECK_EQ(u.counter, 300);
	/* Switching drops the payload being built; the counter carries on. */
	for (int i = 0; i < 12; i++) {
		CHECK_EQ(push_frame(&b, f++), 0);
	}
	CHECK_EQ(abisa_builder_set_version(&b, ABISA_VERSION_2, 2), 0);
	CHECK_EQ(abisa_builder_pos(&b), 0);
	for (int i = 0; i < 20; i++) {
		CHECK_EQ(push_frame(&b, f++), i == 19 ? 1 : 0);
	}
	CHECK_EQ(abisa_builder_take(&b, &u), 0);
	CHECK_EQ(u.version, ABISA_VERSION_2);
	CHECK_EQ(u.hashes_per_bis, 2);
	CHECK_EQ(u.counter, 301);
	CHECK_EQ(u.timestamp, 77);
	CHECK_EQ(u.first_frame, 32);
	/* And back. */
	CHECK_EQ(abisa_builder_set_version(&b, ABISA_VERSION_1, 4), 0);
	for (int i = 0; i < 20; i++) {
		CHECK_EQ(push_frame(&b, f++), i == 19 ? 1 : 0);
	}
	CHECK_EQ(abisa_builder_take(&b, &u), 0);
	CHECK_EQ(u.version, ABISA_VERSION_1);
	CHECK_EQ(u.counter, 302);
	/* An invalid version or N changes nothing. */
	CHECK_EQ(abisa_builder_set_version(&b, 3, 2), -1);
	CHECK_EQ(abisa_builder_set_version(&b, ABISA_VERSION_2, 22), -1);
	CHECK_EQ(abisa_builder_set_version(&b, ABISA_VERSION_2, 0), -1);
	CHECK_EQ(b.cfg.version, ABISA_VERSION_1);
	CHECK_EQ(b.cfg.hashes_per_bis, 4);
}

static void test_v2_bad_config(void)
{
	struct abisa_builder b;
	struct abisa_builder_cfg cfg = {
		.version = ABISA_VERSION_2, .broadcast_id = 1, .num_bis = 1, .hashes_per_bis = 2};
	uint8_t big[ABISA_MAX_SDU];
	struct abisa_buf sdu = {big, sizeof(big)};

	memset(big, 0x5A, sizeof(big));
	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0), 0);
	cfg.version = 0;
	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0), -1);
	cfg.version = 3;
	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0), -1);
	cfg.version = ABISA_VERSION_2;
	/* B x N <= 21, and N within what the builder buffers. */
	cfg.hashes_per_bis = 22;
	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0), -1);
	cfg.hashes_per_bis = ABISA_V2_BUILD_WINDOWS + 1;
	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0), -1);
	cfg.num_bis = 2;
	cfg.hashes_per_bis = ABISA_V2_BUILD_WINDOWS;
	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0), 0);
	/* A payload whose frames don't fit the buffer is dropped, not truncated. */
	cfg.num_bis = 1;
	cfg.hashes_per_bis = 2;
	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0), 0);
	int r = 0;

	for (uint32_t f = 0; f < 20 && r == 0; f++) {
		r = abisa_builder_push(&b, f, &sdu);
	}
	CHECK_EQ(r, -1);
	CHECK_EQ(abisa_builder_pos(&b), 0);
}

int main(void)
{
	if (abisa_openssl_init(&o, &c, (const uint8_t *)seed) != 0 ||
	    abisa_openssl_public_key((const uint8_t *)seed, pub) != 0) {
		fprintf(stderr, "crypto init failed\n");
		return 1;
	}
	RUN(test_payload_b1n4);
	RUN(test_payload_b2_order);
	RUN(test_counter_policy);
	RUN(test_bit_flips_fail);
	RUN(test_bad_config);
	RUN(test_v2_payload_b1n2);
	RUN(test_v2_b2_order);
	RUN(test_v2_stamps);
	RUN(test_v2_set_version);
	RUN(test_v2_bad_config);
	abisa_openssl_deinit(&o);
	return harness_done();
}
