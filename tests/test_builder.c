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
	struct abisa_builder_cfg cfg = {.broadcast_id = 0x123456, .num_bis = 1, .hashes_per_bis = 4};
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
		CHECK_MEM(u.hashes[w], h, 4);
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
	CHECK_MEM(abisa_payload_hash(&p, 0, 2), u.hashes[2], 4);
}

static void test_payload_b2_order(void)
{
	struct abisa_builder b;
	struct abisa_builder_cfg cfg = {.broadcast_id = 1, .num_bis = 2, .hashes_per_bis = 4};
	struct abisa_unsigned u;
	struct abisa_payload p;
	uint8_t ad[ABISA_MAX_AD_SIZE];

	CHECK_EQ(abisa_builder_init(&b, &cfg, &c, 0), 0);
	for (uint32_t f = 0; f < 20; f++) {
		CHECK_EQ(push_frame(&b, f), f == 19 ? 1 : 0);
	}
	CHECK_EQ(abisa_builder_take(&b, &u), 0);
	size_t len = abisa_builder_finalize(&b, &u, 1, 1, 0, ad, sizeof(ad));

	CHECK_EQ(len, ABISA_AD_SIZE(2, 4));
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
	struct abisa_builder_cfg cfg = {.broadcast_id = 9, .num_bis = 1, .hashes_per_bis = 4};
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
	struct abisa_builder_cfg cfg = {.broadcast_id = 0xFFFFFF, .num_bis = 1, .hashes_per_bis = 4};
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
	struct abisa_builder_cfg cfg = {.broadcast_id = 1, .num_bis = 0, .hashes_per_bis = 4};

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
	abisa_openssl_deinit(&o);
	return harness_done();
}
