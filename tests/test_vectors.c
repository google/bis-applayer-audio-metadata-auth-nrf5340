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
 * Cross-check of the C core against the independent Python implementation
 * (tools/xcheck.py), through the vectors it generates.
 */
#include "harness.h"
#include "abisa/abisa_builder.h"
#include "abisa/abisa_crypto.h"
#include "abisa/abisa_verifier.h"
#include "abisa/abisa_wire.h"
#include "abisa_crypto_openssl.h"
#include "vectors/abisa_v1_vectors.h"
#include "vectors/abisa_v2_vectors.h"

#ifndef XV_ED25519_COUNT
#define XV_ED25519_COUNT (sizeof(xv_ed25519_vectors) / sizeof(xv_ed25519_vectors[0]))
#endif

static struct abisa_openssl o;
static struct abisa_crypto c;

#if ABISA_COMPANY_ID == 0xFFFFu
/* The C core's reading of one AD, in the cross-check's vocabulary. */
static const char *classify_ad(const uint8_t *ad, size_t len, bool check_bid, uint32_t bid)
{
	struct abisa_payload p;
	enum abisa_wire_result r = abisa_wire_parse(ad, len, &p);

	if (r != ABISA_WIRE_OK) {
		return abisa_wire_result_str(r);
	}
	if (abisa_verify_ad(&c, &xv_test_public_key, 1, p.ad, p.ad_len) != 0) {
		return "bad_signature";
	}
	if (check_bid && p.f.broadcast_id != bid) {
		return "wrong_broadcast_id";
	}
	return "ok";
}
#endif

static void test_cmac(void)
{
	for (unsigned int i = 0; i < XV_CMAC_COUNT; i++) {
		const struct xv_cmac *x = &xv_cmac_vectors[i];
		struct abisa_buf m = {x->msg, x->msg_len};
		uint8_t mac[16];

		CHECK_EQ(abisa_openssl_cmac(&o, x->key, &m, 1, mac), 0);
		CHECK_MEM(mac, x->mac, 16);
	}
}

static void test_ed25519(void)
{
	for (unsigned int i = 0; i < XV_ED25519_COUNT; i++) {
		const struct xv_ed25519 *x = &xv_ed25519_vectors[i];
		struct abisa_openssl so;
		struct abisa_crypto sc;
		uint8_t pub[32], sig[64];

		CHECK_EQ(abisa_openssl_public_key(x->secret, pub), 0);
		CHECK_MEM(pub, x->public_key, 32);
		CHECK_EQ(abisa_openssl_init(&so, &sc, x->secret), 0);
		CHECK_EQ(sc.ed25519_sign(sc.ctx, x->msg, x->msg_len, sig), 0);
		CHECK_MEM(sig, x->sig, 64);
		CHECK_EQ(sc.ed25519_verify(sc.ctx, x->public_key, x->msg, x->msg_len, x->sig), 0);
		abisa_openssl_deinit(&so);
	}
	uint8_t pub[32];

	CHECK_EQ(abisa_openssl_public_key(xv_test_seed, pub), 0);
	CHECK_MEM(pub, xv_test_public_key, 32);
}

#if ABISA_COMPANY_ID == 0xFFFFu
static void test_payloads(void)
{
	struct abisa_openssl so;
	struct abisa_crypto sc;

	CHECK_EQ(abisa_openssl_init(&so, &sc, xv_test_seed), 0);
	for (unsigned int i = 0; i < XV_PAYLOAD_COUNT; i++) {
		const struct xv_payload *x = &xv_payload_vectors[i];
		struct abisa_payload p;
		enum abisa_wire_result wr;
		const unsigned int nh = (unsigned int)x->num_bis * x->hashes_per_bis;
		uint8_t hashes[ABISA_MAX_HASHES * ABISA_V1_HASH_LEN];
		uint8_t ad[ABISA_MAX_AD_SIZE];

		harness_test = x->name;
		wr = abisa_wire_parse(x->ad, x->ad_len, &p);
		CHECK_EQ(wr, ABISA_WIRE_OK);
		if (wr != ABISA_WIRE_OK) {
			continue;
		}
		CHECK_EQ(p.f.num_bis, x->num_bis);
		CHECK_EQ(p.f.hashes_per_bis, x->hashes_per_bis);
		CHECK_EQ(p.f.broadcast_id, x->broadcast_id);
		CHECK_EQ(p.f.timestamp, x->timestamp);
		CHECK_EQ(p.f.counter, x->counter);
		CHECK_EQ(p.f.lag_field, x->lag_field);
		CHECK_MEM(abisa_payload_signature(&p), x->signature, 64);
		CHECK_EQ(abisa_verify_ad(&c, &xv_test_public_key, 1, p.ad, p.ad_len), 0);
		/* The hash of every window, from the SDUs. */
		for (unsigned int h = 0; h < nh; h++) {
			struct abisa_buf parts[5];

			for (unsigned int f = 0; f < 5; f++) {
				parts[f].p = x->sdus + (size_t)(h * 5 + f) * x->sdu_len;
				parts[f].len = x->sdu_len;
			}
			CHECK_EQ(c.cmac4(c.ctx, parts, 5, &hashes[h * 4]), 0);
		}
		CHECK_MEM(hashes, x->hashes, nh * 4);
		/* Encoding and signing give the same octets (Ed25519 is deterministic). */
		size_t len = abisa_wire_encode(&p.f, hashes, ad, sizeof(ad));

		CHECK_EQ(len, x->ad_len);
		CHECK_EQ(abisa_sign_ad(&sc, ad, len), 0);
		CHECK_MEM(ad, x->ad, x->ad_len);
	}
	harness_test = "test_payloads";
	abisa_openssl_deinit(&so);
}

static void test_bad_ads(void)
{
	for (unsigned int i = 0; i < XV_BAD_AD_COUNT; i++) {
		const struct xv_bad_ad *x = &xv_bad_ad_vectors[i];
		const char *got = classify_ad(x->ad, x->ad_len, true, x->broadcast_id);

		if (strcmp(got, x->expect) != 0) {
			fprintf(stderr, "  bad_ad %s: expected %s, got %s\n", x->name, x->expect, got);
			harness_failures++;
		}
	}
}

static void test_pa(void)
{
	for (unsigned int i = 0; i < XV_PA_COUNT; i++) {
		const struct xv_pa *x = &xv_pa_vectors[i];
		size_t off = 0, len = 0;
		enum abisa_wire_result r = abisa_wire_find(x->pa, x->pa_len, &off, &len);
		const char *got = abisa_wire_result_str(r);
		long got_off = -1;

		if (r == ABISA_WIRE_OK || r == ABISA_WIRE_PLACEHOLDER || r == ABISA_WIRE_MALFORMED_LENGTH ||
		    r == ABISA_WIRE_MALFORMED_DUPLICATE) {
			got_off = (long)off;
		}
		if (r == ABISA_WIRE_OK) {
			got = classify_ad(x->pa + off, len, false, 0);
		}
		if (strcmp(got, x->expect) != 0 || got_off != x->ad_offset) {
			fprintf(stderr, "  pa %s: expected %s at %d, got %s at %ld\n", x->name, x->expect,
				x->ad_offset, got, got_off);
			harness_failures++;
		}
	}
}
#endif

/* ---- version 2 ---- */

static void test_v2_sha256(void)
{
	for (unsigned int i = 0; i < XV2_SHA256_COUNT; i++) {
		const struct xv2_sha256 *x = &xv2_sha256_vectors[i];
		struct abisa_buf m = {x->msg, x->msg_len};
		uint8_t digest[32], first8[ABISA_V2_HASH_LEN];

		CHECK_EQ(abisa_openssl_sha256(&o, &m, 1, digest), 0);
		CHECK_MEM(digest, x->digest, 32);
		CHECK_EQ(c.sha256_8(c.ctx, &m, 1, first8), 0);
		CHECK_MEM(first8, x->digest, ABISA_V2_HASH_LEN);
	}
}

/* The 10 SDUs of one window as the hash takes them. */
static void window_frames(const uint8_t *audio, uint16_t sdu_len, struct abisa_buf *frames)
{
	for (unsigned int f = 0; f < ABISA_V2_FRAMES_PER_WINDOW; f++) {
		frames[f].p = audio + (size_t)f * sdu_len;
		frames[f].len = sdu_len;
	}
}

static void test_v2_hashes(void)
{
	bool vec1 = false, vec2 = false;

	for (unsigned int i = 0; i < XV2_HASH_COUNT; i++) {
		const struct xv2_hash *x = &xv2_hash_vectors[i];
		struct abisa_buf frames[ABISA_V2_FRAMES_PER_WINDOW];
		uint8_t salt[ABISA_V2_SALT_LEN], out[ABISA_V2_HASH_LEN];

		harness_test = x->name;
		CHECK_EQ(x->audio_len, 10u * x->sdu_len);
		abisa_v2_salt(salt, x->broadcast_id, x->timestamp, x->counter, x->bis_index,
			      x->window_index);
		CHECK_MEM(salt, x->salt, ABISA_V2_SALT_LEN);
		window_frames(x->audio, x->sdu_len, frames);
		CHECK_EQ(abisa_v2_window_hash(&c, salt, frames, out), 0);
		CHECK_MEM(out, x->hash, ABISA_V2_HASH_LEN);
		vec1 = vec1 || strcmp(x->name, "vec1_win0_zeros") == 0;
		vec2 = vec2 || strcmp(x->name, "vec2_win1_ramp") == 0;
	}
	harness_test = "test_v2_hashes";
	/* The specification's 2 reference vectors are among them. */
	CHECK(vec1 && vec2);
}

static void test_v2_guards(void)
{
	bool spec = false;

	for (unsigned int i = 0; i < XV2_GUARD_COUNT; i++) {
		const struct xv2_guard *x = &xv2_guard_vectors[i];
		struct abisa_buf parts[2] = {{x->wrong_salt, 10}, {x->audio, x->audio_len}};
		uint8_t out[ABISA_V2_HASH_LEN];

		harness_test = x->name;
		CHECK_EQ(c.sha256_8(c.ctx, parts, 2, out), 0);
		CHECK_MEM(out, x->wrong_hash, ABISA_V2_HASH_LEN);
		parts[0].p = x->right_salt;
		CHECK_EQ(c.sha256_8(c.ctx, parts, 2, out), 0);
		CHECK_MEM(out, x->right_hash, ABISA_V2_HASH_LEN);
		/* The negative assertion: the wrongly ordered salt must not give the hash. */
		CHECK(memcmp(x->wrong_salt, x->right_salt, 10) != 0);
		CHECK(memcmp(out, x->wrong_hash, ABISA_V2_HASH_LEN) != 0);
		if (strcmp(x->name, "vec1_salt_big_endian") == 0) {
			uint8_t salt[ABISA_V2_SALT_LEN];

			/* The core's salt for Vec 1's fields is the right one, not the swapped. */
			abisa_v2_salt(salt, 0x123456, 0x692F7D80, 42, 1, 0);
			CHECK_MEM(salt, x->right_salt, 10);
			CHECK(memcmp(salt, x->wrong_salt, 10) != 0);
			spec = true;
		}
	}
	harness_test = "test_v2_guards";
	CHECK(spec);
}

#if ABISA_COMPANY_ID == 0xFFFFu
static void test_v2_payloads(void)
{
	struct abisa_openssl so;
	struct abisa_crypto sc;
	unsigned int built = 0;

	CHECK_EQ(abisa_openssl_init(&so, &sc, xv2_test_seed), 0);
	for (unsigned int i = 0; i < XV2_PAYLOAD_COUNT; i++) {
		const struct xv2_payload *x = &xv2_payload_vectors[i];
		struct abisa_payload p;
		enum abisa_wire_result wr;
		const unsigned int n = x->windows_per_bis;
		const unsigned int nh = (unsigned int)x->num_bis * n;
		uint8_t hashes[ABISA_V2_MAX_HASHES * ABISA_V2_HASH_LEN];
		uint8_t ad[ABISA_MAX_AD_SIZE];

		harness_test = x->name;
		CHECK_EQ(x->ad_len, 82u + 8u * nh);
		wr = abisa_wire_parse(x->ad, x->ad_len, &p);
		CHECK_EQ(wr, ABISA_WIRE_OK);
		if (wr != ABISA_WIRE_OK) {
			continue;
		}
		CHECK_EQ(p.f.version, ABISA_VERSION_2);
		CHECK_EQ(p.f.num_bis, x->num_bis);
		CHECK_EQ(p.f.hashes_per_bis, x->windows_per_bis);
		CHECK_EQ(p.f.broadcast_id, x->broadcast_id);
		CHECK_EQ(p.f.timestamp, x->timestamp);
		CHECK_EQ(p.f.counter, x->counter);
		CHECK_EQ(p.f.lag_field, x->lag_field);
		CHECK_MEM(abisa_payload_signature(&p), x->signature, 64);
		CHECK_EQ(abisa_verify_ad(&c, &xv2_test_public_key, 1, p.ad, p.ad_len), 0);
		/* The hash of every window, from the SDUs and the payload's salt. */
		for (unsigned int h = 0; h < nh; h++) {
			struct abisa_buf frames[ABISA_V2_FRAMES_PER_WINDOW];
			uint8_t salt[ABISA_V2_SALT_LEN];

			window_frames(x->sdus + (size_t)h * 10u * x->sdu_len, x->sdu_len, frames);
			abisa_v2_salt(salt, x->broadcast_id, x->timestamp, x->counter,
				      (uint8_t)(h / n + 1u), (uint8_t)(h % n));
			CHECK_EQ(abisa_v2_window_hash(&c, salt, frames, &hashes[h * 8]), 0);
			CHECK_MEM(abisa_payload_hash(&p, h / n, h % n), &hashes[h * 8], 8);
		}
		CHECK_MEM(hashes, x->hashes, nh * 8);
		/* Encoding and signing give the same octets (Ed25519 is deterministic). */
		size_t len = abisa_wire_encode(&p.f, hashes, ad, sizeof(ad));

		CHECK_EQ(len, x->ad_len);
		CHECK_EQ(abisa_sign_ad(&sc, ad, len), 0);
		CHECK_MEM(ad, x->ad, x->ad_len);

		/* The builder gives the same payload, where it can hold it. */
		if (x->num_bis > ABISA_MAX_BIS || n > ABISA_V2_BUILD_WINDOWS ||
		    n * 10u * x->sdu_len > ABISA_V2_BUILD_OCTETS || x->sdu_len > ABISA_MAX_SDU) {
			continue;
		}
		struct abisa_builder b;
		struct abisa_builder_cfg cfg = {.version = ABISA_VERSION_2,
						.broadcast_id = x->broadcast_id,
						.num_bis = x->num_bis,
						.hashes_per_bis = x->windows_per_bis};
		struct abisa_unsigned u;
		int r = 0;

		CHECK_EQ(abisa_builder_init(&b, &cfg, &sc, x->counter), 0);
		abisa_builder_set_clock(&b, x->timestamp);
		for (unsigned int f = 0; f < 10u * n; f++) {
			struct abisa_buf sdus[ABISA_MAX_BIS];

			for (unsigned int bis = 0; bis < x->num_bis; bis++) {
				/* Frame f of the payload is frame f % 10 of window f / 10. */
				sdus[bis].p =
					x->sdus +
					((size_t)(bis * n + f / 10u) * 10u + f % 10u) * x->sdu_len;
				sdus[bis].len = x->sdu_len;
			}
			r = abisa_builder_push(&b, f, sdus);
			CHECK_EQ(r, f + 1u == 10u * n ? 1 : 0);
		}
		CHECK_EQ(abisa_builder_take(&b, &u), 0);
		CHECK_EQ(u.timestamp, x->timestamp);
		CHECK_EQ((uint8_t)u.counter, x->counter);
		CHECK_MEM(u.hashes, x->hashes, nh * 8);
		len = abisa_builder_finalize(&b, &u, x->broadcast_id, 0, x->lag_field, ad,
					     sizeof(ad));
		CHECK_EQ(len, x->ad_len);
		CHECK_MEM(ad, x->ad, x->ad_len);
		built++;
	}
	harness_test = "test_v2_payloads";
	CHECK(built >= 8);
	abisa_openssl_deinit(&so);
}

static void test_v2_bad_ads(void)
{
	bool reserved = false, version3 = false;

	for (unsigned int i = 0; i < XV2_BAD_AD_COUNT; i++) {
		const struct xv2_bad_ad *x = &xv2_bad_ad_vectors[i];
		const char *got = classify_ad(x->ad, x->ad_len, true, x->broadcast_id);

		if (strcmp(got, x->expect) != 0) {
			fprintf(stderr, "  v2 bad_ad %s: expected %s, got %s\n", x->name, x->expect,
				got);
			harness_failures++;
		}
		reserved = reserved || strcmp(x->expect, "malformed_reserved") == 0;
		version3 = version3 ||
			   (strcmp(x->expect, "unsupported_version") == 0 &&
			    x->ad_len > ABISA_OFF_VERSION && x->ad[ABISA_OFF_VERSION] == 3);
	}
	/* A non-zero reserved octet and version 3 are both among the rejected ones. */
	CHECK(reserved && version3);
}

static void test_v2_pa(void)
{
	for (unsigned int i = 0; i < XV2_PA_COUNT; i++) {
		const struct xv2_pa *x = &xv2_pa_vectors[i];
		size_t off = 0, len = 0;
		enum abisa_wire_result r = abisa_wire_find(x->pa, x->pa_len, &off, &len);
		const char *got = abisa_wire_result_str(r);
		long got_off = -1;

		if (r == ABISA_WIRE_OK || r == ABISA_WIRE_PLACEHOLDER ||
		    r == ABISA_WIRE_MALFORMED_LENGTH || r == ABISA_WIRE_MALFORMED_DUPLICATE) {
			got_off = (long)off;
		}
		if (r == ABISA_WIRE_OK) {
			got = classify_ad(x->pa + off, len, false, 0);
		}
		if (strcmp(got, x->expect) != 0 || got_off != x->ad_offset) {
			fprintf(stderr, "  v2 pa %s: expected %s at %d, got %s at %ld\n", x->name,
				x->expect, x->ad_offset, got, got_off);
			harness_failures++;
		}
	}
}

/* What the verifier made of the payloads fed to it. */
struct seen {
	int payloads, replay_alerts, other_alerts, jumps;
	int32_t jump;
};

static void on_event(void *user, const struct abisa_event *ev)
{
	struct seen *s = user;

	if (ev->type == ABISA_EV_PAYLOAD) {
		s->payloads++;
	} else if (ev->type == ABISA_EV_ALERT) {
		if (ev->alert == ABISA_ALERT_REPLAY) {
			s->replay_alerts++;
		} else {
			s->other_alerts++;
		}
	} else if (ev->info == ABISA_INFO_COUNTER_JUMP) {
		s->jumps++;
		s->jump = ev->value;
	}
}

/* A signed version 2 payload (B = 1, N = 2) with these stamps; the lag tells copies apart. */
static size_t stamped_ad(const struct abisa_crypto *sc, uint32_t bid, uint32_t ts, uint8_t ctr,
			 uint16_t lag, uint8_t *ad, size_t size)
{
	static const uint8_t hashes[16];
	struct abisa_fields f = {
		.version = ABISA_VERSION_2,
		.broadcast_id = bid,
		.timestamp = ts,
		.counter = ctr,
		.lag_field = lag,
		.num_bis = 1,
		.hashes_per_bis = 2,
	};
	size_t len = abisa_wire_encode(&f, hashes, ad, size);

	return len != 0 && abisa_sign_ad(sc, ad, len) == 0 ? len : 0;
}

/* The verifier's replay rule against the model's decisions. */
static void test_v2_replay(void)
{
	static struct abisa_verifier v;
	struct abisa_openssl so;
	struct abisa_crypto sc;
	const uint32_t bid = 0x123456;

	CHECK_EQ(abisa_openssl_init(&so, &sc, xv2_test_seed), 0);
	for (unsigned int i = 0; i < XV2_REPLAY_COUNT; i++) {
		const struct xv2_replay *x = &xv2_replay_vectors[i];
		struct seen s = {0};
		struct abisa_verifier_cfg cfg = {
			.crypto = &c,
			.keys = &xv2_test_public_key,
			.num_keys = 1,
			.on_event = on_event,
			.user = &s,
		};
		struct abisa_stream st = {.broadcast_id = bid, .num_bis = 1, .base_bis_count = 1};
		uint8_t ad[ABISA_MAX_AD_SIZE];
		size_t len;

		harness_test = x->name;
		CHECK_EQ(abisa_verifier_init(&v, &cfg), 0);
		abisa_verifier_start(&v, &st, 0);
		/* The stored payload: the newest accepted (Timestamp, Counter). */
		len = stamped_ad(&sc, bid, x->stored_timestamp, x->stored_counter, 0, ad,
				 sizeof(ad));
		CHECK(len != 0);
		abisa_rx_pa(&v, ad, len, 1000);
		CHECK_EQ(abisa_verifier_counts(&v)->payloads, 1);
		CHECK_EQ(s.replay_alerts, 0);
		/* The payload under test, with another lag so that its octets aren't the same. */
		len = stamped_ad(&sc, bid, x->timestamp, x->counter, ABISA_LAG_PRESENT | 1, ad,
				 sizeof(ad));
		CHECK(len != 0);
		abisa_rx_pa(&v, ad, len, 101000);
		const struct abisa_counts *n = abisa_verifier_counts(&v);

		if (strcmp(x->expect, "accept") == 0) {
			CHECK_EQ(n->payloads, 2);
			CHECK_EQ(n->repeats, 0);
			CHECK_EQ(s.replay_alerts, 0);
			/* The running payload number moves on by `advance`: advance - 1 unseen. */
			CHECK_EQ(s.jumps, x->advance > 1 ? 1 : 0);
			if (x->advance > 1) {
				CHECK_EQ(s.jump, x->advance - 1);
			}
		} else if (strcmp(x->expect, "duplicate") == 0) {
			/* A duplicate air copy: no replay, no new payload, nothing to verify. */
			CHECK_EQ(x->advance, 0);
			CHECK_EQ(n->payloads, 1);
			CHECK_EQ(n->repeats, 1);
			CHECK_EQ(s.replay_alerts, 0);
			CHECK_EQ(s.jumps, 0);
		} else {
			CHECK(strcmp(x->expect, "replay") == 0);
			CHECK_EQ(x->advance, 0);
			CHECK_EQ(n->payloads, 1);
			CHECK_EQ(n->repeats, 0);
			CHECK_EQ(s.replay_alerts, 1);
			CHECK_EQ(n->alerts[ABISA_ALERT_REPLAY], 1);
		}
		CHECK_EQ(s.other_alerts, 0);
		abisa_verifier_stop(&v, 200000);
	}
	harness_test = "test_v2_replay";
	abisa_openssl_deinit(&so);
}
#endif

/* The builder's Timestamp and Counter stamps against the model's sequences. */
static void test_v2_stamps(void)
{
	for (unsigned int i = 0; i < XV2_STAMP_COUNT; i++) {
		const struct xv2_stamp *x = &xv2_stamp_vectors[i];
		static const uint8_t sdu[40];
		struct abisa_buf buf = {sdu, sizeof(sdu)};
		struct abisa_builder b;
		struct abisa_builder_cfg cfg = {.version = ABISA_VERSION_2,
						.broadcast_id = 1,
						.num_bis = 1,
						.hashes_per_bis = 1};
		uint32_t f = 0;

		harness_test = x->name;
		CHECK_EQ(abisa_builder_init(&b, &cfg, &c, x->start_counter), 0);
		for (unsigned int k = 0; k < x->num_steps; k++) {
			const struct xv2_stamp_step *step = &x->steps[k];
			struct abisa_unsigned u;

			abisa_builder_set_clock(&b, step->clock);
			for (unsigned int j = 0; j < 10; j++) {
				(void)abisa_builder_push(&b, f++, &buf);
			}
			if (abisa_builder_take(&b, &u) != 0 || u.timestamp != step->timestamp ||
			    (uint8_t)u.counter != step->counter) {
				fprintf(stderr, "  stamp %s step %u: expected ts %lu ctr %u\n",
					x->name, k, (unsigned long)step->timestamp,
					(unsigned int)step->counter);
				harness_failures++;
				break;
			}
		}
	}
	harness_test = "test_v2_stamps";
}

int main(void)
{
	if (abisa_openssl_init(&o, &c, NULL) != 0) {
		return 1;
	}
	RUN(test_cmac);
	RUN(test_ed25519);
	RUN(test_v2_sha256);
	RUN(test_v2_hashes);
	RUN(test_v2_guards);
	RUN(test_v2_stamps);
#if ABISA_COMPANY_ID == 0xFFFFu
	RUN(test_payloads);
	RUN(test_bad_ads);
	RUN(test_pa);
	RUN(test_v2_payloads);
	RUN(test_v2_bad_ads);
	RUN(test_v2_pa);
	RUN(test_v2_replay);
#else
	fprintf(stderr, "NOTE: skipping 0xFFFF AD/PA reference vectors (ABISA_COMPANY_ID=0x%04x)\n",
		(unsigned int)ABISA_COMPANY_ID);
#endif
	abisa_openssl_deinit(&o);
	return harness_done();
}
