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
#include "abisa/abisa_crypto.h"
#include "abisa/abisa_wire.h"
#include "abisa_crypto_openssl.h"
#include "vectors/abisa_v1_vectors.h"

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
		uint8_t hashes[ABISA_MAX_HASHES * ABISA_HASH_LEN];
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

int main(void)
{
	if (abisa_openssl_init(&o, &c, NULL) != 0) {
		return 1;
	}
	RUN(test_cmac);
	RUN(test_ed25519);
#if ABISA_COMPANY_ID == 0xFFFFu
	RUN(test_payloads);
	RUN(test_bad_ads);
	RUN(test_pa);
#else
	fprintf(stderr, "NOTE: skipping 0xFFFF AD/PA reference vectors (ABISA_COMPANY_ID=0x%04x)\n",
		(unsigned int)ABISA_COMPANY_ID);
#endif
	abisa_openssl_deinit(&o);
	return harness_done();
}
