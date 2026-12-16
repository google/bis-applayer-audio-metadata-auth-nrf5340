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
 * Host tests for abisa_rxlog_hashes() (A PAYH lines for "abisa log hashes on") and
 * abisa_rxlog_event() formatting.
 */
#include <stdio.h>
#include <string.h>

#include "harness.h"
#include "abisa/abisa_builder.h"
#include "abisa/abisa_rxlog.h"
#include "abisa/abisa_verifier.h"
#include "abisa_crypto_openssl.h"

/* The ABISA test key pair, for interoperability in test builds. */
static const char seed[] = "BMR hash PA test key, NOT SECRET";
static uint8_t pub[1][ABISA_KEY_LEN];
static struct abisa_openssl ossl;
static struct abisa_crypto crypto;

#define SDU_LEN 40u
#define BID 0x5A5A5Au

struct capture {
	struct abisa_verifier *ver;
	int payloads;
	char pay[ABISA_RXLOG_MAX];
	char payh[8][ABISA_RXLOG_MAX];
	int npayh;
};

static void make_frame(uint32_t ord, uint8_t out[SDU_LEN])
{
	for (unsigned int i = 0; i < SDU_LEN; i++) {
		out[i] = (uint8_t)((ord * 131u + i * 17u + 0x5au) & 0xffu);
	}
}

static void on_ev(void *user, const struct abisa_event *ev)
{
	struct capture *cap = user;

	if (ev->type != ABISA_EV_PAYLOAD) {
		return;
	}
	cap->payloads++;
	abisa_rxlog_event(cap->pay, sizeof(cap->pay), ev, abisa_verifier_counts(cap->ver));
	cap->npayh = 0;
	for (int idx = 0; cap->npayh < 8;) {
		int n = abisa_rxlog_hashes(cap->payh[cap->npayh], sizeof(cap->payh[cap->npayh]),
					  cap->ver, ev, idx);

		if (n <= 0) {
			break;
		}
		cap->npayh++;
		idx += n;
	}
}

static void feed_payload(struct abisa_builder *b, struct abisa_verifier *v, uint32_t *ord,
			 uint16_t *seq, int64_t *now_us, uint8_t n_win, int alter_win,
			 int lose_win, uint8_t pa_out[ABISA_MAX_AD_SIZE], size_t *pa_len)
{
	uint8_t sdu[SDU_LEN];
	struct abisa_unsigned u;
	int total = (int)n_win * (int)ABISA_FRAMES_PER_WINDOW;

	for (int f = 0; f < total; f++) {
		int w = f / (int)ABISA_FRAMES_PER_WINDOW;
		bool in_mid = (f % (int)ABISA_FRAMES_PER_WINDOW) == 2;
		uint32_t cur_ord = (*ord)++;
		struct abisa_buf buf = {.p = sdu, .len = SDU_LEN};
		int r;

		make_frame(cur_ord, sdu);
		r = abisa_builder_push(b, cur_ord, &buf);
		CHECK_EQ(r, f + 1 == total ? 1 : 0);
		if (w == alter_win && in_mid) {
			sdu[0] ^= 0xffu;
		}
		if (w == lose_win && in_mid) {
			abisa_rx_sdu(v, 0, (*seq)++, true, (uint32_t)(*now_us), ABISA_SDU_LOST,
				    NULL, 0, *now_us);
		} else {
			abisa_rx_sdu(v, 0, (*seq)++, true, (uint32_t)(*now_us), ABISA_SDU_VALID,
				    sdu, SDU_LEN, *now_us);
		}
		*now_us += 10000;
	}
	CHECK_EQ(abisa_builder_take(b, &u), 0);
	*pa_len = abisa_builder_finalize(b, &u, BID, (uint32_t)(*now_us / 1000000),
					ABISA_LAG_PRESENT | 0u, pa_out, ABISA_MAX_AD_SIZE);
	CHECK(*pa_len > 0);
	abisa_rx_pa(v, pa_out, *pa_len, *now_us);
}

static void fmt_ad_hashes(const uint8_t *ad, int start, int count, char *out, size_t size)
{
	size_t pos = 0;

	for (int i = 0; i < count; i++) {
		const uint8_t *h = &ad[ABISA_OFF_HASHES + (size_t)(start + i) * ABISA_HASH_LEN];

		if (i > 0) {
			out[pos++] = ',';
		}
		pos += (size_t)snprintf(&out[pos], size - pos, "%02x%02x%02x%02x", h[0], h[1], h[2],
					h[3]);
	}
	out[pos] = '\0';
}

static void test_clean_alter_and_loss(void)
{
	static struct abisa_verifier ver;
	struct abisa_builder bld;
	struct abisa_builder_cfg bcfg = {.broadcast_id = BID, .num_bis = 1, .hashes_per_bis = 4};
	struct capture cap;
	struct abisa_verifier_cfg vcfg = {
		.crypto = &crypto,
		.keys = pub,
		.num_keys = 1,
		.on_event = on_ev,
		.user = &cap,
	};
	struct abisa_stream st = {
		.broadcast_id = BID,
		.num_bis = 1,
		.base_bis_count = 1,
		.sdu_interval_us = 10000,
		.pa_interval_us = 100000,
	};
	uint8_t pa0[ABISA_MAX_AD_SIZE], pa1[ABISA_MAX_AD_SIZE], pa2[ABISA_MAX_AD_SIZE],
		pa3[ABISA_MAX_AD_SIZE];
	size_t len0 = 0, len1 = 0, len2 = 0, len3 = 0;
	char exp_pa[64], exp_line[ABISA_RXLOG_MAX];
	uint32_t ord = 0;
	uint16_t seq = 0;
	int64_t now = 100000;

	memset(&cap, 0, sizeof(cap));
	cap.ver = &ver;
	CHECK_EQ(abisa_builder_init(&bld, &bcfg, &crypto, 0), 0);
	CHECK_EQ(abisa_verifier_init(&ver, &vcfg), 0);
	abisa_verifier_start(&ver, &st, now);

	/* Payload 0 (clean) + Payload 1 (finalizes Payload 0 cleanly). */
	feed_payload(&bld, &ver, &ord, &seq, &now, 4, -1, -1, pa0, &len0);
	feed_payload(&bld, &ver, &ord, &seq, &now, 4, 1, -1, pa1, &len1);
	CHECK_EQ(cap.payloads, 1);
	CHECK_EQ(cap.npayh, 1);
	fmt_ad_hashes(pa0, 0, 4, exp_pa, sizeof(exp_pa));
	snprintf(exp_line, sizeof(exp_line), "c=0 pa=%s rx=%s", exp_pa, exp_pa);
	CHECK_EQ(strcmp(cap.payh[0], exp_line), 0);

	/* Payload 2 (loss in window 2) finalizes Payload 1 (altered in window 1). */
	feed_payload(&bld, &ver, &ord, &seq, &now, 4, -1, 2, pa2, &len2);
	CHECK_EQ(cap.payloads, 2);
	CHECK_EQ(cap.npayh, 1);
	fmt_ad_hashes(pa1, 0, 4, exp_pa, sizeof(exp_pa));
	CHECK(strstr(cap.pay, "res=OXOO") != NULL);
	CHECK(strstr(cap.payh[0], exp_pa) != NULL);
	/* In c=1, pa= and rx= differ only in window 1, and none is "--------". */
	CHECK(strstr(cap.payh[0], "--------") == NULL);
	snprintf(exp_line, sizeof(exp_line), "c=1 pa=%s rx=%s", exp_pa, exp_pa);
	CHECK(strcmp(cap.payh[0], exp_line) != 0);

	/* Payload 3 (clean) finalizes Payload 2 (loss in window 2 -> "--------"). */
	feed_payload(&bld, &ver, &ord, &seq, &now, 4, -1, -1, pa3, &len3);
	CHECK_EQ(cap.payloads, 3);
	CHECK_EQ(cap.npayh, 1);
	CHECK(strstr(cap.pay, "res=OOLO") != NULL);
	CHECK(strstr(cap.payh[0], "--------") != NULL);
}

static void test_multiline_chunking(void)
{
	static struct abisa_verifier ver;
	struct abisa_builder bld;
	struct abisa_builder_cfg bcfg = {.broadcast_id = BID, .num_bis = 1, .hashes_per_bis = 8};
	struct capture cap;
	struct abisa_verifier_cfg vcfg = {
		.crypto = &crypto,
		.keys = pub,
		.num_keys = 1,
		.on_event = on_ev,
		.user = &cap,
	};
	struct abisa_stream st = {
		.broadcast_id = BID,
		.num_bis = 1,
		.base_bis_count = 1,
		.sdu_interval_us = 10000,
		.pa_interval_us = 100000,
	};
	uint8_t pa0[ABISA_MAX_AD_SIZE], pa1[ABISA_MAX_AD_SIZE];
	size_t len0 = 0, len1 = 0;
	char exp0[64], exp1[64], line0[ABISA_RXLOG_MAX], line1[ABISA_RXLOG_MAX];
	uint32_t ord = 0;
	uint16_t seq = 0;
	int64_t now = 100000;

	memset(&cap, 0, sizeof(cap));
	cap.ver = &ver;
	CHECK_EQ(abisa_builder_init(&bld, &bcfg, &crypto, 0), 0);
	CHECK_EQ(abisa_verifier_init(&ver, &vcfg), 0);
	abisa_verifier_start(&ver, &st, now);

	feed_payload(&bld, &ver, &ord, &seq, &now, 8, -1, -1, pa0, &len0);
	feed_payload(&bld, &ver, &ord, &seq, &now, 8, -1, -1, pa1, &len1);
	CHECK_EQ(cap.payloads, 1);
	CHECK_EQ(cap.npayh, 2);
	fmt_ad_hashes(pa0, 0, 6, exp0, sizeof(exp0));
	fmt_ad_hashes(pa0, 6, 2, exp1, sizeof(exp1));
	snprintf(line0, sizeof(line0), "c=0 i=0 pa=%s rx=%s", exp0, exp0);
	snprintf(line1, sizeof(line1), "c=0 i=6 pa=%s rx=%s", exp1, exp1);
	CHECK_EQ(strcmp(cap.payh[0], line0), 0);
	CHECK_EQ(strcmp(cap.payh[1], line1), 0);
	CHECK(strlen(cap.payh[0]) + 24u < ABISA_RXLOG_MAX);
}

static void test_info_crypto_error_format(void)
{
	struct abisa_event ev = {
		.type = ABISA_EV_INFO,
		.info = ABISA_INFO_CRYPTO_ERROR,
		.value = -2,
	};
	struct abisa_counts c = {0};
	char line[ABISA_RXLOG_MAX];
	const char *tag = abisa_rxlog_event(line, sizeof(line), &ev, &c);

	CHECK_EQ(strcmp(tag, "INF"), 0);
	CHECK_EQ(strcmp(line, "kind=crypto_err v=-2"), 0);
}

int main(void)
{
	if (abisa_openssl_init(&ossl, &crypto, (const uint8_t *)seed) != 0 ||
	    abisa_openssl_public_key((const uint8_t *)seed, pub[0]) != 0) {
		return 1;
	}
	RUN(test_clean_alter_and_loss);
	RUN(test_multiline_chunking);
	RUN(test_info_crypto_error_format);
	abisa_openssl_deinit(&ossl);
	return harness_done();
}
