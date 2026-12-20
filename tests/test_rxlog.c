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
	int total = (int)n_win * (int)ABISA_V1_FRAMES_PER_WINDOW;

	for (int f = 0; f < total; f++) {
		int w = f / (int)ABISA_V1_FRAMES_PER_WINDOW;
		bool in_mid = (f % (int)ABISA_V1_FRAMES_PER_WINDOW) == 2;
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
		const uint8_t *h = &ad[ABISA_OFF_HASHES + (size_t)(start + i) * ABISA_V1_HASH_LEN];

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
	struct abisa_builder_cfg bcfg = {
		.version = ABISA_VERSION_1, .broadcast_id = BID, .num_bis = 1, .hashes_per_bis = 4};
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
	struct abisa_builder_cfg bcfg = {
		.version = ABISA_VERSION_1, .broadcast_id = BID, .num_bis = 1, .hashes_per_bis = 8};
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

/* Version 2 lines: the PAY suffix, 16-digit hashes 4 to a line, the ALR suffix, the credit. */
static void test_version2_lines(void)
{
	static const uint8_t pa[5 * ABISA_V2_HASH_LEN] = {
		0x01, 0x15, 0xe0, 0x3a, 0x70, 0xd8, 0x53, 0x17, 0xbb, 0x49, 0x29, 0xf3, 0xee, 0xd7,
		0x85, 0x5f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x30, 0x31, 0x32, 0x33,
		0x34, 0x35, 0x36, 0x37, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
	};
	static const uint8_t rx[5 * ABISA_V2_HASH_LEN] = {
		0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5,
		0xb6, 0xb7, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xd0, 0xd1, 0xd2, 0xd3,
		0xd4, 0xd5, 0xd6, 0xd7, 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
	};
	struct abisa_counts c = {.hashes_ok = 12, .hashes_tamper = 1, .hashes_cant = 3,
				 .payloads = 9, .repeats = 8, .first_ok_us = 1234000,
				 .credit = 7, .credit_min = 2, .credit_out = 4};
	struct abisa_event ev = {.type = ABISA_EV_PAYLOAD, .version = ABISA_VERSION_2,
				 .counter = 255, .timestamp = 1000, .lag_field = 0x8003,
				 .num_bis = 1, .hashes_per_bis = 2, .placed = true,
				 .start_slot = 16777416, .credit = 7, .pa_hashes = pa,
				 .rx_hashes = rx, .rx_mask = 0x2};
	char line[ABISA_RXLOG_MAX];

	ev.results[0] = ABISA_H_OK;
	ev.results[1] = ABISA_H_TAMPER;
	CHECK(strcmp(abisa_rxlog_event(line, sizeof(line), &ev, &c), "PAY") == 0);
	CHECK(strcmp(line, "c=255 ts=1000 lag=8003 s0=16777416 d=0 res=OX ok=12 tam=1 cv=3 "
			   "v=2 cr=7") == 0);
	/* 2 hashes on a line: a verified one shows the PA hash, a tampered one what was hashed. */
	CHECK_EQ(abisa_rxlog_hashes(line, sizeof(line), NULL, &ev, 0), 2);
	CHECK(strcmp(line, "c=255 pa=0115e03a70d85317,bb4929f3eed7855f "
			   "rx=0115e03a70d85317,b0b1b2b3b4b5b6b7") == 0);
	CHECK_EQ(abisa_rxlog_hashes(line, sizeof(line), NULL, &ev, 2), 0);

	/* 5 hashes: 4 to a line with i=, dashes where nothing was hashed. */
	ev.hashes_per_bis = 5;
	ev.results[1] = ABISA_H_LOSS;
	ev.results[2] = ABISA_H_TAMPER;
	ev.results[3] = ABISA_H_NOFRAMES;
	ev.results[4] = ABISA_H_OK;
	ev.rx_mask = 0x4;
	ev.credit = 0;
	(void)abisa_rxlog_event(line, sizeof(line), &ev, &c);
	CHECK(strcmp(line, "c=255 ts=1000 lag=8003 s0=16777416 d=0 res=OLXNO ok=12 tam=1 cv=3 "
			   "v=2 cr=0") == 0);
	CHECK_EQ(abisa_rxlog_hashes(line, sizeof(line), NULL, &ev, 0), 4);
	CHECK(strcmp(line, "c=255 i=0 pa=0115e03a70d85317,bb4929f3eed7855f,2021222324252627,"
			   "3031323334353637 rx=0115e03a70d85317,----------------,"
			   "c0c1c2c3c4c5c6c7,----------------") == 0);
	CHECK(strlen(line) < ABISA_RXLOG_MAX);
	CHECK_EQ(abisa_rxlog_hashes(line, sizeof(line), NULL, &ev, 4), 1);
	CHECK(strcmp(line, "c=255 i=4 pa=4041424344454647 rx=4041424344454647") == 0);
	CHECK_EQ(abisa_rxlog_hashes(line, sizeof(line), NULL, &ev, 5), 0);

	/* The longest version 2 PAY line still fits. */
	ev.hashes_per_bis = ABISA_V2_MAX_HASHES;
	ev.timestamp = UINT32_MAX;
	ev.lag_field = 0xffff;
	ev.start_slot = INT64_MAX;
	ev.shift = INT16_MIN;
	ev.credit = 10;
	c.hashes_ok = c.hashes_tamper = c.hashes_cant = UINT32_MAX;
	(void)abisa_rxlog_event(line, sizeof(line), &ev, &c);
	CHECK(strlen(line) < ABISA_RXLOG_MAX - 1u);
	CHECK(strstr(line, " v=2 cr=10") != NULL);
	CHECK(strcmp(line + strlen(line) - 10, " v=2 cr=10") == 0);

	/* A version 1 payload line has no suffix. */
	ev.version = ABISA_VERSION_1;
	ev.hashes_per_bis = 2;
	(void)abisa_rxlog_event(line, sizeof(line), &ev, &c);
	CHECK(strstr(line, " v=") == NULL && strstr(line, " cr=") == NULL);

	/* Alerts: the suffix only when the payload's version is 2. */
	ev = (struct abisa_event){.type = ABISA_EV_ALERT, .version = ABISA_VERSION_2,
				  .alert = ABISA_ALERT_MISSING_FRAMES, .counter = 3,
				  .window = 1, .frames = 20};
	CHECK(strcmp(abisa_rxlog_event(line, sizeof(line), &ev, &c), "ALR") == 0);
	CHECK(strcmp(line, "kind=missing_frames c=3 w=1 n=20 v=2") == 0);
	ev.version = ABISA_VERSION_1;
	(void)abisa_rxlog_event(line, sizeof(line), &ev, &c);
	CHECK(strcmp(line, "kind=missing_frames c=3 w=1 n=20") == 0);
	ev = (struct abisa_event){.type = ABISA_EV_ALERT, .alert = ABISA_ALERT_MALFORMED,
				  .frames = 7};
	(void)abisa_rxlog_event(line, sizeof(line), &ev, &c);
	CHECK(strcmp(line, "kind=malformed c=0 w=0 n=7") == 0);

	/* The credit and a version switch are INF lines. */
	ev = (struct abisa_event){.type = ABISA_EV_INFO, .info = ABISA_INFO_CREDIT, .value = 3};
	CHECK(strcmp(abisa_rxlog_event(line, sizeof(line), &ev, &c), "INF") == 0);
	CHECK(strcmp(line, "kind=credit v=3") == 0);
	ev.info = ABISA_INFO_VERSION;
	ev.value = 2;
	(void)abisa_rxlog_event(line, sizeof(line), &ev, &c);
	CHECK(strcmp(line, "kind=version v=2") == 0);

	/* STAT ends with the credit, its lowest and the times it ran out. */
	char stat[ABISA_RXLOG_STAT_MAX];

	c.hashes_ok = 12;
	c.hashes_tamper = 1;
	c.hashes_cant = 3;
	abisa_rxlog_stat(stat, sizeof(stat), &c);
	CHECK(strcmp(stat,
		     "ok=12 tam=1 cv=3 loss=0 slip=0 gap=0 nof=0 amb=0 unr=0 unp=0 alr=0 "
		     "slips=0 gaps=0 pay=9 rep=8 first_ok_ms=1234 cr=7 crmin=2 crout=4") == 0);
	/* With every counter at its largest the line still fits, credit fields and all. */
	memset(&c, 0xff, sizeof(c));
	c.first_ok_us = INT64_MAX;
	abisa_rxlog_stat(stat, sizeof(stat), &c);
	const char *tail = " first_ok_ms=9223372036854775 cr=255 crmin=255 crout=4294967295";
	size_t len = strlen(stat);

	CHECK(len < ABISA_RXLOG_STAT_MAX - 1u);
	CHECK(len > strlen(tail) && strcmp(stat + len - strlen(tail), tail) == 0);
}

/* A version 2 payload through the verifier: its PAY and PAYH lines. */
static void test_version2_stream(void)
{
	static struct abisa_verifier v;
	struct abisa_builder b;
	struct abisa_builder_cfg bcfg = {.version = ABISA_VERSION_2, .broadcast_id = BID,
					 .num_bis = 1, .hashes_per_bis = 2};
	struct capture cap = {.ver = &v};
	struct abisa_verifier_cfg vcfg = {.crypto = &crypto, .keys = (const uint8_t(*)[32])pub,
					  .num_keys = 1, .on_event = on_ev, .user = &cap};
	struct abisa_stream st = {.broadcast_id = BID, .num_bis = 1, .base_bis_count = 1,
				  .sdu_interval_us = 10000, .pa_interval_us = 100000};
	uint8_t ad[ABISA_MAX_AD_SIZE], sdu[SDU_LEN];
	char hex[2 * ABISA_V2_HASH_LEN + 1], want[ABISA_RXLOG_MAX];
	int64_t now = 2000000;
	size_t ad_len = 0;
	uint16_t seq = 0;

	CHECK_EQ(abisa_builder_init(&b, &bcfg, &crypto, 254), 0);
	abisa_builder_set_clock(&b, 77);
	CHECK_EQ(abisa_verifier_init(&v, &vcfg), 0);
	abisa_verifier_start(&v, &st, now);
	for (uint32_t ord = 0; ord < 80u; ord++) {
		struct abisa_buf buf = {.p = sdu, .len = SDU_LEN};
		struct abisa_unsigned u;

		make_frame(ord, sdu);
		if (abisa_builder_push(&b, ord, &buf) == 1) {
			CHECK_EQ(abisa_builder_take(&b, &u), 0);
			ad_len = abisa_builder_finalize(&b, &u, BID, 0, ABISA_LAG_PRESENT, ad,
							sizeof(ad));
			CHECK_EQ(ad_len, 98);
		}
		abisa_rx_sdu(&v, 0, seq++, true, (uint32_t)now, ABISA_SDU_VALID, sdu, SDU_LEN,
			     now);
		if (ord % 20u == 19u) {
			abisa_rx_pa(&v, ad, ad_len, now + 2000);
		}
		now += 10000;
		abisa_rx_tick(&v, now - 1000);
	}
	/* Counters 254, 255, 0 (and 1, which may still wait for frames). */
	CHECK(cap.payloads >= 3);
	CHECK(strstr(cap.pay, " res=OO ") != NULL);
	CHECK(strstr(cap.pay, " v=2 cr=10") != NULL);
	CHECK_EQ(cap.npayh, 1);
	for (int i = 0; i < 2; i++) {
		for (unsigned int k = 0; k < ABISA_V2_HASH_LEN; k++) {
			snprintf(&hex[2u * k], 3, "%02x",
				 ad[ABISA_OFF_HASHES + (size_t)i * ABISA_V2_HASH_LEN + k]);
		}
		CHECK(strstr(cap.payh[0], hex) != NULL);
	}
	/* Verified: the hashes of the received frames are those of the PA. */
	snprintf(want, sizeof(want), "c=%u pa=", (unsigned int)ad[ABISA_OFF_COUNTER]);
	if (cap.payloads == 4) {
		const char *pa_s = strstr(cap.payh[0], " pa=");
		const char *rx_s = strstr(cap.payh[0], " rx=");

		CHECK(strncmp(cap.payh[0], want, strlen(want)) == 0);
		CHECK(pa_s != NULL && rx_s != NULL && rx_s - pa_s == 4 + 33 &&
		      strncmp(pa_s + 4, rx_s + 4, 33) == 0);
	}
	abisa_verifier_stop(&v, now);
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
	RUN(test_version2_lines);
	RUN(test_version2_stream);
	abisa_openssl_deinit(&ossl);
	return harness_done();
}
