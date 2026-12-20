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
 * The PA watch (logic/src/abisa_pawatch.c) on PA data laid out as our
 * broadcaster sends it: the BASE of one BIS of LC3 16_2_1, then an ABISA payload
 * (B = 1, N = 4) or the placeholder.
 */
#include <stdbool.h>
#include <string.h>

#include "harness.h"
#include "abisa/abisa_pawatch.h"
#include "abisa/abisa_types.h"

#define BASE_LEN    38u
#define PAY_LEN     98u
#define PA_LEN      (BASE_LEN + PAY_LEN)
#define OFF_CODING  9u  /* Coding_Format */
#define OFF_ALLOC3  26u /* the top octet of Audio_Channel_Allocation */
#define OFF_HASH0   (BASE_LEN + 18u)
#define OFF_PAY_LEN BASE_LEN

static const uint8_t base_ad[BASE_LEN] = {
	0x25, 0x16, 0x51, 0x18, 0x40, 0x9c, 0x00, 0x01, 0x01, 0x06, 0x00, 0x00, 0x00,
	0x00, 0x10, 0x02, 0x01, 0x03, 0x02, 0x02, 0x01, 0x05, 0x03, 0x00, 0x00, 0x00,
	0x00, 0x03, 0x04, 0x28, 0x00, 0x04, 0x03, 0x02, 0x01, 0x00, 0x01, 0x00,
};

static struct abisa_pawatch w;
static struct abisa_paw_finding f[4];

/* BASE, then a payload with this counter (or the placeholder for counter < 0). */
static void make_pa(uint8_t *pa, int counter)
{
	uint8_t *ad = &pa[BASE_LEN];

	memcpy(pa, base_ad, BASE_LEN);
	memset(ad, 0, PAY_LEN);
	ad[0] = PAY_LEN - 1u;
	ad[1] = 0xff;
	if (counter < 0) {
		ad[2] = 0xff;
		ad[3] = 0xff;
		return;
	}
	abisa_put_le16(&ad[2], ABISA_COMPANY_ID);
	ad[4] = 1;    /* version */
	ad[5] = 0xd2; /* Broadcast ID */
	ad[6] = 0xd2;
	ad[7] = 0xa9;
	ad[8] = 0x10; /* timestamp */
	ad[9] = 0x20;
	ad[12] = (uint8_t)counter;
	ad[13] = (uint8_t)(counter >> 8);
	ad[14] = 3;
	ad[15] = 0x80; /* lag */
	ad[16] = 1;    /* B */
	ad[17] = 4;    /* N */
	for (unsigned int i = 18; i < PAY_LEN; i++) {
		ad[i] = (uint8_t)(i * 37u + (unsigned int)counter);
	}
}

static size_t feed(const uint8_t *pa, size_t len)
{
	return abisa_paw_report(&w, pa, len, f, sizeof(f) / sizeof(f[0]));
}

/* A fresh watch with its BASE reference learned from 2 clean reports. */
static void learned(uint8_t *pa, int counter)
{
	abisa_paw_init(&w);
	make_pa(pa, counter);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	CHECK(w.base_ref.valid);
}

static void test_base_flip(void)
{
	uint8_t pa[PA_LEN];

	learned(pa, 5);
	pa[OFF_CODING] = 0x16;
	CHECK_EQ(feed(pa, PA_LEN), 1);
	CHECK_EQ(f[0].kind, ABISA_PAW_BASE);
	CHECK_EQ(f[0].n, 1);
	CHECK_EQ(f[0].n_diffs, 1);
	CHECK_EQ(f[0].d[0].off, OFF_CODING);
	CHECK_EQ(f[0].d[0].was, 0x06);
	CHECK_EQ(f[0].d[0].now, 0x16);
	CHECK_EQ(f[0].counter, 5);
	CHECK_EQ(w.st.up[4], 1);
	CHECK_EQ(w.st.kind[ABISA_PAW_BASE], 1);

	/* The next clean copy: nothing, and the payload copies still match. */
	pa[OFF_CODING] = 0x06;
	CHECK_EQ(feed(pa, PA_LEN), 0);

	pa[OFF_ALLOC3] = 0x10;
	CHECK_EQ(feed(pa, PA_LEN), 1);
	CHECK_EQ(f[0].n, 2);
	CHECK_EQ(f[0].d[0].off, OFF_ALLOC3);
	CHECK_EQ(f[0].d[0].was, 0x00);
	CHECK_EQ(f[0].d[0].now, 0x10);
	CHECK_EQ(w.st.up[4], 2);
	CHECK_EQ(w.st.reports, 5);
}

static void test_first_report_changed(void)
{
	uint8_t pa[PA_LEN], bad[PA_LEN];

	abisa_paw_init(&w);
	make_pa(pa, 1);
	memcpy(bad, pa, PA_LEN);
	bad[OFF_CODING] = 0x16;
	/* A changed first report never becomes the reference. */
	CHECK_EQ(feed(bad, PA_LEN), 0);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	CHECK_EQ(feed(bad, PA_LEN), 1);
	CHECK_EQ(f[0].kind, ABISA_PAW_BASE);
	CHECK_EQ(feed(pa, PA_LEN), 0);
}

static void test_new_reference(void)
{
	uint8_t pa[PA_LEN];

	learned(pa, 7);
	pa[4] = 0x50; /* another presentation delay */
	CHECK_EQ(feed(pa, PA_LEN), 1);
	CHECK_EQ(feed(pa, PA_LEN), 1);
	CHECK_EQ(feed(pa, PA_LEN), 2);
	CHECK_EQ(f[0].kind, ABISA_PAW_BASE);
	CHECK_EQ(f[1].kind, ABISA_PAW_NEWREF);
	CHECK_EQ(f[1].n, 3); /* not counted itself */
	CHECK_EQ(feed(pa, PA_LEN), 0);
	CHECK_EQ(w.st.kind[ABISA_PAW_NEWREF], 1);
	CHECK_EQ(w.st.kind[ABISA_PAW_BASE], 3);
}

static void test_payload_copies(void)
{
	uint8_t pa[PA_LEN];

	learned(pa, 5);
	CHECK_EQ(feed(pa, PA_LEN), 0); /* the first copy kept */
	pa[OFF_HASH0 + 3] ^= 0x10;
	CHECK_EQ(feed(pa, PA_LEN), 1);
	CHECK_EQ(f[0].kind, ABISA_PAW_MSD);
	CHECK_EQ(f[0].n_diffs, 1);
	CHECK_EQ(f[0].d[0].off, OFF_HASH0 + 3);
	CHECK_EQ(f[0].d[0].now, f[0].d[0].was ^ 0x10);
	CHECK_EQ(w.st.up[4] + w.st.down[4], 0); /* unattributed */

	/* The clean copy again is compared with the clean one kept. */
	pa[OFF_HASH0 + 3] ^= 0x10;
	CHECK_EQ(feed(pa, PA_LEN), 0);

	/* The next payload is new, not a change. */
	make_pa(pa, 6);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	CHECK_EQ(feed(pa, PA_LEN), 0);
}

static void test_payload_unparsable(void)
{
	uint8_t pa[PA_LEN];

	learned(pa, 9);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	pa[OFF_PAY_LEN] |= 0x10; /* the AD now runs past the end */
	CHECK_EQ(feed(pa, PA_LEN), 1);
	CHECK_EQ(f[0].kind, ABISA_PAW_MSD);
	CHECK_EQ(f[0].d[0].off, OFF_PAY_LEN);
	CHECK_EQ(f[0].d[0].was, 0x61);
	CHECK_EQ(f[0].d[0].now, 0x71);
	CHECK_EQ(f[0].counter, -1);
}

static void test_placeholder(void)
{
	uint8_t pa[PA_LEN];

	learned(pa, -1);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	pa[PA_LEN - 1u] = 0x10;
	pa[BASE_LEN + 4u] = 0x20;
	CHECK_EQ(feed(pa, PA_LEN), 1);
	CHECK_EQ(f[0].kind, ABISA_PAW_PH);
	CHECK_EQ(f[0].n_diffs, 2);
	CHECK_EQ(f[0].d[0].off, BASE_LEN + 4u);
	CHECK_EQ(f[0].d[0].was, 0);
	CHECK_EQ(f[0].d[0].now, 0x20);
	CHECK_EQ(f[0].d[1].off, PA_LEN - 1u);
	CHECK_EQ(w.st.up[4], 1);
	CHECK_EQ(w.st.up[5], 1);

	/* Hashing on again: the first payload is new. */
	make_pa(pa, 1);
	CHECK_EQ(feed(pa, PA_LEN), 0);
}

static void test_base_only_then_payload(void)
{
	uint8_t pa[PA_LEN];

	abisa_paw_init(&w);
	make_pa(pa, 1);
	CHECK_EQ(feed(pa, BASE_LEN), 0); /* the BASE alone, before the first payload */
	CHECK_EQ(feed(pa, BASE_LEN), 0);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	CHECK_EQ(w.n, 0);
}

static void test_short(void)
{
	uint8_t pa[PA_LEN];

	learned(pa, 2);
	CHECK_EQ(feed(pa, BASE_LEN - 1u), 1);
	CHECK_EQ(f[0].kind, ABISA_PAW_SHORT);
	CHECK_EQ(feed(pa, PA_LEN), 0);
}

static void test_many_diffs_and_full_output(void)
{
	uint8_t pa[PA_LEN];
	struct abisa_paw_finding one;

	learned(pa, 3);
	for (unsigned int i = 4; i < BASE_LEN; i++) {
		pa[i] ^= 0x01;
	}
	CHECK_EQ(feed(pa, PA_LEN), 1);
	CHECK_EQ(f[0].n_diffs, BASE_LEN - 4u);

	/* Counted even when nothing can be reported. */
	CHECK_EQ(abisa_paw_report(&w, pa, PA_LEN, &one, 0), 0);
	CHECK_EQ(w.st.kind[ABISA_PAW_BASE], 2);
	CHECK_EQ(w.n, 2);
}

static void test_resync_keeps_counts(void)
{
	uint8_t pa[PA_LEN];

	learned(pa, 4);
	pa[OFF_CODING] = 0x16;
	CHECK_EQ(feed(pa, PA_LEN), 1);
	abisa_paw_resync(&w);
	CHECK(!w.base_ref.valid);
	CHECK_EQ(w.st.kind[ABISA_PAW_BASE], 1);
	CHECK_EQ(feed(pa, PA_LEN), 0); /* learning again */
	abisa_paw_clear_stats(&w);
	CHECK_EQ(w.st.reports, 0);
	CHECK_EQ(w.n, 0);
}

static void test_biginfo(void)
{
	struct abisa_paw_biginfo bi = {
		.num_bis = 1, .nse = 3, .iso_interval = 8, .bn = 1, .pto = 0, .irc = 3,
		.max_pdu = 40, .sdu_interval = 10000, .max_sdu = 40, .phy = 2, .framing = 0,
	};
	struct abisa_paw_biginfo other = bi, ref;
	char line[ABISA_PAW_LINE_MAX];
	uint32_t n = 0;

	abisa_paw_init(&w);
	CHECK_EQ(abisa_paw_biginfo(&w, &bi, &ref, &n), 0);
	CHECK_EQ(abisa_paw_biginfo(&w, &bi, &ref, &n), 0);
	CHECK(w.bi_ref_valid);
	other.nse = 2;
	other.phy = 1;
	uint32_t m = abisa_paw_biginfo(&w, &other, &ref, &n);

	CHECK_EQ(m, (1u << ABISA_PAW_BI_NSE) | (1u << ABISA_PAW_BI_PHY));
	CHECK_EQ(n, 1);
	abisa_paw_format_biginfo(line, sizeof(line), m, &ref, &other, n);
	CHECK(strcmp(line, "kind=bigi n=1 f=nse:3>2,phy:2>1") == 0);
	CHECK_EQ(abisa_paw_biginfo(&w, &bi, &ref, &n), 0);

	/* The BIG changed for good. */
	(void)abisa_paw_biginfo(&w, &other, &ref, &n);
	(void)abisa_paw_biginfo(&w, &other, &ref, &n);
	m = abisa_paw_biginfo(&w, &other, &ref, &n);
	CHECK((m & ABISA_PAW_BI_NEWREF) != 0u);
	CHECK_EQ(abisa_paw_biginfo(&w, &other, &ref, &n), 0);
	CHECK_EQ(w.st.bigi, 4);
	CHECK_EQ(w.st.biginfo, 8);
}

static void test_format(void)
{
	struct abisa_paw_finding g = {
		.kind = ABISA_PAW_BASE, .n = 1, .n_diffs = 1, .len = PA_LEN, .counter = 5,
		.d = {{.off = OFF_CODING, .was = 0x06, .now = 0x16}},
	};
	char line[ABISA_PAW_LINE_MAX];
	struct abisa_paw_stats st;

	abisa_paw_format(line, sizeof(line), &g);
	CHECK(strcmp(line, "kind=base n=1 nd=1 d=9:06>16 c=5 len=136") == 0);

	g.kind = ABISA_PAW_PH;
	g.counter = -1;
	abisa_paw_format(line, sizeof(line), &g);
	CHECK(strcmp(line, "kind=ph n=1 nd=1 d=9:06>16 c=- len=136") == 0);

	g.kind = ABISA_PAW_SHORT;
	g.ref_off = 0;
	g.ref_len = BASE_LEN;
	g.len = 20;
	abisa_paw_format(line, sizeof(line), &g);
	CHECK(strcmp(line, "kind=short n=1 len=20 ref=38") == 0);

	/* The longest finding line fits. */
	g.kind = ABISA_PAW_MSD;
	g.n = 4000000000u;
	g.n_diffs = 65535;
	g.len = 251;
	g.counter = 65535;
	for (unsigned int i = 0; i < ABISA_PAW_DIFFS_MAX; i++) {
		g.d[i].off = 250;
		g.d[i].was = 0xff;
		g.d[i].now = 0xff;
	}
	abisa_paw_format(line, sizeof(line), &g);
	CHECK(strlen(line) < sizeof(line) - 1u);
	CHECK(strstr(line, ",+ c=65535 len=251") != NULL);

	memset(&st, 0, sizeof(st));
	st.reports = 1000;
	st.biginfo = 999;
	st.kind[ABISA_PAW_BASE] = 2;
	st.up[4] = 2;
	abisa_paw_format_stat(line, sizeof(line), &st);
	CHECK(strcmp(line, "kind=stat pa=1000 bi=999 base=2 msd=0 ph=0 short=0 newref=0 bigi=0 "
			   "up=0/0/0/0/2/0/0/0 dn=0/0/0/0/0/0/0/0") == 0);

	/* Small buffers truncate safely. */
	abisa_paw_format_stat(line, 8, &st);
	CHECK_EQ(strlen(line), 7);
}

static void test_payload_counter(void)
{
	uint8_t pa[PA_LEN];

	make_pa(pa, 0x1234);
	CHECK_EQ(abisa_paw_payload_counter(pa, PA_LEN), 0x1234);
	CHECK_EQ(abisa_paw_payload_counter(pa, BASE_LEN), -1); /* the BASE alone */
	make_pa(pa, -1);
	CHECK_EQ(abisa_paw_payload_counter(pa, PA_LEN), -1); /* the placeholder */
	CHECK_EQ(abisa_paw_payload_counter(NULL, 0), -1);
}

/* Make the payload of make_pa() a version 2 one: 8-bit counter, reserved octet, B = 1, N = 2. */
static void to_version2(uint8_t *pa, uint8_t counter)
{
	uint8_t *ad = &pa[BASE_LEN];

	ad[ABISA_OFF_VERSION] = ABISA_VERSION_2;
	ad[ABISA_OFF_COUNTER] = counter;
	ad[ABISA_OFF_V2_RESERVED] = 0;
	ad[ABISA_OFF_NUM_HASH] = 2; /* 2 hashes of 8 octets: the same 98-octet AD */
}

/* Version 2 payloads: the counter has 8 bits, and copies are compared like version 1's. */
static void test_version2_payload(void)
{
	uint8_t pa[PA_LEN];

	CHECK_EQ(ABISA_V2_AD_SIZE(1, 2), PAY_LEN);
	make_pa(pa, 0x1234);
	to_version2(pa, 0xfe);
	CHECK_EQ(abisa_paw_payload_counter(pa, PA_LEN), 0xfe);

	abisa_paw_init(&w);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	CHECK(w.base_ref.valid);
	CHECK_EQ(feed(pa, PA_LEN), 0); /* the first copy kept */
	pa[OFF_HASH0 + 9] ^= 0x04;     /* a bit of the second 8-octet hash flips on air */
	CHECK_EQ(feed(pa, PA_LEN), 1);
	CHECK_EQ(f[0].kind, ABISA_PAW_MSD);
	CHECK_EQ(f[0].n_diffs, 1);
	CHECK_EQ(f[0].d[0].off, OFF_HASH0 + 9);
	CHECK_EQ(f[0].counter, 0xfe);
	pa[OFF_HASH0 + 9] ^= 0x04;
	CHECK_EQ(feed(pa, PA_LEN), 0);

	/* The next payloads, across the wrap of the 8-bit counter: new, not changes. */
	make_pa(pa, 0);
	to_version2(pa, 0xff);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	make_pa(pa, 1);
	to_version2(pa, 0x00);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	CHECK_EQ(abisa_paw_payload_counter(pa, PA_LEN), 0);

	/* The lag restamped in a copy is the payload's own doing, not a change on air. */
	pa[BASE_LEN + ABISA_OFF_LAG] ^= 0x01;
	(void)feed(pa, PA_LEN);
	pa[BASE_LEN + ABISA_OFF_LAG] ^= 0x01;

	/* A switch from version 2 to version 1 payloads is a new payload as well. */
	make_pa(pa, 0x0102);
	CHECK_EQ(feed(pa, PA_LEN), 0);
	CHECK_EQ(abisa_paw_payload_counter(pa, PA_LEN), 0x0102);
}

int main(void)
{
	RUN(test_base_flip);
	RUN(test_first_report_changed);
	RUN(test_new_reference);
	RUN(test_payload_copies);
	RUN(test_payload_unparsable);
	RUN(test_placeholder);
	RUN(test_base_only_then_payload);
	RUN(test_short);
	RUN(test_many_diffs_and_full_output);
	RUN(test_resync_keeps_counts);
	RUN(test_biginfo);
	RUN(test_format);
	RUN(test_payload_counter);
	RUN(test_version2_payload);
	return harness_done();
}
