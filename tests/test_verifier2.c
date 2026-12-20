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
 * The verifier on version 2 payloads (core/src/abisa_track2.c): window
 * placement, alerts, replay protection and the coverage credit, each on a
 * scripted stream. A bench plays broadcaster and channel one ISO event at a
 * time: the builder hashes what is sent, a PA event every 100ms carries the
 * newest payload, and each test says what goes wrong and when. The simulator
 * (sim/) covers the same ground with random traffic and the real engine.
 */
#include <stdarg.h>
#include <stdlib.h>

#include "harness.h"
#include "abisa/abisa_builder.h"
#include "abisa/abisa_verifier.h"
#include "abisa_crypto_openssl.h"

/* The ABISA test key pair, for interoperability in test builds. */
static const char seed[] = "BMR hash PA test key, NOT SECRET";
static uint8_t pub[1][ABISA_KEY_LEN];
static struct abisa_openssl ossl;
static struct abisa_crypto crypto;

#define SDU 40
#define BID 0x5A5A5Au
#define PA_SLOTS 10
#define T0_US 5000000
/* The verifier numbers the first event it gets 2^24 and counts on from there. */
#define SLOT_BASE ((int64_t)1 << 24)
#define MAX_EV 8192
#define OLD_ADS 16

enum { AUDIO_VARIED = 0, AUDIO_SILENCE, AUDIO_PERIOD2 };

struct rec {
	int slot;
	int type; /* enum abisa_event_type */
	int alert;
	int info;
	int value;
	int version;
	unsigned int counter;
	int window;
	int frames;
	int credit;
	bool placed;
	int64_t start;
	char res[ABISA_MAX_HASHES + 1];
};

struct bench {
	uint8_t nb, n;
	int audio;
	uint8_t versions; /* what the verifier accepts; 0: both */
	uint8_t version;  /* what the broadcaster builds */
	bool null_lost;   /* the receiver gets events without a frame as lost ones */
	bool pa_drop;     /* PA reports don't arrive */
	bool hash_off;    /* the PA carries the placeholder */
	bool no_pa;       /* the PA carries no ABISA AD at all */
	int pa_phase;
	uint32_t clock;   /* broadcaster seconds at slot 0 */

	struct abisa_builder b;
	uint32_t ord;     /* next frame the broadcaster makes */
	int slot;         /* next ISO event */
	int join_slot;    /* the first one the receiver got */
	bool running;
	uint8_t ad[ABISA_MAX_AD_SIZE];
	size_t ad_len;    /* the payload on air, 0 before the first */
	uint8_t old[OLD_ADS][ABISA_MAX_AD_SIZE];
	size_t old_len[OLD_ADS];
	unsigned int n_old;
	unsigned int written; /* payloads completed */

	struct rec ev[MAX_EV];
	int n_ev;
	int alerts[ABISA_ALERT_COUNT];
	int infos[ABISA_INFO_COUNT];
	int results[ABISA_H_COUNT];
	int payloads;
	int credit_low; /* lowest credit seen in an event */
	bool verbose;
};

static struct abisa_verifier ver;
static struct bench bench;

static int64_t now_us(const struct bench *t, int off_us)
{
	return T0_US + (int64_t)t->slot * 10000 + off_us;
}

static void on_event(void *user, const struct abisa_event *ev)
{
	struct bench *t = user;
	struct rec *r = t->n_ev < MAX_EV ? &t->ev[t->n_ev++] : &t->ev[MAX_EV - 1];
	const int nh = ev->num_bis * ev->hashes_per_bis;

	memset(r, 0, sizeof(*r));
	r->slot = t->slot;
	r->type = ev->type;
	r->version = ev->version;
	r->counter = ev->counter;
	switch (ev->type) {
	case ABISA_EV_PAYLOAD:
		t->payloads++;
		r->credit = ev->credit;
		r->placed = ev->placed;
		r->start = ev->start_slot;
		for (int i = 0; i < nh && i < (int)ABISA_MAX_HASHES; i++) {
			r->res[i] = abisa_hash_result_char(ev->results[i]);
			t->results[ev->results[i]]++;
		}
		if (ev->version == ABISA_VERSION_2 && ev->credit < t->credit_low) {
			t->credit_low = ev->credit;
		}
		if (t->verbose) {
			printf("  slot %d PAY v%u c=%u %s s0=%lld cr=%u\n", t->slot, ev->version,
			       ev->counter, r->res, (long long)(ev->placed ? ev->start_slot : -1),
			       ev->credit);
		}
		break;
	case ABISA_EV_ALERT:
		t->alerts[ev->alert]++;
		r->alert = ev->alert;
		r->window = ev->window;
		r->frames = ev->frames;
		if (t->verbose) {
			printf("  slot %d ALERT %s c=%u w=%u n=%d\n", t->slot,
			       abisa_alert_str(ev->alert), ev->counter, ev->window, ev->frames);
		}
		break;
	case ABISA_EV_INFO:
		t->infos[ev->info]++;
		r->info = ev->info;
		r->value = ev->value;
		if (ev->info == ABISA_INFO_CREDIT && ev->value < t->credit_low) {
			t->credit_low = ev->value;
		}
		if (t->verbose) {
			printf("  slot %d INFO %s %d\n", t->slot, abisa_info_str(ev->info),
			       ev->value);
		}
		break;
	}
}

static void frame_data(const struct bench *t, uint32_t ord, uint8_t bis, uint8_t *out)
{
	uint32_t x;

	switch (t->audio) {
	case AUDIO_SILENCE:
		x = 0x1234567u + bis;
		break;
	case AUDIO_PERIOD2:
		x = (ord % 2u) * 2654435761u + bis * 977u + 3u;
		break;
	default:
		x = ord * 2654435761u + bis * 40503u + 1u;
		break;
	}
	for (int i = 0; i < SDU; i++) {
		x ^= x << 13;
		x ^= x >> 17;
		x ^= x << 5;
		out[i] = (uint8_t)x;
	}
}

/* ---- the bench ---- */

static void bench_init(struct bench *t, uint8_t nb, uint8_t n, int audio)
{
	memset(t, 0, sizeof(*t));
	t->nb = nb;
	t->n = n;
	t->audio = audio;
	t->version = ABISA_VERSION_2;
	t->pa_phase = 3;
	t->clock = 1000;
	t->credit_low = ABISA_V2_CREDIT_MAX;
}

/* The broadcaster starts counting at `counter`; the receiver isn't listening yet. */
static void bench_tx(struct bench *t, uint16_t counter)
{
	struct abisa_builder_cfg bcfg = {.version = t->version, .broadcast_id = BID,
					 .num_bis = t->nb, .hashes_per_bis = t->n};

	CHECK_EQ(abisa_builder_init(&t->b, &bcfg, &crypto, counter), 0);
}

/* The receiver syncs: from the next ISO event on it hears the stream. */
static void bench_join(struct bench *t)
{
	struct abisa_verifier_cfg vcfg = {.crypto = &crypto, .keys = (const uint8_t(*)[32])pub,
					  .num_keys = 1, .on_event = on_event, .user = t,
					  .versions = t->versions};
	struct abisa_stream st = {.broadcast_id = BID, .num_bis = t->nb, .base_bis_count = t->nb,
				  .sdu_interval_us = 10000, .pa_interval_us = PA_SLOTS * 10000};

	CHECK_EQ(abisa_verifier_init(&ver, &vcfg), 0);
	abisa_verifier_start(&ver, &st, now_us(t, 0));
	t->running = true;
	t->join_slot = t->slot;
}

/* Where the verifier placed the payload of on-air counter c, as a slot of the bench. */
static int placed_at(const struct bench *t, unsigned int c);

static void bench_stop(struct bench *t)
{
	abisa_verifier_stop(&ver, now_us(t, 0));
	t->running = false;
}

/* The broadcaster hashes one frame; a payload it completes goes on air with the next PA event. */
static void tx_hash(struct bench *t, uint8_t data[ABISA_MAX_BIS][SDU])
{
	struct abisa_buf bufs[ABISA_MAX_BIS];
	struct abisa_unsigned u;

	for (uint8_t b = 0; b < t->nb; b++) {
		frame_data(t, t->ord, b, data[b]);
		bufs[b].p = data[b];
		bufs[b].len = SDU;
	}
	abisa_builder_set_clock(&t->b, t->clock + (uint32_t)(t->slot / 100));
	if (abisa_builder_push(&t->b, t->ord, bufs) == 1) {
		CHECK_EQ(abisa_builder_take(&t->b, &u), 0);
		t->ad_len = abisa_builder_finalize(&t->b, &u, BID,
						   t->clock + (uint32_t)(t->slot / 100),
						   ABISA_LAG_PRESENT, t->ad, sizeof(t->ad));
		CHECK(t->ad_len > 0);
		memcpy(t->old[t->n_old % OLD_ADS], t->ad, t->ad_len);
		t->old_len[t->n_old % OLD_ADS] = t->ad_len;
		t->n_old++;
		t->written++;
	}
	t->ord++;
}

/* PA data as the receiver gets it: the BASE AD, then the ABISA AD if there is one. */
static void rx_pa_ad(struct bench *t, const uint8_t *ad, size_t ad_len)
{
	static const uint8_t base[] = {0x0C, 0x16, 0x51, 0x18, 0x28, 0x00, 0x00, 0x01,
				       0x01, 0x06, 0x00, 0x00, 0x00};
	uint8_t pa[sizeof(base) + ABISA_MAX_AD_SIZE];

	memcpy(pa, base, sizeof(base));
	if (ad_len > 0) {
		memcpy(&pa[sizeof(base)], ad, ad_len);
	}
	abisa_rx_pa(&ver, pa, sizeof(base) + ad_len, now_us(t, 2000));
}

enum { TX_FRAME = 0, TX_NULL, TX_EXTRA, TX_ALTER };

/*
 * One ISO event. tx: the broadcaster sends its next frame, nothing (an event
 * without a frame), a frame it never hashed (TX_EXTRA), or its next frame
 * with one octet changed after hashing (TX_ALTER, on BIS alter_bis).
 * lost_mask: the BISes whose frame the receiver loses.
 */
static void slot_ex(struct bench *t, int tx, unsigned int lost_mask, uint8_t alter_bis)
{
	uint8_t data[ABISA_MAX_BIS][SDU];
	const bool frame = tx != TX_NULL;

	if (tx == TX_FRAME || tx == TX_ALTER) {
		tx_hash(t, data);
		if (tx == TX_ALTER) {
			data[alter_bis][7] ^= 0x40;
		}
	} else if (tx == TX_EXTRA) {
		for (uint8_t b = 0; b < t->nb; b++) {
			const int audio = t->audio;

			t->audio = AUDIO_VARIED;
			frame_data(t, 0x40000000u + (uint32_t)t->slot, b, data[b]);
			t->audio = audio;
		}
	}
	if (t->running) {
		for (uint8_t b = 0; b < t->nb; b++) {
			enum abisa_sdu_status st;

			if (frame) {
				st = (lost_mask >> b) & 1u ? ABISA_SDU_LOST : ABISA_SDU_VALID;
			} else {
				st = t->null_lost ? ABISA_SDU_LOST : ABISA_SDU_EMPTY;
			}
			abisa_rx_sdu(&ver, b, (uint16_t)t->slot, true, (uint32_t)(t->slot * 10000),
				     st, st == ABISA_SDU_VALID ? data[b] : NULL,
				     st == ABISA_SDU_VALID ? SDU : 0, now_us(t, 500));
		}
		if (t->slot % PA_SLOTS == t->pa_phase && !t->pa_drop) {
			uint8_t ph[ABISA_MAX_AD_SIZE];

			if (t->no_pa) {
				rx_pa_ad(t, NULL, 0);
			} else if (t->hash_off) {
				rx_pa_ad(t, ph,
					 abisa_wire_placeholder(t->version, t->nb, t->n, ph,
								sizeof(ph)));
			} else if (t->ad_len > 0) {
				rx_pa_ad(t, t->ad, t->ad_len);
			}
		}
		abisa_rx_tick(&ver, now_us(t, 5000));
	}
	t->slot++;
}

static void run(struct bench *t, int slots)
{
	for (int i = 0; i < slots; i++) {
		slot_ex(t, TX_FRAME, 0, 0);
	}
}

/* Slots with every frame lost and no PA report: the receiver hears nothing. */
static void blackout(struct bench *t, int slots)
{
	const bool drop = t->pa_drop;

	t->pa_drop = true;
	for (int i = 0; i < slots; i++) {
		slot_ex(t, TX_FRAME, 0xFFu, 0);
	}
	t->pa_drop = drop;
}

/* The audio pauses: the payload being built is dropped, `slots` events carry no frame. */
static void pause_audio(struct bench *t, int slots)
{
	abisa_builder_drop_partial(&t->b);
	for (int i = 0; i < slots; i++) {
		slot_ex(t, TX_NULL, 0, 0);
	}
}

/* Run to the end of the payload being built (so that the next frame starts one). */
static void to_boundary(struct bench *t)
{
	while (abisa_builder_pos(&t->b) != 0) {
		slot_ex(t, TX_FRAME, 0, 0);
	}
}

static int count_alerts(const struct bench *t)
{
	int n = 0;

	for (int i = 0; i < ABISA_ALERT_COUNT; i++) {
		n += t->alerts[i];
	}
	return n;
}

/* The payload event of on-air counter c (the last one, if it wrapped), or NULL. */
static const struct rec *pay(const struct bench *t, unsigned int c)
{
	for (int i = t->n_ev - 1; i >= 0; i--) {
		if (t->ev[i].type == ABISA_EV_PAYLOAD && t->ev[i].counter == c) {
			return &t->ev[i];
		}
	}
	return NULL;
}

static int placed_at(const struct bench *t, unsigned int c)
{
	const struct rec *r = pay(t, c);

	return r != NULL && r->placed ? (int)(r->start - SLOT_BASE) + t->join_slot : -1;
}

static const struct rec *first_alert(const struct bench *t, int kind)
{
	for (int i = 0; i < t->n_ev; i++) {
		if (t->ev[i].type == ABISA_EV_ALERT && t->ev[i].alert == kind) {
			return &t->ev[i];
		}
	}
	return NULL;
}

/* The first slot after `after` at which the credit was reported as `value`, or -1. */
static int credit_after(const struct bench *t, int value, int after)
{
	for (int i = 0; i < t->n_ev; i++) {
		if (t->ev[i].type == ABISA_EV_INFO && t->ev[i].info == ABISA_INFO_CREDIT &&
		    t->ev[i].value == value && t->ev[i].slot > after) {
			return t->ev[i].slot;
		}
	}
	return -1;
}

/* The slot at which the credit was first reported as `value`, or -1. */
static int credit_at(const struct bench *t, int value)
{
	return credit_after(t, value, -1);
}

static bool res_is(const struct bench *t, unsigned int c, const char *res)
{
	const struct rec *r = pay(t, c);

	if (r == NULL || strcmp(r->res, res) != 0) {
		fprintf(stderr, "    payload c=%u: %s, want %s\n", c, r != NULL ? r->res : "(none)",
			res);
		return false;
	}
	return true;
}

/* Every payload event from index `from` on is fully verified. */
static bool all_ok_from(const struct bench *t, int from)
{
	for (int i = from; i < t->n_ev; i++) {
		if (t->ev[i].type == ABISA_EV_PAYLOAD && strspn(t->ev[i].res, "O") !=
							       strlen(t->ev[i].res)) {
			fprintf(stderr, "    payload c=%u at slot %d: %s\n", t->ev[i].counter,
				t->ev[i].slot, t->ev[i].res);
			return false;
		}
	}
	return true;
}

/* A clean stream of `slots` events from a broadcaster that started long before. */
static struct bench *clean(uint8_t nb, uint8_t n, int audio, uint16_t counter, int slots)
{
	struct bench *t = &bench;

	bench_init(t, nb, n, audio);
	bench_tx(t, counter);
	bench_join(t);
	run(t, slots);
	return t;
}

/* ---- placement and results ---- */

static void test_clean_stream(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 100, 620);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);

	/* 31 payloads; the last may still wait for the frames after it. */
	CHECK(t->payloads >= 29);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(t->results[ABISA_H_OK], 2 * t->payloads);
	CHECK_EQ(t->infos[ABISA_INFO_LOCKED], 1);
	CHECK_EQ(t->infos[ABISA_INFO_UNLOCKED], 0);
	CHECK_EQ(t->infos[ABISA_INFO_CREDIT], 0);
	CHECK_EQ(c->credit, 10);
	CHECK_EQ(c->credit_min, 10);
	CHECK_EQ(c->credit_out, 0);
	CHECK_EQ(c->windows_ok, 2u * (unsigned int)t->payloads);
	CHECK_EQ(c->frames_unverified, 0);
	/*
	 * Anchored, each window is hashed once: its place is known from the
	 * counter. Only the first payload is looked for (about 20 places).
	 */
	CHECK(ver.v2_hashes <= 2u * (unsigned int)t->payloads + 30u);
	CHECK(res_is(t, 100, "OO"));
	CHECK_EQ(placed_at(t, 100), 0);
	CHECK_EQ(placed_at(t, 110), 200);
	CHECK_EQ(pay(t, 110)->credit, 10);
	CHECK_EQ(pay(t, 110)->version, 2);
}

static void test_clean_two_bis_and_n(void)
{
	struct bench *t = clean(2, 2, AUDIO_VARIED, 7, 420);

	CHECK(t->payloads >= 19);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(t->results[ABISA_H_OK], 4 * t->payloads);
	CHECK(res_is(t, 9, "OOOO"));

	/* N = 4 (400ms payloads) and N = 1 (100ms). */
	t = clean(1, 4, AUDIO_VARIED, 7, 1000);
	CHECK(t->payloads >= 23);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(t->results[ABISA_H_OK], 4 * t->payloads);
	CHECK_EQ(abisa_verifier_counts(&ver)->credit, 10);
	t = clean(1, 1, AUDIO_VARIED, 7, 400);
	CHECK(t->payloads >= 37);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(t->results[ABISA_H_OK], t->payloads);
	CHECK_EQ(abisa_verifier_counts(&ver)->credit_min, 10);
}

/* The receiver joins in the middle of a payload: the first whole one verifies. */
static void test_join_mid_payload(void)
{
	struct bench *t = &bench;

	bench_init(t, 1, 2, AUDIO_VARIED);
	bench_tx(t, 40);
	t->slot = 0;
	run(t, 47); /* the broadcaster is 7 frames into payload 42 */
	bench_join(t);
	run(t, 400);
	CHECK_EQ(count_alerts(t), 0);
	/* Payload 42 has frames from before the join: not verified, not a tamper. */
	CHECK(pay(t, 42) == NULL || strchr(pay(t, 42)->res, 'O') == NULL);
	CHECK(res_is(t, 43, "OO"));
	CHECK_EQ(placed_at(t, 43), 60);
	CHECK_EQ(t->infos[ABISA_INFO_LOCKED], 1);
	CHECK_EQ(t->results[ABISA_H_TAMPER], 0);
	/* Frames from before a first payload could cover them don't cost credit. */
	CHECK(abisa_verifier_counts(&ver)->credit_min >= 8);
	CHECK_EQ(abisa_verifier_counts(&ver)->credit, 10);
}

/* A lost frame costs its window, and its window only. */
static void test_lost_frames(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 100); /* payloads 0..4 */
	const struct abisa_counts *c = abisa_verifier_counts(&ver);

	run(t, 4);
	slot_ex(t, TX_FRAME, 1, 0); /* frame 104: window 0 of payload 5 */
	run(t, 35);                 /* to slot 140 */
	run(t, 15);
	slot_ex(t, TX_FRAME, 1, 0); /* frame 155: window 1 of payload 7 */
	run(t, 4);
	run(t, 300);
	CHECK_EQ(count_alerts(t), 0);
	CHECK(res_is(t, 5, "LO"));
	CHECK(res_is(t, 6, "OO"));
	CHECK(res_is(t, 7, "OL"));
	CHECK(res_is(t, 8, "OO"));
	CHECK_EQ(t->results[ABISA_H_LOSS], 2);
	CHECK_EQ(t->results[ABISA_H_TAMPER], 0);
	CHECK_EQ(t->infos[ABISA_INFO_UNLOCKED], 0);
	/* 2 windows of 10 frames played unverified, 1 credit each, both regained. */
	CHECK_EQ(c->frames_unverified, 20);
	CHECK_EQ(c->credit_min, 9);
	CHECK_EQ(c->credit, 10);
	CHECK_EQ(c->credit_out, 0);
}

/* 2 BISes: a frame lost on one BIS leaves that BIS's hash unverified, and the window uncredited. */
static void test_two_bis_one_lost(void)
{
	struct bench *t = clean(2, 2, AUDIO_VARIED, 0, 100);

	run(t, 3);
	slot_ex(t, TX_FRAME, 2, 0); /* BIS 2 loses frame 103 */
	run(t, 300);
	CHECK_EQ(count_alerts(t), 0);
	/* AD order: BIS 1 windows 0 and 1, then BIS 2. */
	CHECK(res_is(t, 5, "OOLO"));
	CHECK(res_is(t, 6, "OOOO"));
	CHECK_EQ(abisa_verifier_counts(&ver)->frames_unverified, 10);
	CHECK_EQ(abisa_verifier_counts(&ver)->credit_min, 9);
}

/* A payload whose PA reports are all lost: its frames play unverified. */
static void test_pa_lost(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 100);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);

	run(t, 20); /* payload 5 completes at slot 119 */
	t->pa_drop = true;
	run(t, 20); /* its 2 PA events (slots 123, 133) are lost; payload 6 completes at 139 */
	t->pa_drop = false;
	run(t, 300);
	CHECK_EQ(count_alerts(t), 0);
	CHECK(pay(t, 5) == NULL);
	CHECK(res_is(t, 4, "OO"));
	CHECK(res_is(t, 6, "OO"));
	CHECK_EQ(t->infos[ABISA_INFO_COUNTER_JUMP], 1);
	CHECK_EQ(t->infos[ABISA_INFO_UNLOCKED], 0);
	CHECK_EQ(c->frames_unverified, 20);
	CHECK_EQ(c->credit_min, 8);
	CHECK_EQ(c->credit, 10);
}

/* Events without a frame inside a window (a late slip): it still verifies. */
static void test_late_slip_empty(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 100);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);

	run(t, 4);
	slot_ex(t, TX_NULL, 0, 0);
	slot_ex(t, TX_NULL, 0, 0);
	run(t, 300);
	CHECK_EQ(count_alerts(t), 0);
	CHECK(res_is(t, 5, "OO"));
	CHECK(all_ok_from(t, 0));
	CHECK(t->infos[ABISA_INFO_SLIP] >= 1);
	/* Events without a frame cost nothing. */
	CHECK_EQ(c->frames_unverified, 0);
	CHECK_EQ(c->credit_min, 10);
}

/*
 * The same slip on a receiver that gets such events as lost ones (the
 * SoftDevice Controller): the lost slots may have been frames, so both
 * readings are tried, the payloads still verify, and the 2 slots are charged
 * as frames that may have played.
 */
static void test_late_slip_as_lost(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 100);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);

	t->null_lost = true;
	run(t, 4);
	slot_ex(t, TX_NULL, 0, 0);
	slot_ex(t, TX_NULL, 0, 0);
	run(t, 300);
	CHECK_EQ(count_alerts(t), 0);
	CHECK(res_is(t, 5, "OO"));
	CHECK(all_ok_from(t, 0));
	CHECK_EQ(c->frames_unverified, 2);
	CHECK_EQ(c->credit_min, 10);
	CHECK_EQ(t->infos[ABISA_INFO_UNLOCKED], 0);
}

/*
 * A pause in the middle of a payload: the broadcaster drops the partial
 * payload and starts a new one with the next frame. Its frames play without
 * a hash; the empty events cost nothing; no older payload is reused.
 */
static void test_pause_empty(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 100);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);

	run(t, 13);            /* 13 frames of payload 5, never completed */
	pause_audio(t, 150);   /* 1.5 s of events without a frame */
	run(t, 300);           /* payload 5 is now the first one after the pause */
	CHECK_EQ(count_alerts(t), 0);
	CHECK(res_is(t, 4, "OO"));
	CHECK(res_is(t, 5, "OO"));
	CHECK_EQ(placed_at(t, 5), 263);
	CHECK(res_is(t, 6, "OO"));
	CHECK(t->infos[ABISA_INFO_GAP] >= 1);
	CHECK_EQ(t->results[ABISA_H_TAMPER], 0);
	/* The 13 frames of the dropped partial payload: 1 credit, regained. */
	CHECK_EQ(c->frames_unverified, 13);
	CHECK_EQ(c->credit_min, 9);
	CHECK_EQ(c->credit, 10);
	CHECK_EQ(c->credit_out, 0);
}

/* The same pause received as lost events: 1 s of it runs the credit out; no alert. */
static void test_pause_as_lost(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 100);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);
	int out, back;

	t->null_lost = true;
	run(t, 13);
	pause_audio(t, 150);
	run(t, 300);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(t->results[ABISA_H_TAMPER], 0);
	CHECK_EQ(c->credit_out, 1);
	CHECK_EQ(c->credit_min, 0);
	out = credit_at(t, 0);
	/* 13 + 87 slots charged: the 100th waits about 0.6 s for a hash that never comes. */
	CHECK(out >= 113 + 87 + 40 && out <= 113 + 87 + 70);
	/* After the pause the payloads verify again and the credit comes back. */
	CHECK(res_is(t, 6, "OO"));
	back = credit_after(t, 1, out);
	CHECK(back > out && back <= 263 + 90);
	CHECK_EQ(c->credit, 10);
}

/* ---- tampering ---- */

static void test_altered_frame(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 100);
	const struct rec *a;

	run(t, 14);
	slot_ex(t, TX_ALTER, 0, 0); /* frame 114: window 1 of payload 5 */
	run(t, 300);
	CHECK_EQ(t->alerts[ABISA_ALERT_ALTERED], 1);
	CHECK_EQ(count_alerts(t), 1);
	a = first_alert(t, ABISA_ALERT_ALTERED);
	CHECK(a != NULL && a->counter == 5 && a->window == 1 && a->frames == 1);
	CHECK(a != NULL && a->version == 2);
	/* Raised with the payload's verdict, within 0.3 s of its last frame. */
	CHECK(a != NULL && a->slot <= 120 + 30);
	CHECK(res_is(t, 5, "OX"));
	CHECK(res_is(t, 6, "OO"));
	CHECK_EQ(t->results[ABISA_H_TAMPER], 1);
	CHECK_EQ(t->infos[ABISA_INFO_UNLOCKED], 0);
}

/* 2 BISes, one altered: that BIS's hash is the tampered one. */
static void test_altered_one_bis(void)
{
	struct bench *t = clean(2, 2, AUDIO_VARIED, 0, 100);

	run(t, 2);
	slot_ex(t, TX_ALTER, 0, 1); /* BIS 2, frame 102: window 0 of payload 5 */
	run(t, 300);
	CHECK_EQ(t->alerts[ABISA_ALERT_ALTERED], 1);
	CHECK_EQ(count_alerts(t), 1);
	CHECK(res_is(t, 5, "OOXO"));
	CHECK(res_is(t, 6, "OOOO"));
}

/* A frame sent between two payloads that no hash covers. */
static void test_extra_frame(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 100);
	const struct rec *a;

	run(t, 20);
	slot_ex(t, TX_EXTRA, 0, 0); /* between payloads 5 and 6 */
	run(t, 300);
	CHECK_EQ(t->alerts[ABISA_ALERT_EXTRA_FRAMES], 1);
	CHECK_EQ(count_alerts(t), 1);
	a = first_alert(t, ABISA_ALERT_EXTRA_FRAMES);
	CHECK(a != NULL && a->counter == 6 && a->frames == 1);
	CHECK(a != NULL && a->slot <= 141 + 30);
	/* The payload after the inserted frame verifies where it really is. */
	CHECK(res_is(t, 6, "OO"));
	CHECK_EQ(placed_at(t, 6), 121);
	CHECK(res_is(t, 7, "OO"));
}

/* A frame inserted inside a payload: that window can't verify; the next one tells. */
static void test_extra_frame_inside(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 100);

	run(t, 5);
	slot_ex(t, TX_EXTRA, 0, 0); /* inside window 0 of payload 5 */
	run(t, 300);
	CHECK(count_alerts(t) >= 1);
	CHECK(t->alerts[ABISA_ALERT_EXTRA_FRAMES] + t->alerts[ABISA_ALERT_ALTERED] >= 1);
	CHECK(pay(t, 5) != NULL && pay(t, 5)->res[0] != 'O');
	CHECK(res_is(t, 7, "OO"));
	CHECK_EQ(placed_at(t, 7), 141);
}

/* A frame that was hashed but never sent (taken out of the audio). */
static void test_missing_frame(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 100);
	uint8_t data[ABISA_MAX_BIS][SDU];
	const struct rec *a;

	run(t, 3);
	tx_hash(t, data); /* frame 103 of payload 5 is hashed, not sent */
	run(t, 300);
	CHECK_EQ(t->alerts[ABISA_ALERT_MISSING_FRAMES], 1);
	a = first_alert(t, ABISA_ALERT_MISSING_FRAMES);
	CHECK(a != NULL && a->counter == 5 && a->window == 1 && a->frames == 1);
	CHECK(a != NULL && a->slot <= 119 + 30);
	/* Window 0 lacks a frame; window 1 is whole, one slot early. */
	CHECK(pay(t, 5) != NULL && pay(t, 5)->res[0] != 'O' && pay(t, 5)->res[1] == 'O');
	CHECK(res_is(t, 6, "OO"));
	CHECK_EQ(placed_at(t, 6), 119);
	CHECK_EQ(t->alerts[ABISA_ALERT_EXTRA_FRAMES], 0);
}

/* A whole payload's frames taken out: the next payload sits 20 slots early. */
static void test_missing_payload_frames(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 100);
	uint8_t data[ABISA_MAX_BIS][SDU];
	const struct rec *a;

	run(t, 20);
	for (int i = 0; i < 20; i++) {
		tx_hash(t, data); /* payload 6 is hashed and signed, its frames never sent */
	}
	run(t, 300);
	CHECK(t->alerts[ABISA_ALERT_MISSING_FRAMES] >= 1);
	a = first_alert(t, ABISA_ALERT_MISSING_FRAMES);
	CHECK(a != NULL && a->frames == 20);
	CHECK(res_is(t, 8, "OO"));
	CHECK_EQ(placed_at(t, 8), 140);
}

/* ---- the payload itself ---- */

static void test_replay_and_duplicate(void)
{
	/* Payloads 0..9 written; the PA event of slot 203 has carried payload 9. */
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 206);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);
	uint8_t again[ABISA_MAX_AD_SIZE];
	const uint32_t repeats = c->repeats;

	/* The payload on air again (another PA event): a duplicate, nothing more. */
	rx_pa_ad(t, t->ad, t->ad_len);
	CHECK_EQ(c->repeats, repeats + 1);
	CHECK_EQ(count_alerts(t), 0);

	/* The same (Timestamp, Counter) with its lag stamped anew and signed again. */
	memcpy(again, t->ad, t->ad_len);
	again[ABISA_OFF_LAG] = 7;
	CHECK_EQ(abisa_sign_ad(&crypto, again, t->ad_len), 0);
	rx_pa_ad(t, again, t->ad_len);
	CHECK_EQ(c->repeats, repeats + 2);
	CHECK_EQ(count_alerts(t), 0);

	/* An older payload: a replay. */
	rx_pa_ad(t, t->old[4], t->old_len[4]);
	CHECK_EQ(t->alerts[ABISA_ALERT_REPLAY], 1);
	/* The same one again doesn't alert again; another old one does. */
	rx_pa_ad(t, t->old[4], t->old_len[4]);
	CHECK_EQ(t->alerts[ABISA_ALERT_REPLAY], 1);
	rx_pa_ad(t, t->old[2], t->old_len[2]);
	CHECK_EQ(t->alerts[ABISA_ALERT_REPLAY], 2);
	CHECK_EQ(count_alerts(t), 2);

	/* The stream goes on verifying. */
	t->n_ev = 0;
	run(t, 200);
	CHECK(all_ok_from(t, 0));
	CHECK(t->payloads >= 17);
}

static void test_bad_payloads(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 200);
	uint8_t ad[ABISA_MAX_AD_SIZE];
	const size_t len = t->ad_len;

	/* A flipped hash octet: the signature no longer fits. */
	memcpy(ad, t->ad, len);
	ad[ABISA_OFF_HASHES + 3] ^= 1;
	rx_pa_ad(t, ad, len);
	CHECK_EQ(t->alerts[ABISA_ALERT_SIGNATURE], 1);

	/* Another Broadcast ID, correctly signed. */
	memcpy(ad, t->ad, len);
	ad[ABISA_OFF_BCAST_ID] ^= 1;
	CHECK_EQ(abisa_sign_ad(&crypto, ad, len), 0);
	rx_pa_ad(t, ad, len);
	CHECK_EQ(t->alerts[ABISA_ALERT_BROADCAST_ID], 1);

	/* The reserved octet 13 not 0x00: malformed, even when correctly signed. */
	memcpy(ad, t->ad, len);
	ad[ABISA_OFF_V2_RESERVED] = 0x01;
	CHECK_EQ(abisa_sign_ad(&crypto, ad, len), 0);
	rx_pa_ad(t, ad, len);
	CHECK_EQ(t->alerts[ABISA_ALERT_MALFORMED], 1);

	/* N = 0, and a length octet that disagrees with B and N. */
	memcpy(ad, t->ad, len);
	ad[ABISA_OFF_NUM_BIS + 1] = 0;
	rx_pa_ad(t, ad, len);
	CHECK_EQ(t->alerts[ABISA_ALERT_MALFORMED], 2);
	memcpy(ad, t->ad, len);
	ad[ABISA_OFF_LEN]++;
	rx_pa_ad(t, ad, len + 1);
	CHECK_EQ(t->alerts[ABISA_ALERT_MALFORMED], 3);
	CHECK_EQ(count_alerts(t), 5);

	/* Version 3: unsupported, can't verify, no alert. */
	memcpy(ad, t->ad, len);
	ad[ABISA_OFF_VERSION] = 3;
	CHECK_EQ(abisa_sign_ad(&crypto, ad, len), 0);
	rx_pa_ad(t, ad, len);
	CHECK_EQ(t->infos[ABISA_INFO_UNSUPPORTED], 1);
	CHECK_EQ(count_alerts(t), 5);
}

/* The 8-bit counter wraps from 255 to 0 with a newer timestamp: nothing to see. */
static void test_counter_wrap(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 250, 400); /* payloads 250..255, 0..13 */

	CHECK(t->payloads >= 18);
	CHECK_EQ(count_alerts(t), 0);
	CHECK(all_ok_from(t, 0));
	CHECK(res_is(t, 255, "OO"));
	CHECK(res_is(t, 0, "OO"));
	CHECK(res_is(t, 1, "OO"));
	CHECK_EQ(placed_at(t, 0), 120);
	CHECK_EQ(t->infos[ABISA_INFO_COUNTER_JUMP], 0);
	CHECK_EQ(t->infos[ABISA_INFO_COUNTER_BACK], 0);
	CHECK_EQ(t->infos[ABISA_INFO_UNLOCKED], 0);
	CHECK_EQ(t->infos[ABISA_INFO_LOCKED], 1);
	/* The payload after the wrap carries a newer timestamp than the one before it. */
	CHECK(abisa_get_le32(&t->old[6][ABISA_OFF_TIMESTAMP]) >
	      abisa_get_le32(&t->old[5][ABISA_OFF_TIMESTAMP]));
	CHECK_EQ(t->old[5][ABISA_OFF_COUNTER], 255);
	CHECK_EQ(t->old[6][ABISA_OFF_COUNTER], 0);
	/* 256 payloads later the same counter values come again: still no replay. */
	run(t, 5200);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(abisa_verifier_counts(&ver)->credit_min, 10);
}

/* The PA stays on one payload while the audio goes on: frozen. */
static void test_frozen_pa(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 200);

	/* The frames go on; the payload on air doesn't change. */
	for (int i = 0; i < 150; i++) {
		const size_t keep_len = t->ad_len;
		uint8_t keep[ABISA_MAX_AD_SIZE];

		memcpy(keep, t->ad, keep_len);
		slot_ex(t, TX_FRAME, 0, 0);
		memcpy(t->ad, keep, keep_len);
		t->ad_len = keep_len;
	}
	CHECK(t->alerts[ABISA_ALERT_FROZEN_PA] >= 1);
	CHECK_EQ(t->alerts[ABISA_ALERT_ALTERED], 0);
	CHECK_EQ(t->alerts[ABISA_ALERT_REPLAY], 0);
}

/* ---- repetitive audio ---- */

/*
 * Silence: every window holds the same frames, so a payload fits wherever it
 * is tried. It verifies, the alignment stays open, and losses or slips in it
 * are never a tamper alert.
 */
static void test_silence(void)
{
	struct bench *t = clean(1, 2, AUDIO_SILENCE, 0, 100);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);
	const uint32_t hashes = ver.v2_hashes;

	CHECK_EQ(t->infos[ABISA_INFO_LOCKED], 0);
	CHECK(t->infos[ABISA_INFO_AMBIGUOUS] >= 3);
	for (int i = 0; i < 20; i++) {
		run(t, 17);
		slot_ex(t, TX_FRAME, 1, 0); /* a lost frame */
		run(t, 9);
		slot_ex(t, TX_NULL, 0, 0);  /* a late slip */
	}
	run(t, 200);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(t->results[ABISA_H_TAMPER], 0);
	CHECK(t->results[ABISA_H_OK] >= 2 * t->payloads - 30);
	CHECK(c->credit_min >= 7);
	/* The same frames with the same salt are hashed once per payload window, not per place. */
	CHECK(ver.v2_hashes - hashes <= 6u * (unsigned int)t->payloads);

	/* Audio begins: the first distinctive payloads fix the alignment. */
	t->audio = AUDIO_VARIED;
	t->n_ev = 0;
	run(t, 400);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(t->infos[ABISA_INFO_LOCKED], 1);
	CHECK_EQ(c->credit, 10);
}

/* Joining in silence, then audio: the payloads of the silence are never "unplaceable". */
static void test_join_in_silence(void)
{
	struct bench *t = &bench;

	bench_init(t, 1, 2, AUDIO_SILENCE);
	bench_tx(t, 0);
	run(t, 53);
	bench_join(t);
	run(t, 150);
	t->audio = AUDIO_VARIED;
	run(t, 400);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(t->results[ABISA_H_TAMPER], 0);
	CHECK(t->infos[ABISA_INFO_LOCKED] >= 1);
	CHECK(res_is(t, 20, "OO"));
}

/*
 * A frame lost in silence right before distinctive audio: the lost frame and
 * the silent one read in its place are the same, so the window "fits" a slot
 * off. That must never anchor the alignment there (a false alert would
 * follow).
 */
static void test_loss_in_silence_before_audio(void)
{
	for (int lost_at = 100; lost_at < 120; lost_at++) {
		struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 100);

		t->audio = AUDIO_SILENCE;
		for (int s = 100; s < 131; s++) {
			slot_ex(t, TX_FRAME, s == lost_at ? 1 : 0, 0);
		}
		t->audio = AUDIO_VARIED;
		run(t, 300);
		if (count_alerts(t) != 0 || t->results[ABISA_H_TAMPER] != 0) {
			fprintf(stderr, "    frame %d lost in silence: %d alerts\n", lost_at,
				count_alerts(t));
		}
		CHECK_EQ(count_alerts(t), 0);
		CHECK_EQ(t->results[ABISA_H_TAMPER], 0);
		CHECK(res_is(t, 9, "OO"));
	}
}

/* Audio that repeats every 2 frames: verified, never locked on a guess, no alert with losses. */
static void test_periodic_audio(void)
{
	struct bench *t = clean(1, 2, AUDIO_PERIOD2, 0, 100);

	for (int i = 0; i < 12; i++) {
		run(t, 23);
		slot_ex(t, TX_FRAME, 1, 0);
		run(t, 6);
		slot_ex(t, TX_NULL, 0, 0);
	}
	run(t, 200);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(t->results[ABISA_H_TAMPER], 0);
	CHECK(t->results[ABISA_H_OK] >= t->payloads);
}

/* ---- the coverage credit ---- */

/* A 0.4 s blackout dips the credit; it doesn't run out. */
static void test_credit_short_blackout(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 200);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);

	blackout(t, 40); /* slots 200..239 */
	run(t, 300);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(c->credit_out, 0);
	/* 4 windows lost, and up to 2 payloads' worth around them without a PA report. */
	CHECK(c->credit_min >= 2 && c->credit_min <= 6);
	CHECK_EQ(c->credit, 10);
	CHECK_EQ(t->infos[ABISA_INFO_UNLOCKED], 0);
	CHECK(res_is(t, 13, "OO"));
}

/* A 2 s blackout runs it out about 1 s + the wait in, and it is back about 1 s after. */
static void test_credit_long_blackout(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 200);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);
	int out, back, full = -1;

	blackout(t, 200); /* slots 200..399 */
	run(t, 400);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(c->credit_out, 1);
	CHECK_EQ(c->credit_min, 0);
	out = credit_at(t, 0);
	/*
	 * 10 windows without a verified hash: up to 2 from before the blackout
	 * (their payload's PA reports are lost in it), the rest lost frames.
	 * The last of them is charged 58 slots after it played (20 for its
	 * payload to complete, 20 for 2 PA events, 18 to place it).
	 */
	CHECK(out >= 200 + 60 + 58 && out <= 200 + 100 + 60);
	/* Verified windows bring it back: 0 to 1 within about 0.8 s of the end. */
	back = -1;
	for (int i = 0; i < t->n_ev; i++) {
		if (t->ev[i].type == ABISA_EV_INFO && t->ev[i].info == ABISA_INFO_CREDIT &&
		    t->ev[i].value == 1 && t->ev[i].slot > out && back < 0) {
			back = t->ev[i].slot;
		}
		if (t->ev[i].type == ABISA_EV_PAYLOAD && t->ev[i].credit == 10 &&
		    t->ev[i].slot > 400 && full < 0) {
			full = t->ev[i].slot;
		}
	}
	CHECK(back >= 400 && back <= 400 + 80);
	CHECK(full >= 400 && full <= 400 + 190);
	CHECK_EQ(c->credit, 10);
	/* Every payload sent after the blackout verifies. */
	CHECK(res_is(t, 21, "OO"));
	CHECK(res_is(t, 30, "OO"));
}

/* Frames arrive but no PA report does (2 s): the same, without a single lost frame. */
static void test_credit_pa_outage(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 200);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);
	int out;

	t->pa_drop = true;
	run(t, 200);
	t->pa_drop = false;
	run(t, 400);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(c->credit_out, 1);
	out = credit_at(t, 0);
	CHECK(out >= 200 + 60 + 58 && out <= 200 + 100 + 60);
	CHECK_EQ(c->credit, 10);
	CHECK_EQ(t->results[ABISA_H_TAMPER], 0);
}

/* Hashing switched off (the placeholder on air) for 2 s: unverified audio, no alert. */
static void test_credit_hash_off(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 200);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);

	t->hash_off = true;
	abisa_builder_drop_partial(&t->b);
	for (int i = 0; i < 200; i++) {
		/* Frames go out unhashed. */
		slot_ex(t, TX_EXTRA, 0, 0);
	}
	t->hash_off = false;
	run(t, 400);
	CHECK_EQ(count_alerts(t), 0);
	CHECK(t->infos[ABISA_INFO_HASH_OFF] >= 1);
	CHECK_EQ(c->credit_out, 1);
	CHECK_EQ(c->credit, 10);
	CHECK_EQ(t->results[ABISA_H_TAMPER], 0);
}

/* 0.1 s lost out of every 0.6 s: more is verified than not, the credit holds. */
static void test_credit_duty_light(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 200);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);

	for (int i = 0; i < 12; i++) {
		for (int k = 0; k < 10; k++) {
			slot_ex(t, TX_FRAME, 1, 0);
		}
		run(t, 50);
	}
	run(t, 300);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(c->credit_out, 0);
	CHECK(c->credit_min >= 5 && c->credit_min <= 9);
	CHECK_EQ(c->credit, 10);
}

/* 0.3 s lost out of every 0.4 s: more unverified than verified, it runs out. */
static void test_credit_duty_heavy(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 200);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);

	for (int i = 0; i < 12; i++) {
		for (int k = 0; k < 30; k++) {
			slot_ex(t, TX_FRAME, 1, 0);
		}
		run(t, 10);
	}
	run(t, 300);
	CHECK_EQ(count_alerts(t), 0);
	CHECK(c->credit_out >= 1);
	CHECK_EQ(c->credit_min, 0);
	CHECK_EQ(c->credit, 10);
}

/* The credit is capped at 10: a long clean stretch doesn't buy more than 1 s. */
static void test_credit_cap(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 3000);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);
	int out;

	CHECK_EQ(c->credit, 10);
	blackout(t, 200);
	out = credit_at(t, 0);
	CHECK(out >= 3000 + 60 + 58 && out <= 3000 + 100 + 60);
	run(t, 300);
	CHECK_EQ(c->credit, 10);
}

/* ---- versions ---- */

/* A stream that switches from version 2 to version 1 and back: both verify. */
static void test_version_switch(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 200);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);
	int n_v1 = 0, n_v2_after = 0;

	to_boundary(t);
	t->version = ABISA_VERSION_1;
	t->n = 4;
	CHECK_EQ(abisa_builder_set_version(&t->b, ABISA_VERSION_1, 4), 0);
	run(t, 400);
	to_boundary(t);
	t->version = ABISA_VERSION_2;
	t->n = 2;
	CHECK_EQ(abisa_builder_set_version(&t->b, ABISA_VERSION_2, 2), 0);
	run(t, 400);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(t->infos[ABISA_INFO_VERSION], 2);
	CHECK_EQ(t->results[ABISA_H_TAMPER], 0);
	for (int i = 0; i < t->n_ev; i++) {
		const struct rec *r = &t->ev[i];

		if (r->type != ABISA_EV_PAYLOAD) {
			continue;
		}
		if (r->version == ABISA_VERSION_1) {
			n_v1 += strcmp(r->res, "OOOO") == 0;
		} else if (r->slot > 650) {
			n_v2_after += strcmp(r->res, "OO") == 0;
		}
	}
	CHECK(n_v1 >= 15);
	CHECK(n_v2_after >= 14);
	/* The credit runs with version 2 only: version 1 audio doesn't drain it. */
	CHECK_EQ(c->credit_out, 0);
	CHECK_EQ(c->credit, 10);
}

/* A verifier told to take version 2 only: version 1 payloads are an unsupported version. */
static void test_accept_v2_only(void)
{
	struct bench *t = &bench;
	const struct abisa_counts *c = abisa_verifier_counts(&ver);

	bench_init(t, 1, 4, AUDIO_VARIED);
	t->versions = ABISA_ACCEPT_V2;
	t->version = ABISA_VERSION_1;
	bench_tx(t, 0);
	bench_join(t);
	run(t, 400);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(t->payloads, 0);
	CHECK(t->infos[ABISA_INFO_UNSUPPORTED] >= 1);
	/* Its credit runs from the join: audio without version 2 payloads runs it out. */
	CHECK_EQ(c->credit_out, 1);
	CHECK(credit_at(t, 0) >= 100 + 50 && credit_at(t, 0) <= 100 + 65);

	/* The broadcaster switches to version 2: verified, and the credit returns. */
	to_boundary(t);
	t->version = ABISA_VERSION_2;
	t->n = 2;
	CHECK_EQ(abisa_builder_set_version(&t->b, ABISA_VERSION_2, 2), 0);
	run(t, 400);
	CHECK_EQ(count_alerts(t), 0);
	CHECK(t->payloads >= 17);
	CHECK_EQ(c->credit, 10);
}

/* A verifier told to take version 1 only: version 2 payloads can't be verified, no credit. */
static void test_accept_v1_only(void)
{
	struct bench *t = &bench;
	const struct abisa_counts *c = abisa_verifier_counts(&ver);

	bench_init(t, 1, 2, AUDIO_VARIED);
	t->versions = ABISA_ACCEPT_V1;
	bench_tx(t, 0);
	bench_join(t);
	run(t, 400);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(t->payloads, 0);
	CHECK(t->infos[ABISA_INFO_UNSUPPORTED] >= 1);
	CHECK_EQ(c->credit_out, 0);
	CHECK_EQ(c->credit, 10);
	CHECK_EQ(t->infos[ABISA_INFO_CREDIT], 0);
}

/* A verifier needs the hash of every version it accepts. */
static void test_init_needs_hashes(void)
{
	struct abisa_crypto no_sha = crypto, no_cmac = crypto;
	struct abisa_verifier_cfg cfg = {.keys = (const uint8_t(*)[32])pub, .num_keys = 1};

	no_sha.sha256_8 = NULL;
	no_cmac.cmac4 = NULL;
	cfg.crypto = &no_sha;
	CHECK_EQ(abisa_verifier_init(&ver, &cfg), -1);
	cfg.versions = ABISA_ACCEPT_V2;
	CHECK_EQ(abisa_verifier_init(&ver, &cfg), -1);
	cfg.versions = ABISA_ACCEPT_V1;
	CHECK_EQ(abisa_verifier_init(&ver, &cfg), 0);
	cfg.crypto = &no_cmac;
	CHECK_EQ(abisa_verifier_init(&ver, &cfg), -1);
	cfg.versions = ABISA_ACCEPT_V2;
	CHECK_EQ(abisa_verifier_init(&ver, &cfg), 0);
	cfg.versions = 0x04;
	cfg.crypto = &crypto;
	CHECK_EQ(abisa_verifier_init(&ver, &cfg), -1);
}

/* Leaving and joining again: the credit starts full, old payloads are still replays. */
static void test_rejoin(void)
{
	struct bench *t = clean(1, 2, AUDIO_VARIED, 0, 200);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);
	struct abisa_stream st = {.broadcast_id = BID, .num_bis = 1, .base_bis_count = 1,
				  .sdu_interval_us = 10000, .pa_interval_us = PA_SLOTS * 10000};

	blackout(t, 150);
	CHECK(abisa_verifier_credit(&ver) <= 2);
	bench_stop(t);
	for (int i = 0; i < 300; i++) {
		slot_ex(t, TX_FRAME, 0, 0); /* the broadcaster goes on unheard */
	}
	abisa_verifier_start(&ver, &st, now_us(t, 0));
	t->running = true;
	CHECK_EQ(abisa_verifier_credit(&ver), 10);
	t->n_ev = 0;
	run(t, 300);
	CHECK_EQ(count_alerts(t), 0);
	CHECK_EQ(c->credit, 10);
	CHECK(t->infos[ABISA_INFO_LOCKED] >= 1);
	/* A payload from before the pause is older than the newest accepted: a replay. */
	rx_pa_ad(t, t->old[(t->n_old - 12) % OLD_ADS], t->old_len[(t->n_old - 12) % OLD_ADS]);
	CHECK_EQ(t->alerts[ABISA_ALERT_REPLAY], 1);
}

int main(void)
{
	CHECK_EQ(abisa_openssl_init(&ossl, &crypto, (const uint8_t *)seed), 0);
	CHECK_EQ(abisa_openssl_public_key((const uint8_t *)seed, pub[0]), 0);

	RUN(test_clean_stream);
	RUN(test_clean_two_bis_and_n);
	RUN(test_join_mid_payload);
	RUN(test_lost_frames);
	RUN(test_two_bis_one_lost);
	RUN(test_pa_lost);
	RUN(test_late_slip_empty);
	RUN(test_late_slip_as_lost);
	RUN(test_pause_empty);
	RUN(test_pause_as_lost);
	RUN(test_altered_frame);
	RUN(test_altered_one_bis);
	RUN(test_extra_frame);
	RUN(test_extra_frame_inside);
	RUN(test_missing_frame);
	RUN(test_missing_payload_frames);
	RUN(test_replay_and_duplicate);
	RUN(test_bad_payloads);
	RUN(test_counter_wrap);
	RUN(test_frozen_pa);
	RUN(test_silence);
	RUN(test_join_in_silence);
	RUN(test_loss_in_silence_before_audio);
	RUN(test_periodic_audio);
	RUN(test_credit_short_blackout);
	RUN(test_credit_long_blackout);
	RUN(test_credit_pa_outage);
	RUN(test_credit_hash_off);
	RUN(test_credit_duty_light);
	RUN(test_credit_duty_heavy);
	RUN(test_credit_cap);
	RUN(test_version_switch);
	RUN(test_accept_v2_only);
	RUN(test_accept_v1_only);
	RUN(test_init_needs_hashes);
	RUN(test_rejoin);

	abisa_openssl_deinit(&ossl);
	return harness_done();
}
