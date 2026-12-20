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
 * The coverage credit's reference: what the version 2 coverage credit of a
 * receiver would be if it knew where every window sits.
 *
 * The verifier has to find each window among the frames it received. This
 * model doesn't: it sees every frame the broadcaster hands to its
 * controller, so when a payload is written it knows which frames each hash
 * covers (it checks the hash against them, so frames altered, left out or
 * put in after hashing are covered by nothing). On the receiver's side it
 * is told what the receiver is told: every ISO event with its status, and
 * every PA report.
 *
 * A window is verified when the receiver got its payload (signed by the
 * trusted key, with the stream's Broadcast ID and newer than the one before)
 * and all 10 of its frames on every BIS. The credit then follows the rule
 * of the specification, in the order the audio plays: it starts at 10, every
 * 10 verified frames add 1 (up to 10), every 10 frames played without a
 * verified hash (received or lost; events without a frame cost nothing) take
 * 1 away. As in the verifier, a frame is accounted for a fixed time after it
 * arrived, by when its payload has come if it ever will.
 *
 * The score compares the gate with it: the credit may only run out when
 * this one (nearly) does, and when this one runs out the gate must close.
 */
#include <stdlib.h>
#include <string.h>

#include "abisa/abisa_crypto.h"
#include "abisa/abisa_wire.h"
#include "sim.h"

#define O_FRAMES 1024u /* frames remembered, a power of 2 */
#define O_PAYS 64u
#define O_SLOTS 512u
#define O_SEARCH 80    /* frames back a window is looked for */
#define O_FPW ABISA_V2_FRAMES_PER_WINDOW
#define O_NONE UINT32_MAX

enum { OS_EMPTY = 0, OS_LOST, OS_PART, OS_FRAME };

struct o_frame {
	uint32_t fid;
	uint32_t pay;  /* the payload that covers it, or O_NONE */
	uint8_t w;     /* ... and its window */
	bool rx;       /* the receiver got it on every BIS */
	uint16_t len[ABISA_MAX_BIS];
	uint8_t d[ABISA_MAX_BIS][ABISA_TX_MAX_SDU];
};

struct o_pay {
	uint32_t id;
	uint32_t ts;
	uint8_t ctr;
	uint8_t n;
	bool rx; /* the receiver accepted it */
	uint32_t start[ABISA_V2_MAX_HASHES]; /* first frame of each window, or O_NONE */
};

struct o_slot {
	uint8_t kind;
	uint32_t fid;
};

struct sim_oracle {
	struct sim_score *sc;
	const struct abisa_crypto *crypto;
	uint8_t pub[ABISA_KEY_LEN];
	uint32_t bid;
	uint8_t num_bis;
	bool v2_only;
	bool verbose;
	int64_t delay; /* slots a frame waits for its hash */

	struct o_frame *frames;
	uint32_t next_fid;
	struct o_pay pays[O_PAYS];
	uint32_t next_pay;

	/* receiver */
	bool running;
	bool active;
	bool have_newest;
	uint32_t newest_ts;
	uint8_t newest_ctr;
	struct o_slot slots[O_SLOTS];
	int64_t n_slots;   /* since the receiver started */
	int64_t acct_next;
	int64_t last_k;
	uint8_t credit;
	uint8_t gain, debt;
	struct oracle_stats st;
};

static struct o_frame *frame(struct sim_oracle *o, uint32_t fid)
{
	struct o_frame *f = &o->frames[fid & (O_FRAMES - 1u)];

	return fid != O_NONE && f->fid == fid && fid < o->next_fid ? f : NULL;
}

struct sim_oracle *oracle_new(const struct sim_cfg *cfg, uint32_t bid,
			      const struct abisa_crypto *crypto, const uint8_t *pub,
			      struct sim_score *sc)
{
	struct sim_oracle *o = calloc(1, sizeof(*o));
	const int64_t n = cfg->v2_windows != 0 ? cfg->v2_windows : 2;
	int64_t ps = cfg->pa_interval_us / 10000;

	if (o == NULL) {
		return NULL;
	}
	o->frames = calloc(O_FRAMES, sizeof(*o->frames));
	if (o->frames == NULL) {
		free(o);
		return NULL;
	}
	for (uint32_t i = 0; i < O_FRAMES; i++) {
		o->frames[i].fid = O_NONE;
	}
	o->sc = sc;
	o->crypto = crypto;
	memcpy(o->pub, pub, ABISA_KEY_LEN);
	o->bid = bid;
	o->num_bis = cfg->num_bis;
	o->v2_only = cfg->rx_versions == ABISA_ACCEPT_V2;
	o->verbose = cfg->verbose > 1;
	/* The verifier's wait (credit_delay() in abisa_track2.c). */
	o->delay = O_FPW * n + 2 * (ps > 0 ? ps : 1) + 16 + 2;
	o->credit = ABISA_V2_CREDIT_MAX;
	o->st.lowest = ABISA_V2_CREDIT_MAX;
	return o;
}

void oracle_free(struct sim_oracle *o)
{
	if (o != NULL) {
		free(o->frames);
		free(o);
	}
}

/* ---- broadcaster ---- */

uint32_t oracle_tx_frame(struct sim_oracle *o, const struct abisa_buf *sdus, uint8_t num_bis)
{
	const uint32_t fid = o->next_fid++;
	struct o_frame *f = &o->frames[fid & (O_FRAMES - 1u)];

	memset(f, 0, sizeof(*f));
	f->fid = fid;
	f->pay = O_NONE;
	for (uint8_t b = 0; b < num_bis && b < ABISA_MAX_BIS; b++) {
		const size_t n = sdus[b].len < ABISA_TX_MAX_SDU ? sdus[b].len : ABISA_TX_MAX_SDU;

		memcpy(f->d[b], sdus[b].p, n);
		f->len[b] = (uint16_t)n;
	}
	return fid;
}

/* Whether the 10 frames from `first` on are what window w of the payload hashes, on every BIS. */
static bool covers(struct sim_oracle *o, const struct abisa_payload *p, unsigned int w,
		   uint32_t first)
{
	const uint8_t nb = p->f.num_bis < o->num_bis ? p->f.num_bis : o->num_bis;

	for (uint8_t b = 0; b < nb; b++) {
		struct abisa_buf parts[O_FPW];
		uint8_t salt[ABISA_V2_SALT_LEN], h[ABISA_V2_HASH_LEN];

		for (unsigned int i = 0; i < O_FPW; i++) {
			const struct o_frame *f = frame(o, first + i);

			if (f == NULL) {
				return false;
			}
			parts[i].p = f->d[b];
			parts[i].len = f->len[b];
		}
		abisa_v2_salt(salt, p->f.broadcast_id, p->f.timestamp, (uint8_t)p->f.counter,
			      (uint8_t)(b + 1u), (uint8_t)w);
		if (abisa_v2_window_hash(o->crypto, salt, parts, h) != 0 ||
		    memcmp(h, abisa_payload_hash(p, b, w), ABISA_V2_HASH_LEN) != 0) {
			return false;
		}
	}
	return true;
}

void oracle_tx_pa(struct sim_oracle *o, const uint8_t *ad, size_t len)
{
	struct abisa_payload p;

	if (len == 0 || abisa_wire_parse(ad, len, &p) != ABISA_WIRE_OK ||
	    p.f.version != ABISA_VERSION_2 || p.f.broadcast_id != o->bid) {
		return;
	}
	for (uint32_t i = 0; i < O_PAYS && i < o->next_pay; i++) {
		const struct o_pay *q = &o->pays[(o->next_pay - 1u - i) % O_PAYS];

		if (q->ts == p.f.timestamp && q->ctr == (uint8_t)p.f.counter) {
			return; /* written before (its lag restamped, or replayed) */
		}
	}
	struct o_pay *q = &o->pays[o->next_pay % O_PAYS];
	const unsigned int n = p.f.hashes_per_bis;

	memset(q, 0, sizeof(*q));
	q->id = o->next_pay++;
	q->ts = p.f.timestamp;
	q->ctr = (uint8_t)p.f.counter;
	q->n = (uint8_t)n;
	/*
	 * The payload was completed with one of the last frames sent: look
	 * for each window from where it should end, going back.
	 */
	for (unsigned int w = 0; w < n; w++) {
		const int64_t base = (int64_t)o->next_fid - (int64_t)O_FPW * (int64_t)(n - w);

		q->start[w] = O_NONE;
		for (int64_t d = 0; d <= O_SEARCH && base - d >= 0; d++) {
			if (covers(o, &p, w, (uint32_t)(base - d))) {
				q->start[w] = (uint32_t)(base - d);
				break;
			}
		}
		for (unsigned int i = 0; q->start[w] != O_NONE && i < O_FPW; i++) {
			struct o_frame *f = frame(o, q->start[w] + i);

			f->pay = q->id;
			f->w = (uint8_t)w;
		}
	}
}

/* ---- receiver ---- */

void oracle_rx_start(struct sim_oracle *o, int64_t t)
{
	o->running = true;
	o->active = o->v2_only;
	o->n_slots = 0;
	o->acct_next = 0;
	o->last_k = -1;
	o->credit = ABISA_V2_CREDIT_MAX;
	o->gain = 0;
	o->debt = 0;
	score_ref_credit(o->sc, t, o->credit);
}

void oracle_rx_stop(struct sim_oracle *o)
{
	o->running = false;
}

static void set_credit(struct sim_oracle *o, int64_t t, uint8_t credit)
{
	o->credit = credit;
	if (credit < o->st.lowest) {
		o->st.lowest = credit;
	}
	if (o->verbose) {
		printf("%9.3f R credit v=%u\n", (double)t / 1e6, (unsigned int)credit);
	}
	score_ref_credit(o->sc, t, credit);
}

/* Whether the frame of slot s sits in a window the receiver can verify. */
static bool slot_verified(struct sim_oracle *o, const struct o_slot *s)
{
	const struct o_frame *f = s->kind == OS_FRAME ? frame(o, s->fid) : NULL;

	if (f == NULL || f->pay == O_NONE) {
		return false;
	}
	const struct o_pay *p = &o->pays[f->pay % O_PAYS];

	if (p->id != f->pay || !p->rx || p->start[f->w] == O_NONE) {
		return false;
	}
	for (unsigned int i = 0; i < O_FPW; i++) {
		const struct o_frame *g = frame(o, p->start[f->w] + i);

		if (g == NULL || !g->rx) {
			return false;
		}
	}
	return true;
}

static void account(struct sim_oracle *o, int64_t t)
{
	for (; o->active && o->acct_next + o->delay < o->n_slots; o->acct_next++) {
		const struct o_slot *s = &o->slots[(uint64_t)o->acct_next % O_SLOTS];

		if (slot_verified(o, s)) {
			o->st.frames_verified++;
			if (++o->gain == O_FPW) {
				o->gain = 0;
				if (o->credit < ABISA_V2_CREDIT_MAX) {
					set_credit(o, t, (uint8_t)(o->credit + 1u));
				}
			}
		} else if (s->kind != OS_EMPTY) {
			o->st.frames_unverified++;
			if (++o->debt == O_FPW) {
				o->debt = 0;
				if (o->credit > 0) {
					set_credit(o, t, (uint8_t)(o->credit - 1u));
					if (o->credit == 0) {
						o->st.ran_out++;
					}
				}
			}
		}
	}
}

static void push_slot(struct sim_oracle *o, uint8_t kind, uint32_t fid)
{
	struct o_slot *s = &o->slots[(uint64_t)o->n_slots % O_SLOTS];

	s->kind = kind;
	s->fid = fid;
	o->n_slots++;
}

void oracle_rx_slot(struct sim_oracle *o, int64_t t, int64_t k, bool data, uint32_t fid,
		    const uint8_t *st)
{
	unsigned int valid = 0, lost = 0;

	if (!o->running) {
		return;
	}
	/* Events the receiver wasn't told of: it takes them for lost. */
	for (int64_t m = o->last_k + 1; o->last_k >= 0 && m < k; m++) {
		push_slot(o, OS_LOST, O_NONE);
	}
	o->last_k = k;
	for (uint8_t b = 0; b < o->num_bis; b++) {
		valid += st[b] == ABISA_SDU_VALID;
		lost += st[b] == ABISA_SDU_LOST;
	}
	if (data && valid == o->num_bis) {
		struct o_frame *f = frame(o, fid);

		if (f != NULL) {
			f->rx = true;
		}
		push_slot(o, OS_FRAME, fid);
	} else {
		push_slot(o, valid > 0 ? OS_PART : (lost > 0 ? OS_LOST : OS_EMPTY), O_NONE);
	}
	account(o, t);
}

void oracle_rx_pa(struct sim_oracle *o, int64_t t, const uint8_t *pa, size_t len)
{
	struct abisa_payload p;
	size_t off = 0, ad_len = 0;

	(void)t;
	if (!o->running || abisa_wire_find(pa, len, &off, &ad_len) != ABISA_WIRE_OK ||
	    abisa_wire_parse(pa + off, ad_len, &p) != ABISA_WIRE_OK ||
	    p.f.version != ABISA_VERSION_2 || p.f.broadcast_id != o->bid ||
	    o->crypto->ed25519_verify(o->crypto->ctx, o->pub, abisa_payload_signed(&p),
				      abisa_payload_signed_len(&p),
				      abisa_payload_signature(&p)) != 0) {
		return;
	}
	const uint8_t ctr = (uint8_t)p.f.counter;

	if (o->have_newest) {
		const uint8_t ahead = (uint8_t)(ctr - o->newest_ctr);

		if (p.f.timestamp < o->newest_ts ||
		    (p.f.timestamp == o->newest_ts && (ahead == 0 || ahead > 127))) {
			return; /* a copy of the newest one, or a replay */
		}
	}
	o->have_newest = true;
	o->newest_ts = p.f.timestamp;
	o->newest_ctr = ctr;
	if (!o->active) {
		/* As the verifier: frames too old for any payload still to come don't count. */
		o->active = true;
		o->acct_next = o->n_slots > o->delay ? o->n_slots - o->delay : 0;
	}
	for (uint32_t i = 0; i < O_PAYS && i < o->next_pay; i++) {
		struct o_pay *q = &o->pays[(o->next_pay - 1u - i) % O_PAYS];

		if (q->ts == p.f.timestamp && q->ctr == ctr) {
			q->rx = true;
			break;
		}
	}
}

const struct oracle_stats *oracle_stats(const struct sim_oracle *o)
{
	return &o->st;
}
