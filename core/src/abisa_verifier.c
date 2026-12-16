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
 * Verifier intake: the slot timeline with its window hashes, and the
 * payload-level checks (parse, repeat, signature, Broadcast ID, replay,
 * frozen PA). Placement and frame-level judgement are in abisa_track.c.
 */
#include <stdlib.h>
#include <string.h>

#include "abisa_verifier_int.h"

#define WST_PENDING 0
#define WST_HASHED 1
#define WST_NONE 2

/* ---- events ---- */

void abisa_v_emit(struct abisa_verifier *v, struct abisa_event *ev)
{
	if (v->cfg.on_event != NULL) {
		v->cfg.on_event(v->cfg.user, ev);
	}
}

static void fill_payload(struct abisa_event *ev, const struct abisa_payload *p)
{
	ev->counter = p->f.counter;
	ev->timestamp = p->f.timestamp;
	ev->lag_field = p->f.lag_field;
	ev->num_bis = p->f.num_bis;
	ev->hashes_per_bis = p->f.hashes_per_bis;
}

void abisa_v_alert(struct abisa_verifier *v, enum abisa_alert a, const struct abisa_payload *p,
		  uint8_t window, int32_t frames, int64_t now_us)
{
	struct abisa_event ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = ABISA_EV_ALERT;
	ev.time_us = now_us;
	ev.alert = a;
	ev.window = window;
	ev.frames = frames;
	if (p != NULL) {
		fill_payload(&ev, p);
	}
	v->counts.alerts[a]++;
	abisa_v_emit(v, &ev);
}

void abisa_v_info(struct abisa_verifier *v, enum abisa_info i, int32_t value, int64_t now_us)
{
	struct abisa_event ev;

	memset(&ev, 0, sizeof(ev));
	ev.type = ABISA_EV_INFO;
	ev.time_us = now_us;
	ev.info = i;
	ev.value = value;
	abisa_v_emit(v, &ev);
}

/*
 * now_us is expected to be monotonic. Differences of 2 times saturate, so
 * that even absurd jumps (an int64 wrap) can't overflow.
 */
int64_t abisa_v_dt(int64_t a, int64_t b)
{
	if (b < 0 && a > INT64_MAX + b) {
		return INT64_MAX;
	}
	if (b > 0 && a < INT64_MIN + b) {
		return INT64_MIN;
	}
	return a - b;
}

/* ---- slot timeline ---- */

static struct abisa_slot_entry *slot_get(struct abisa_verifier *v, int64_t s)
{
	struct abisa_slot_entry *e = &v->slots[(uint64_t)s & (ABISA_HIST - 1)];

	return e->slot == s ? e : NULL;
}

static const struct abisa_slot_entry *slot_cget(const struct abisa_verifier *v, int64_t s)
{
	const struct abisa_slot_entry *e = &v->slots[(uint64_t)s & (ABISA_HIST - 1)];

	return e->slot == s ? e : NULL;
}

static struct abisa_slot_entry *slot_touch(struct abisa_verifier *v, int64_t s)
{
	struct abisa_slot_entry *e = &v->slots[(uint64_t)s & (ABISA_HIST - 1)];

	if (e->slot != s) {
		memset(e, 0, sizeof(*e));
		e->slot = s;
	}
	return e;
}

static bool in_history(const struct abisa_verifier *v, int64_t s)
{
	return v->latest != ABISA_NONE && s >= v->seg_first &&
	       s > v->latest - (int64_t)ABISA_HIST + 8 && s <= v->latest;
}

int abisa_v_slot_kind(const struct abisa_verifier *v, int64_t s)
{
	if (!in_history(v, s)) {
		return K_UNKNOWN;
	}
	const struct abisa_slot_entry *e = slot_cget(v, s);
	bool empty = false, lost = false;

	if (e == NULL) {
		return K_UNKNOWN;
	}
	for (uint8_t b = 0; b < v->stream.num_bis; b++) {
		if (e->st[b] == ABISA_SDU_VALID) {
			return K_FRAME;
		}
		empty |= e->st[b] == ABISA_SDU_EMPTY;
		lost |= e->st[b] == ABISA_SDU_LOST;
	}
	return empty ? K_EMPTY : (lost ? K_LOST : K_UNKNOWN);
}

bool abisa_v_slot_all_valid(const struct abisa_verifier *v, int64_t s)
{
	if (!in_history(v, s)) {
		return false;
	}
	const struct abisa_slot_entry *e = slot_cget(v, s);

	if (e == NULL) {
		return false;
	}
	for (uint8_t b = 0; b < v->stream.num_bis; b++) {
		if (e->st[b] != ABISA_SDU_VALID) {
			return false;
		}
	}
	return true;
}

int abisa_v_win_obs(const struct abisa_verifier *v, uint8_t b, int64_t s, const uint8_t *hash)
{
	if (v->latest == ABISA_NONE || v->last_b[b] == ABISA_NONE || s < v->seg_first ||
	    s <= v->latest - (int64_t)ABISA_HIST + 8) {
		return OBS_NOFRAMES;
	}
	bool lost = false, empty = false, unknown = false;
	int64_t last = v->last_b[b];

	for (int64_t k = s; k < s + (int64_t)ABISA_FRAMES_PER_WINDOW; k++) {
		if (k > last) {
			continue;
		}
		const struct abisa_slot_entry *e = slot_cget(v, k);
		uint8_t st = e != NULL ? e->st[b] : ABISA_SDU_UNKNOWN;

		lost |= st == ABISA_SDU_LOST;
		empty |= st == ABISA_SDU_EMPTY;
		unknown |= st == ABISA_SDU_UNKNOWN;
	}
	if (lost) {
		return OBS_LOSS;
	}
	if (empty) {
		return OBS_EMPTY;
	}
	if (unknown) {
		return OBS_NOFRAMES;
	}
	if (s + (int64_t)ABISA_FRAMES_PER_WINDOW - 1 > last) {
		return OBS_PENDING;
	}
	const struct abisa_slot_entry *e = slot_cget(v, s);

	if (e == NULL || e->wst[b] != WST_HASHED) {
		return OBS_NOFRAMES;
	}
	return memcmp(e->h[b], hash, ABISA_HASH_LEN) == 0 ? OBS_MATCH : OBS_MISMATCH;
}

bool abisa_v_win_hash(const struct abisa_verifier *v, uint8_t b, int64_t s,
		     uint8_t out[ABISA_HASH_LEN])
{
	const struct abisa_slot_entry *e = in_history(v, s) ? slot_cget(v, s) : NULL;

	if (e == NULL || e->wst[b] != WST_HASHED) {
		return false;
	}
	memcpy(out, e->h[b], ABISA_HASH_LEN);
	return true;
}

bool abisa_verifier_window_hash(const struct abisa_verifier *v, uint8_t bis, int64_t slot,
			       uint8_t out[ABISA_HASH_LEN])
{
	if (v == NULL || out == NULL || bis >= v->stream.num_bis) {
		return false;
	}
	return abisa_v_win_hash(v, bis, slot, out);
}

int abisa_v_win_empty(const struct abisa_verifier *v, uint8_t b, int64_t s)
{
	int n = 0;

	for (int64_t k = s; k < s + (int64_t)ABISA_FRAMES_PER_WINDOW; k++) {
		const struct abisa_slot_entry *e = in_history(v, k) ? slot_cget(v, k) : NULL;

		n += e != NULL && e->st[b] == ABISA_SDU_EMPTY;
	}
	return n;
}

int64_t abisa_v_min_last(const struct abisa_verifier *v)
{
	int64_t m = ABISA_NONE;

	for (uint8_t b = 0; b < v->stream.num_bis; b++) {
		if (v->last_b[b] == ABISA_NONE) {
			return ABISA_NONE;
		}
		if (m == ABISA_NONE || v->last_b[b] < m) {
			m = v->last_b[b];
		}
	}
	return m;
}

static void hash_window(struct abisa_verifier *v, uint8_t b, int64_t w)
{
	struct abisa_slot_entry *we = slot_get(v, w);
	struct abisa_buf parts[ABISA_FRAMES_PER_WINDOW];
	struct abisa_sdu_ring *r = &v->ring[b];

	if (we == NULL) {
		return;
	}
	for (unsigned int k = 0; k < ABISA_FRAMES_PER_WINDOW; k++) {
		int64_t s = w + (int64_t)k;
		const struct abisa_slot_entry *e = slot_get(v, s);
		unsigned int ri = (unsigned int)((uint64_t)s & 7u);

		if (e == NULL || e->st[b] != ABISA_SDU_VALID || r->slot[ri] != s) {
			we->wst[b] = WST_NONE;
			return;
		}
		parts[k].p = r->data[ri];
		parts[k].len = r->len[ri];
	}
	if (v->cfg.crypto->cmac4(v->cfg.crypto->ctx, parts, ABISA_FRAMES_PER_WINDOW, we->h[b]) !=
	    0) {
		we->wst[b] = WST_NONE;
		return;
	}
	we->wst[b] = WST_HASHED;
}

static void put_status(struct abisa_verifier *v, uint8_t b, int64_t s, enum abisa_sdu_status st,
		       const uint8_t *sdu, size_t len)
{
	struct abisa_slot_entry *e = slot_touch(v, s);

	e->st[b] = (uint8_t)st;
	if (st == ABISA_SDU_VALID) {
		unsigned int ri = (unsigned int)((uint64_t)s & 7u);

		v->ring[b].slot[ri] = s;
		v->ring[b].len[ri] = (uint16_t)len;
		memcpy(v->ring[b].data[ri], sdu, len);
	}
	if (s - 4 >= v->seg_first) {
		hash_window(v, b, s - 4);
	}
}

static int64_t frozen_end(const struct abisa_verifier *v);

static void start_segment(struct abisa_verifier *v, int64_t s)
{
	v->seg_first = s;
	v->frozen_evicted_frames = 0;
	v->frozen_evicted_to = ABISA_NONE;
	for (uint8_t b = 0; b < ABISA_MAX_BIS; b++) {
		v->last_b[b] = ABISA_NONE;
	}
}

/*
 * Account for K_FRAME slots strictly after frozen_end(v) that are about to
 * scroll out of the ABISA_HIST window when v->latest advances to new_latest.
 * Must be called while v->latest and v->slots[] still hold the pre-advance state.
 */
static void frozen_account_evicted(struct abisa_verifier *v, int64_t new_latest)
{
	if (!v->have_newest || v->latest == ABISA_NONE || new_latest <= v->latest) {
		return;
	}
	int64_t end = frozen_end(v);

	if (end == ABISA_NONE) {
		return;
	}
	int64_t new_lo = new_latest - (int64_t)ABISA_HIST + 8;

	if (new_lo <= end) {
		return;
	}
	int64_t a = end + 1;
	int64_t old_lo = v->latest - (int64_t)ABISA_HIST + 8;

	if (v->frozen_evicted_to != ABISA_NONE && v->frozen_evicted_to + 1 > a) {
		a = v->frozen_evicted_to + 1;
	}
	if (old_lo + 1 > a) {
		a = old_lo + 1;
	}
	int64_t b = new_lo < v->latest ? new_lo : v->latest;

	for (int64_t k = a; k <= b; k++) {
		if (abisa_v_slot_kind(v, k) == K_FRAME && v->frozen_evicted_frames < INT32_MAX) {
			v->frozen_evicted_frames++;
		}
	}
	/* Any gap slots in (v->latest .. new_lo] are LOST, not K_FRAME. */
	v->frozen_evicted_to = new_lo;
}

static int64_t map_slot(struct abisa_verifier *v, uint16_t seq, bool ts_valid, uint32_t ts,
			int64_t now_us)
{
	const int64_t iv = v->stream.sdu_interval_us;

	if (v->ep_started) {
		int16_t d = (int16_t)(uint16_t)(seq - v->ep_seq);
		bool ok = d >= -64 && d <= 3000;

		if (ok && d != 0 && ts_valid && v->ep_ts_valid) {
			int64_t dt = (int32_t)(ts - v->ep_ts);

			if (llabs(dt - (int64_t)d * iv) > iv / 2) {
				ok = false;
			}
		}
		if (ok) {
			int64_t s = v->ep_slot + d;

			if (d > 0) {
				v->ep_seq = seq;
				v->ep_slot = s;
				v->ep_ts = ts;
				v->ep_ts_valid = ts_valid;
			}
			return s;
		}
	}
	/* New epoch: a first SDU, or a jump in sequence numbers or timestamps. */
	int64_t s;

	if (v->latest == ABISA_NONE) {
		s = (int64_t)1 << 24;
	} else {
		int64_t dt = abisa_v_dt(now_us, v->latest_us);
		int64_t steps;

		if (dt > ((int64_t)1 << 40)) {
			dt = (int64_t)1 << 40;
		}
		steps = dt <= 0 ? 1 : (dt + iv / 2) / iv;
		if (steps < 1) {
			steps = 1;
		}
		s = v->latest > INT64_MAX - steps ? INT64_MAX : v->latest + steps;
	}
	bool was_started = v->ep_started;

	v->ep_started = true;
	v->ep_seq = seq;
	v->ep_slot = s;
	v->ep_ts = ts;
	v->ep_ts_valid = ts_valid;
	start_segment(v, s);
	if (was_started) {
		abisa_track_segment_break(v, now_us);
	}
	return s;
}

void abisa_rx_sdu(struct abisa_verifier *v, uint8_t bis, uint16_t seq_num, bool ts_valid,
		 uint32_t ts_us, enum abisa_sdu_status status, const uint8_t *sdu, size_t len,
		 int64_t now_us)
{
	if (!v->running || bis >= v->stream.num_bis) {
		return;
	}
	if (status == ABISA_SDU_VALID && (len == 0 || len > ABISA_MAX_SDU || sdu == NULL)) {
		status = len == 0 ? ABISA_SDU_EMPTY : ABISA_SDU_LOST;
	}
	int64_t s = map_slot(v, seq_num, ts_valid, ts_us, now_us);

	if (v->last_b[bis] != ABISA_NONE && s <= v->last_b[bis]) {
		return; /* duplicate or late */
	}
	if (v->latest != ABISA_NONE && s > v->latest) {
		frozen_account_evicted(v, s);
	}
	if (v->last_b[bis] != ABISA_NONE) {
		int64_t from = v->last_b[bis] + 1;

		if (from < s - (int64_t)ABISA_HIST + 1) {
			from = s - (int64_t)ABISA_HIST + 1;
		}
		for (int64_t k = from; k < s; k++) {
			put_status(v, bis, k, ABISA_SDU_LOST, NULL, 0);
		}
	}
	put_status(v, bis, s, status, sdu, len);
	v->last_b[bis] = s;
	if (v->latest == ABISA_NONE || s > v->latest) {
		v->latest = s;
		v->latest_us = now_us;
	}
	abisa_track_frames(v, now_us);
}

/* ---- PA log ---- */

static int64_t est_slot(const struct abisa_verifier *v, int64_t now_us)
{
	if (v->latest == ABISA_NONE) {
		return ABISA_NONE;
	}
	int64_t iv = v->stream.sdu_interval_us;
	int64_t d = abisa_v_dt(now_us, v->latest_us);

	if (d > ((int64_t)1 << 40)) {
		d = (int64_t)1 << 40;
	}
	if (d <= 0) {
		return v->latest;
	}
	int64_t steps = (d + iv / 2) / iv;

	return v->latest > INT64_MAX - steps ? INT64_MAX : v->latest + steps;
}

static const struct abisa_pa_rec *pa_rec(const struct abisa_verifier *v, unsigned int age)
{
	/* age 0 = newest */
	return &v->pa_log[(v->pa_head + ABISA_PA_LOG - 1u - age) % ABISA_PA_LOG];
}

static uint8_t missed_pa(const struct abisa_verifier *v, int64_t now_us)
{
	if (v->pa_n == 0) {
		return 0;
	}
	int64_t gap = abisa_v_dt(now_us, pa_rec(v, 0)->time_us);
	int64_t pa = v->stream.pa_interval_us;

	if (gap <= pa + pa / 2) {
		return 0;
	}
	if (gap >= 21 * pa) {
		return 20;
	}
	int64_t m = (gap + pa / 2) / pa - 1;

	return (uint8_t)(m > 20 ? 20 : m);
}

static void pa_log_add(struct abisa_verifier *v, int64_t slot, int64_t now_us, uint8_t kind)
{
	struct abisa_pa_rec *r = &v->pa_log[v->pa_head];

	r->slot = slot;
	r->time_us = now_us;
	r->kind = kind;
	v->pa_head = (uint8_t)((v->pa_head + 1u) % ABISA_PA_LOG);
	if (v->pa_n < ABISA_PA_LOG) {
		v->pa_n++;
	}
}

/*
 * Were ABISA payloads on air, and seen, over slots a..b? False if hashing
 * may have been off in between: a placeholder or a PA without ABISA was
 * seen, or more than max_missed PA reports in a row are missing.
 */
bool abisa_v_pa_observed(const struct abisa_verifier *v, int64_t a, int64_t b, int max_missed)
{
	int64_t pa_slots = v->stream.pa_interval_us / v->stream.sdu_interval_us;

	if (pa_slots < 1) {
		pa_slots = 1;
	}
	int64_t kind_gap = pa_slots + pa_slots / 2 + 1;
	int64_t max_gap = pa_slots * (max_missed + 1) + pa_slots / 2 + 1;
	int64_t newer = ABISA_NONE;

	for (unsigned int age = 0; age < v->pa_n; age++) {
		const struct abisa_pa_rec *r = pa_rec(v, age);

		if (r->slot == ABISA_NONE) {
			return false;
		}
		if (newer == ABISA_NONE) {
			if (r->slot < b) {
				return false; /* nothing seen after the span yet */
			}
		} else if (newer - r->slot > max_gap && newer >= a) {
			return false; /* a hole in PA reception over the span */
		}
		if (r->slot <= b + kind_gap && r->kind != PK_ABISA) {
			return false; /* hashing off, malformed, or no ABISA during the span */
		}
		if (r->slot <= a) {
			return true;
		}
		newer = r->slot;
	}
	return false;
}

/* ---- replay memory ---- */

static struct abisa_replay *replay_entry(struct abisa_verifier *v, uint32_t bid, int64_t now_us,
					bool create)
{
	const int64_t forget = (int64_t)v->cfg.replay_forget_s * 1000000;
	struct abisa_replay *lru = NULL;

	for (unsigned int i = 0; i < ABISA_REPLAY_IDS; i++) {
		struct abisa_replay *e = &v->replay[i];

		if (e->used && abisa_v_dt(now_us, e->last_us) > forget) {
			e->used = false;
		}
	}
	for (unsigned int i = 0; i < ABISA_REPLAY_IDS; i++) {
		if (v->replay[i].used && v->replay[i].bid == bid) {
			return &v->replay[i];
		}
	}
	if (!create) {
		return NULL;
	}
	for (unsigned int i = 0; i < ABISA_REPLAY_IDS; i++) {
		struct abisa_replay *e = &v->replay[i];

		if (!e->used) {
			lru = e;
			break;
		}
		if (lru == NULL || e->last_us < lru->last_us) {
			lru = e;
		}
	}
	memset(lru, 0, sizeof(*lru));
	lru->used = true;
	lru->bid = bid;
	return lru;
}

enum {
	RP_NEW = 0,
	RP_REPLAY,
	RP_BACK,    /* new, but the counter went back: a broadcaster restart? */
	RP_REPEAT,  /* the newest accepted payload again, e.g. after a restart of ours */
};

/*
 * Only superseded payloads are replays: the newest accepted one may still be
 * on air after we resynced. A payload with a signature we haven't seen, the
 * newest timestamp and a counter that isn't ahead is a restart, not a replay
 * (a replayed payload we never saw would be stale anyway).
 */
static int replay_check(struct abisa_verifier *v, const struct abisa_payload *p, int64_t now_us)
{
	struct abisa_replay *e = replay_entry(v, p->f.broadcast_id, now_us, false);
	const uint8_t *sig = abisa_payload_signature(p);

	if (e == NULL || e->n == 0) {
		return RP_NEW;
	}
	if (e->have_last && memcmp(e->last_sig, sig, 8) == 0) {
		return RP_REPEAT;
	}
	for (unsigned int i = 0; i < e->n; i++) {
		if (memcmp(e->digest[i], sig, 8) == 0) {
			return RP_REPLAY;
		}
	}
	int16_t d = (int16_t)(uint16_t)(p->f.counter - e->ctr_max);

	if (p->f.timestamp < e->ts_max) {
		return RP_REPLAY;
	}
	return d <= 0 ? RP_BACK : RP_NEW;
}

static void replay_update(struct abisa_verifier *v, const struct abisa_payload *p, int64_t now_us)
{
	struct abisa_replay *e = replay_entry(v, p->f.broadcast_id, now_us, true);

	if (e->n == 0 || p->f.timestamp >= e->ts_max) {
		e->ts_max = p->f.timestamp;
		e->ctr_max = p->f.counter;
	}
	memcpy(e->digest[e->head], abisa_payload_signature(p), 8);
	memcpy(e->last_sig, abisa_payload_signature(p), 8);
	e->have_last = true;
	e->head = (uint8_t)((e->head + 1u) % ABISA_REPLAY_DIGESTS);
	if (e->n < ABISA_REPLAY_DIGESTS) {
		e->n++;
	}
	e->last_us = now_us;
}

/* ---- payload intake ---- */

static bool rejected_before(struct abisa_verifier *v, enum abisa_alert kind,
			    const uint8_t *ad, size_t len)
{
	if (len > sizeof(v->rejected_ad)) {
		v->have_rejected = false;
		v->rejected_len = 0;
		v->rejected_kind = ABISA_ALERT_NONE;
		return false;
	}
	if (v->have_rejected && v->rejected_kind == (uint8_t)kind &&
	    v->rejected_len == (uint16_t)len &&
	    (len == 0 || memcmp(v->rejected_ad, ad, len) == 0)) {
		return true;
	}
	v->have_rejected = true;
	v->rejected_kind = (uint8_t)kind;
	v->rejected_len = (uint16_t)len;
	if (len > 0) {
		memcpy(v->rejected_ad, ad, len);
	}
	return false;
}

static int64_t frozen_end(const struct abisa_verifier *v)
{
	const struct abisa_payload *p = &v->newest;
	int64_t iv = v->stream.sdu_interval_us;
	int64_t end = v->newest_end;

	if (v->newest_t_slot != ABISA_NONE) {
		/*
		 * The latest its newest frame can be: it was written before it
		 * arrived, lag frames after that frame. Not placed, or placed
		 * earlier than writing and PA delays allow (periodic audio can
		 * place a payload a period early): take that bound.
		 */
		int64_t hi = v->newest_t_slot + 2;
		int64_t pa = (v->stream.pa_interval_us + iv - 1) / iv;

		if (abisa_lag_present(p->f.lag_field)) {
			hi -= p->f.lag_field & ABISA_LAG_MASK;
		}
		if (end == ABISA_NONE || end < hi - 2 * pa - 6) {
			end = hi;
		}
	}
	return end;
}

static void frozen_check(struct abisa_verifier *v, int64_t now_us)
{
	if (!v->have_newest || v->newest_frozen_alerted || v->latest == ABISA_NONE) {
		return;
	}
	const struct abisa_payload *p = &v->newest;
	int64_t iv = v->stream.sdu_interval_us;
	int64_t end = frozen_end(v);

	if (end == ABISA_NONE) {
		return;
	}
	int64_t thr = (int64_t)ABISA_FRAMES_PER_WINDOW * p->f.hashes_per_bis +
		      2 * ((v->stream.pa_interval_us + iv - 1) / iv) +
		      ((int64_t)v->cfg.frozen_margin_ms * 1000 + iv - 1) / iv;
	int64_t from = end + 1;
	int64_t frames = 0;

	if (v->frozen_evicted_to != ABISA_NONE && v->frozen_evicted_to >= from) {
		frames = v->frozen_evicted_frames;
		from = v->frozen_evicted_to + 1;
	}
	if (from < v->latest - (int64_t)ABISA_HIST + 9) {
		from = v->latest - (int64_t)ABISA_HIST + 9;
	}
	for (int64_t s = from; s <= v->latest; s++) {
		frames += abisa_v_slot_kind(v, s) == K_FRAME;
	}
	if (frames >= thr) {
		v->newest_frozen_alerted = true;
		abisa_v_alert(v, ABISA_ALERT_FROZEN_PA, p, 0,
			     (int32_t)(frames > INT32_MAX ? INT32_MAX : frames), now_us);
	}
}

static void pa_state_change(struct abisa_verifier *v, uint8_t kind, int64_t now_us)
{
	if (kind == v->pa_state) {
		return;
	}
	v->pa_state = kind;
	switch (kind) {
	case PK_PLACEHOLDER:
		abisa_v_info(v, ABISA_INFO_HASH_OFF, 0, now_us);
		abisa_track_segment_break(v, now_us);
		break;
	case PK_NOT_ABISA:
		abisa_v_info(v, ABISA_INFO_NO_ABISA, 0, now_us);
		abisa_track_segment_break(v, now_us);
		break;
	case PK_UNSUPPORTED:
		abisa_v_info(v, ABISA_INFO_UNSUPPORTED, 0, now_us);
		abisa_track_segment_break(v, now_us);
		break;
	default:
		break;
	}
}

void abisa_rx_pa(struct abisa_verifier *v, const uint8_t *pa, size_t len, int64_t now_us)
{
	struct abisa_payload p;
	size_t off = 0, alen = 0;

	if (!v->running) {
		return;
	}
	int64_t t_slot = est_slot(v, now_us);
	uint8_t missed = missed_pa(v, now_us);
	enum abisa_wire_result r = abisa_wire_find(pa, len, &off, &alen);

	if (r == ABISA_WIRE_OK) {
		r = abisa_wire_parse(pa + off, alen, &p);
	}
	uint8_t kind;

	switch (r) {
	case ABISA_WIRE_OK:
		kind = PK_ABISA;
		break;
	case ABISA_WIRE_PLACEHOLDER:
		kind = PK_PLACEHOLDER;
		break;
	case ABISA_WIRE_NOT_ABISA:
		kind = PK_NOT_ABISA;
		break;
	case ABISA_WIRE_UNSUPPORTED_VERSION:
		kind = PK_UNSUPPORTED;
		break;
	default:
		kind = PK_MALFORMED;
		break;
	}
	pa_log_add(v, t_slot, now_us, kind);
	if (kind == PK_MALFORMED) {
		if (!rejected_before(v, ABISA_ALERT_MALFORMED, pa + off, alen)) {
			abisa_v_alert(v, ABISA_ALERT_MALFORMED, NULL, 0, (int32_t)r, now_us);
		}
		return;
	}
	if (kind != PK_ABISA) {
		pa_state_change(v, kind, now_us);
		return;
	}
	if (v->have_newest && p.ad_len == v->newest.ad_len &&
	    memcmp(p.ad, v->newest.ad, p.ad_len) == 0) {
		pa_state_change(v, PK_ABISA, now_us);
		v->counts.repeats++;
		frozen_check(v, now_us);
		return;
	}
	if (v->last_bad_sig_len != 0u && p.ad_len == v->last_bad_sig_len &&
	    memcmp(p.ad, v->last_bad_sig_ad, p.ad_len) == 0) {
		return;
	}
	int k = abisa_verify_ad(v->cfg.crypto, v->cfg.keys, v->cfg.num_keys, p.ad, p.ad_len);

	if (k < 0) {
		if (k == -1) {
			v->crypto_err_reported = false;
			memcpy(v->last_bad_sig_ad, p.ad, p.ad_len);
			v->last_bad_sig_len = p.ad_len;
			if (!rejected_before(v, ABISA_ALERT_SIGNATURE, p.ad, p.ad_len)) {
				abisa_v_alert(v, ABISA_ALERT_SIGNATURE, &p, 0, 0, now_us);
			}
		} else if (!v->crypto_err_reported) {
			v->crypto_err_reported = true;
			abisa_v_info(v, ABISA_INFO_CRYPTO_ERROR, k, now_us);
		}
		return;
	}
	v->crypto_err_reported = false;
	v->last_bad_sig_len = 0;
	pa_state_change(v, PK_ABISA, now_us);
	if (p.f.broadcast_id != v->stream.broadcast_id) {
		if (!rejected_before(v, ABISA_ALERT_BROADCAST_ID, p.ad, p.ad_len)) {
			abisa_v_alert(v, ABISA_ALERT_BROADCAST_ID, &p, 0, 0, now_us);
		}
		return;
	}
	if (p.f.num_bis > v->stream.base_bis_count) {
		if (!rejected_before(v, ABISA_ALERT_MALFORMED, p.ad, p.ad_len)) {
			abisa_v_alert(v, ABISA_ALERT_MALFORMED, &p, 0, -1, now_us);
		}
		return;
	}
	int rc = replay_check(v, &p, now_us);

	if (rc == RP_REPLAY) {
		if (!rejected_before(v, ABISA_ALERT_REPLAY, p.ad, p.ad_len)) {
			abisa_v_alert(v, ABISA_ALERT_REPLAY, &p, 0, 0, now_us);
		}
		return;
	}
	if (rc == RP_REPEAT) {
		/* Seen before we (re)started: still on air, its frames are gone. */
		v->counts.repeats++;
		if (!v->have_newest) {
			v->newest = p;
			v->newest_ctr = ((int64_t)1 << 32) + p.f.counter;
			v->have_newest = true;
			v->newest_frozen_alerted = false;
			v->newest_t_slot = t_slot;
			v->newest_end = ABISA_NONE;
			v->frozen_evicted_frames = 0;
			v->frozen_evicted_to = ABISA_NONE;
		}
		frozen_check(v, now_us);
		return;
	}
	replay_update(v, &p, now_us);

	/* Unwrap the 16-bit counter against the newest accepted payload. */
	int64_t ctr;

	if (v->have_newest) {
		int16_t d = (int16_t)(uint16_t)(p.f.counter - v->newest.f.counter);

		if (rc == RP_NEW && d > 0) {
			ctr = v->newest_ctr + d;
			if (d > 1) {
				abisa_v_info(v, ABISA_INFO_COUNTER_JUMP, d - 1, now_us);
			}
		} else {
			abisa_v_info(v, ABISA_INFO_COUNTER_BACK, 0, now_us);
			abisa_track_segment_break(v, now_us);
			ctr = v->newest_ctr + 65536 + 1;
		}
	} else {
		ctr = ((int64_t)1 << 32) + p.f.counter;
	}
	v->newest = p;
	v->newest_ctr = ctr;
	v->have_newest = true;
	v->newest_frozen_alerted = false;
	v->newest_t_slot = t_slot;
	v->newest_end = ABISA_NONE;
	v->frozen_evicted_frames = 0;
	v->frozen_evicted_to = ABISA_NONE;
	v->counts.payloads++;
	abisa_track_new(v, &p, ctr, t_slot, missed, now_us);
}

void abisa_rx_tick(struct abisa_verifier *v, int64_t now_us)
{
	if (v->running) {
		abisa_track_deadlines(v, now_us);
	}
}

/* ---- lifecycle ---- */

int abisa_verifier_init(struct abisa_verifier *v, const struct abisa_verifier_cfg *cfg)
{
	if (cfg->crypto == NULL || cfg->crypto->cmac4 == NULL ||
	    cfg->crypto->ed25519_verify == NULL || cfg->num_keys > ABISA_MAX_KEYS) {
		return -1;
	}
	memset(v, 0, sizeof(*v));
	v->cfg = *cfg;
	if (v->cfg.frozen_margin_ms == 0) {
		v->cfg.frozen_margin_ms = 200;
	}
	if (v->cfg.deadline_ms == 0) {
		v->cfg.deadline_ms = 400;
	}
	if (v->cfg.max_slip == 0) {
		v->cfg.max_slip = 2;
	}
	if (v->cfg.slips_per_s == 0) {
		v->cfg.slips_per_s = 2;
	}
	if (v->cfg.unplaced_to_tamper == 0) {
		v->cfg.unplaced_to_tamper = 2;
	}
	if (v->cfg.replay_forget_s == 0) {
		v->cfg.replay_forget_s = 12u * 3600u;
	}
	v->counts.first_ok_us = -1;
	return 0;
}

void abisa_verifier_start(struct abisa_verifier *v, const struct abisa_stream *s, int64_t now_us)
{
	(void)now_us;
	v->stream = *s;
	if (v->stream.num_bis > ABISA_MAX_BIS) {
		v->stream.num_bis = ABISA_MAX_BIS;
	}
	if (v->stream.sdu_interval_us == 0) {
		v->stream.sdu_interval_us = 10000;
	}
	if (v->stream.pa_interval_us == 0) {
		v->stream.pa_interval_us = 100000;
	}
	for (unsigned int i = 0; i < ABISA_HIST; i++) {
		memset(&v->slots[i], 0, sizeof(v->slots[i]));
		v->slots[i].slot = ABISA_NONE;
	}
	for (unsigned int b = 0; b < ABISA_MAX_BIS; b++) {
		for (unsigned int i = 0; i < 8; i++) {
			v->ring[b].slot[i] = ABISA_NONE;
		}
		v->last_b[b] = ABISA_NONE;
	}
	v->latest = ABISA_NONE;
	v->latest_us = 0;
	v->seg_first = ABISA_NONE;
	v->ep_started = false;
	v->pa_head = 0;
	v->pa_n = 0;
	v->pa_state = PK_NONE;
	v->have_newest = false;
	v->newest_end = ABISA_NONE;
	v->newest_t_slot = ABISA_NONE;
	v->frozen_evicted_frames = 0;
	v->frozen_evicted_to = ABISA_NONE;
	v->have_rejected = false;
	v->rejected_len = 0;
	v->rejected_kind = ABISA_ALERT_NONE;
	v->last_bad_sig_len = 0;
	v->crypto_err_reported = false;
	abisa_track_clear(v);
	v->running = true;
}

void abisa_verifier_stop(struct abisa_verifier *v, int64_t now_us)
{
	if (v->running) {
		abisa_track_finalize_all(v, now_us);
		v->running = false;
	}
}

void abisa_verifier_reset(struct abisa_verifier *v)
{
	memset(&v->counts, 0, sizeof(v->counts));
	v->counts.first_ok_us = -1;
	memset(v->replay, 0, sizeof(v->replay));
	v->have_rejected = false;
	v->rejected_len = 0;
	v->rejected_kind = ABISA_ALERT_NONE;
	v->newest_frozen_alerted = false;
	v->last_bad_sig_len = 0;
	v->crypto_err_reported = false;
}

const struct abisa_counts *abisa_verifier_counts(const struct abisa_verifier *v)
{
	return &v->counts;
}

/* ---- names ---- */

const char *abisa_hash_result_str(enum abisa_hash_result r)
{
	static const char *const names[ABISA_H_COUNT] = {
		"pending", "ok", "tamper", "loss", "slip", "gap",
		"noframes", "ambiguous", "unresolved", "unplaced", "unsupported",
	};
	return (unsigned int)r < ABISA_H_COUNT ? names[r] : "?";
}

char abisa_hash_result_char(enum abisa_hash_result r)
{
	static const char chars[ABISA_H_COUNT + 1] = "?OXLSGNAUPB";

	return (unsigned int)r < ABISA_H_COUNT ? chars[r] : '?';
}

const char *abisa_alert_str(enum abisa_alert a)
{
	static const char *const names[ABISA_ALERT_COUNT] = {
		"none", "altered", "extra_frames", "missing_frames", "frozen_pa",
		"replay", "signature", "broadcast_id", "malformed", "unplaceable",
	};
	return (unsigned int)a < ABISA_ALERT_COUNT ? names[a] : "?";
}

const char *abisa_info_str(enum abisa_info i)
{
	static const char *const names[ABISA_INFO_COUNT] = {
		"hash_off", "no_abisa", "unsupported", "locked", "ambiguous", "unlocked",
		"slip", "slip_anomaly", "gap", "counter_jump", "stale", "counter_back",
		"lag_mismatch", "crypto_err",
	};
	return (unsigned int)i < ABISA_INFO_COUNT ? names[i] : "?";
}
