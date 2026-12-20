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
 * Verifier tracking for version 2 payloads, and the coverage credit.
 *
 * A version 2 hash covers 10 consecutive frames of one BIS and is salted
 * with its payload's Timestamp and Counter, the BIS and the window index. So
 * a hash can't be computed before its payload arrives: the raw frames are
 * kept (abisa_verifier.c) and each window is hashed where it may sit. A hash
 * that matches proves which frames the window holds, whatever else is
 * uncertain.
 *
 * Unanchored (after a join, a break or a long outage) a payload is looked
 * for wherever its arrival time allows. A place is dropped only on a
 * definite mismatch: 10 received frames whose hash differs. Lost frames
 * never drop one. A payload that fits in exactly one place anchors the
 * sequence; one that fits in several (silence, a tone) is verified but
 * leaves the alignment open.
 *
 * Anchored, the counter locks each payload to its place: window g (running
 * payload number x N + window) starts 10 frames after window g - 1. Only
 * events that leave a trace on the receiver move it: an event without a
 * frame (a late slip), or a pause, after which the broadcaster drops the
 * payload it was building and starts a new one with the next frame. A lost
 * slot may have been a frame or such an event, so every reading is tried.
 * When the only places left all mismatch, the frames were altered; a window
 * found elsewhere tells of frames taken out or put in.
 *
 * The coverage credit starts at 10 (1 s). A window verified on every BIS
 * adds 1, up to 10. Each 100ms of frames that play without one (their
 * payload never came, or a frame of the window was lost) takes 1 away;
 * events without a frame cost nothing. At 0 the stream is no longer vouched
 * for. See docs/verifier.md.
 */
#include <string.h>

#include "abisa_verifier_int.h"

#define FPW ((int64_t)ABISA_V2_FRAMES_PER_WINDOW)
/*
 * A payload can arrive this many slots before its newest frame: the
 * broadcaster's controller queues frames for about 100ms, while the periodic
 * advertising data goes out with the next PA event.
 */
#define AHEAD 16
/*
 * Slots without a frame that one window may straddle: late slips, and stalls
 * of the broadcaster's audio of up to 160ms that it didn't treat as a pause.
 */
#define MAX_SKIP 16u
/* Payloads in a row not found where the anchor puts them before it is dropped. */
#define LOST_LIMIT 3u
/* A payload is judged with what has arrived this long after it came. */
#define WAIT_US 600000
/* Slots around a window in which its frames are looked for again (audio that repeats). */
#define REP_NEAR 16
/* Places tried for a window that follows one with lost slots (unanchored). */
#define CHAIN_STARTS 4u

/* A slot's credit state: not accounted for, verified (and counted), or charged. */
enum { ACCT_OPEN = 0, ACCT_VERIFIED, ACCT_COUNTED, ACCT_CHARGED };
enum { W_OK = 0, W_PENDING, W_GAP, W_NOFRAMES };
enum { C_FOUND = 0, C_MIXED, C_REJECTED, C_OPEN, C_PENDING };
enum { L_FOUND = 0, L_REJECTED, L_OPEN, L_NONE };
enum { F_DIFFERS = 0, F_SAME, F_UNSEEN };

/* What a judgement works with. */
struct ctx {
	struct abisa_verifier *v;
	struct abisa_v2_pending *pd;
	int64_t now_us;
	int64_t have; /* newest slot it may use */
	int64_t n;    /* N: windows per BIS */
	uint8_t nb;   /* BISes checked */
};

/* The frames of one window. */
struct win {
	int64_t fs[ABISA_V2_FRAMES_PER_WINDOW]; /* its frame slots */
	int64_t end;          /* the slot after the last one looked at */
	uint8_t n;            /* frame slots found */
	uint8_t st;
	uint8_t skipped;      /* slots without a frame passed over */
	uint8_t skipped_lost; /* ... of which lost: they may have been frames */
	uint8_t after_lost;   /* index of the first frame after the last lost slot passed over */
};

/* The window the alignment hangs on: its index, and the slot after its last frame. */
struct anchor {
	int64_t g;
	int64_t end;
};

/* Places one window may start at. */
struct cset {
	int64_t s[ABISA_V2_MAX_CAND];
	uint8_t n;
	bool open;    /* a place that can't be checked: a lost frame may start the window, or
		       * a long loss hides where the sequence went on */
	bool more;    /* more places than it holds */
	bool pending; /* places beyond the frames received so far */
};

/* Windows counted from a place where the sequence started or restarted. */
struct grid {
	int64_t need; /* frames between that place and the window */
	int64_t f;    /* frames since: received ones, and those of long losses */
	int64_t l;    /* slots of short losses since: frames, or events without one */
};

/* One window of a payload, judged. */
struct wj {
	uint8_t outcome;  /* L_* */
	bool pending;     /* frames it needs haven't come yet */
	bool mismatch;    /* not found, and somewhere it could be the frames differ */
	bool distinct;    /* found, and nowhere else it could be holds the same frames */
	uint8_t skipped;  /* found: slots without a frame inside it */
	int64_t pos;      /* found: its first frame slot */
	int64_t end;      /* found: the slot after its last frame */
	int64_t first;    /* the first place tried, or none */
};

/* A payload placed as a whole. */
struct chain {
	int64_t pos[ABISA_V2_MAX_HASHES];
	uint8_t res[ABISA_V2_MAX_HASHES];
	int matches;      /* hashes that matched */
	int last;         /* last window with a match, -1 if none */
	int64_t last_end; /* the slot after its last frame */
};

static int64_t pa_slots(const struct abisa_verifier *v)
{
	int64_t p = v->stream.pa_interval_us / v->stream.sdu_interval_us;

	return p > 0 ? p : 1;
}

static unsigned int idx(const struct ctx *c, unsigned int b, unsigned int w)
{
	return b * (unsigned int)c->n + w;
}

/* ---- coverage credit ---- */

/*
 * The credit follows the audio in the order it plays. Every slot is
 * accounted for once, credit_delay() slots after it arrived: by then the
 * payload that covers it has come and been judged, if it ever will be.
 * Every 10 verified frames add 1 to the credit (up to 10); every 10 frames
 * without a verified hash take 1 away.
 */

static void credit_note(struct abisa_verifier *v)
{
	v->counts.credit = v->v2_credit;
	if (v->v2_credit < v->counts.credit_min) {
		v->counts.credit_min = v->v2_credit;
	}
}

/* A verified frame. */
static void credit_gain(struct abisa_verifier *v, int64_t now_us)
{
	if (++v->v2_gain < ABISA_V2_FRAMES_PER_WINDOW) {
		return;
	}
	v->v2_gain = 0;
	if (v->v2_credit < ABISA_V2_CREDIT_MAX) {
		v->v2_credit++;
		credit_note(v);
		if (v->v2_credit == 1) {
			/* No longer out: tell, as the way down was told. */
			abisa_v_info(v, ABISA_INFO_CREDIT, v->v2_credit, now_us);
		}
	}
}

/* A frame played that no verified hash covers. */
static void credit_loss(struct abisa_verifier *v, int64_t now_us)
{
	v->counts.frames_unverified++;
	if (++v->v2_debt < ABISA_V2_FRAMES_PER_WINDOW) {
		return;
	}
	v->v2_debt = 0;
	if (v->v2_credit > 0) {
		v->v2_credit--;
		credit_note(v);
		if (v->v2_credit == 0) {
			v->counts.credit_out++;
		}
		abisa_v_info(v, ABISA_INFO_CREDIT, v->v2_credit, now_us);
	}
}

/* Account for slot s: verified, played without a verified hash, or nothing played. */
static void account(struct abisa_verifier *v, int64_t s, int64_t now_us)
{
	struct abisa_slot_entry *e = abisa_v_slot(v, s);

	if (e == NULL) {
		return;
	}
	if (e->acct == ACCT_VERIFIED) {
		e->acct = ACCT_COUNTED;
		credit_gain(v, now_us);
	} else if (e->acct == ACCT_OPEN) {
		const int kind = abisa_v_slot_kind(v, s);

		/* A lost slot may have been a frame (concealed, so played); an empty one wasn't. */
		if (kind == K_FRAME || kind == K_LOST) {
			e->acct = ACCT_CHARGED;
			credit_loss(v, now_us);
		}
	}
}

/* A window verified on every BIS checked: its frames are covered. */
static void verified(struct abisa_verifier *v, const struct win *wn, int64_t now_us)
{
	bool fresh = false;

	for (unsigned int i = 0; i < ABISA_V2_FRAMES_PER_WINDOW; i++) {
		struct abisa_slot_entry *e = abisa_v_slot(v, wn->fs[i]);

		if (e == NULL || e->acct == ACCT_VERIFIED || e->acct == ACCT_COUNTED) {
			continue; /* verified before (several fits in repetitive audio) */
		}
		fresh = true;
		if (e->acct == ACCT_OPEN) {
			e->acct = ACCT_VERIFIED;
			continue;
		}
		/* Charged already (its hash came later than any should): take the charge back. */
		if (v->v2_debt > 0) {
			v->v2_debt--;
		} else if (v->v2_credit < ABISA_V2_CREDIT_MAX) {
			v->v2_credit++;
			v->v2_debt = ABISA_V2_FRAMES_PER_WINDOW - 1u;
			credit_note(v);
		}
		if (v->counts.frames_unverified > 0) {
			v->counts.frames_unverified--;
		}
		e->acct = ACCT_COUNTED;
		credit_gain(v, now_us);
	}
	if (fresh) {
		v->counts.windows_ok++;
	}
}

/*
 * How long a frame waits for its hash, in slots: its payload completes up to
 * 10N - 1 frames later, is on air for 2 PA events at least, and is judged
 * once the frames it may cover are in.
 */
static int64_t credit_delay(const struct abisa_verifier *v)
{
	const int64_t n = v->v2_n != 0 ? v->v2_n : 2;

	return FPW * n + 2 * pa_slots(v) + AHEAD + 2;
}

/* Account for the slots that have waited long enough. */
static void credit_run(struct abisa_verifier *v, int64_t now_us)
{
	if (!v->v2_active || v->latest == ABISA_NONE) {
		return;
	}
	const int64_t limit = v->latest - credit_delay(v);
	const int64_t hist_lo = v->latest - (int64_t)ABISA_HIST + 9;

	if (v->v2_acct_next == ABISA_NONE) {
		v->v2_acct_next = v->seg_first;
	}
	if (v->v2_acct_next < hist_lo) {
		/* Slots that left the history unseen (nothing came for seconds): lost. */
		int64_t gone = hist_lo - v->v2_acct_next;

		for (gone = gone > 100 ? 100 : gone; gone > 0; gone--) {
			credit_loss(v, now_us);
		}
		v->v2_acct_next = hist_lo;
	}
	for (; v->v2_acct_next <= limit; v->v2_acct_next++) {
		account(v, v->v2_acct_next, now_us);
	}
}

/* ---- frames, windows and hashes ---- */

/*
 * Collect the 10 frame slots of a window that starts at or after `start`,
 * passing over slots without a frame.
 */
static void walk(const struct ctx *c, int64_t start, struct win *w)
{
	int64_t s = start;

	w->n = 0;
	w->st = W_OK;
	w->skipped = 0;
	w->skipped_lost = 0;
	w->after_lost = 0;
	while (w->n < ABISA_V2_FRAMES_PER_WINDOW) {
		if (s > c->have) {
			w->st = W_PENDING;
			break;
		}
		const int kind = abisa_v_slot_kind(c->v, s);

		if (kind == K_FRAME) {
			w->fs[w->n++] = s;
		} else if (kind == K_UNKNOWN) {
			w->st = W_NOFRAMES;
			break;
		} else {
			if (w->skipped == MAX_SKIP) {
				w->st = W_GAP;
				break;
			}
			w->skipped++;
			if (kind == K_LOST) {
				w->skipped_lost++;
				w->after_lost = w->n;
			}
		}
		s++;
	}
	w->end = s;
}

/* The raw frames of BIS b in a complete window; false if one wasn't kept. */
static bool frames_of(const struct ctx *c, uint8_t b, const struct win *w, struct abisa_buf *parts)
{
	for (unsigned int i = 0; i < ABISA_V2_FRAMES_PER_WINDOW; i++) {
		uint16_t len = 0;

		parts[i].p = abisa_v_raw(c->v, b, w->fs[i], &len);
		parts[i].len = len;
		if (parts[i].p == NULL) {
			return false;
		}
	}
	return true;
}

static const struct abisa_v2_memo *memo_find(const struct abisa_v2_pending *pd, int64_t slot,
					     unsigned int w, uint8_t b)
{
	for (unsigned int i = 0; i < pd->memo_n; i++) {
		const struct abisa_v2_memo *e = &pd->memo[i];

		if (e->slot == slot && e->w == w && e->bis == b) {
			return e;
		}
	}
	return NULL;
}

static void memo_put(struct abisa_v2_pending *pd, int64_t slot, unsigned int w, uint8_t b, bool eq,
		     const uint8_t *h)
{
	struct abisa_v2_memo *e = &pd->memo[pd->memo_i];

	e->slot = slot;
	e->w = (uint8_t)w;
	e->bis = b;
	e->eq = eq;
	memcpy(e->h, h, ABISA_V2_HASH_LEN);
	pd->memo_i = (uint8_t)((pd->memo_i + 1u) % ABISA_V2_MEMO);
	if (pd->memo_n < ABISA_V2_MEMO) {
		pd->memo_n++;
	}
}

/*
 * A window hashed before with the same salt that holds the same frames
 * (silence, a tone): the same hash, without running SHA-256 again.
 */
static const struct abisa_v2_memo *memo_same(const struct ctx *c, unsigned int w, uint8_t b,
					     const struct abisa_buf *parts)
{
	for (unsigned int i = 0; i < c->pd->memo_n; i++) {
		const struct abisa_v2_memo *e = &c->pd->memo[i];
		struct abisa_buf other[ABISA_V2_FRAMES_PER_WINDOW];
		struct win o;
		bool same = true;

		if (e->w != w || e->bis != b) {
			continue;
		}
		walk(c, e->slot, &o);
		if (o.st != W_OK || !frames_of(c, b, &o, other)) {
			continue;
		}
		for (unsigned int k = 0; same && k < ABISA_V2_FRAMES_PER_WINDOW; k++) {
			same = other[k].len == parts[k].len &&
			       memcmp(other[k].p, parts[k].p, parts[k].len) == 0;
		}
		if (same) {
			return e;
		}
	}
	return NULL;
}

/*
 * The hash of window w of BIS b over the frames of wn, and whether it equals
 * the payload's. False if the frames weren't kept or the backend failed.
 */
static bool win_hash(const struct ctx *c, unsigned int w, uint8_t b, const struct win *wn,
		     uint8_t h[ABISA_V2_HASH_LEN], bool *eq)
{
	struct abisa_verifier *v = c->v;
	struct abisa_v2_pending *pd = c->pd;
	struct abisa_buf parts[ABISA_V2_FRAMES_PER_WINDOW];
	uint8_t salt[ABISA_V2_SALT_LEN];
	const struct abisa_v2_memo *e = memo_find(pd, wn->fs[0], w, b);

	if (e != NULL) {
		memcpy(h, e->h, ABISA_V2_HASH_LEN);
		*eq = e->eq;
		return true;
	}
	if (!frames_of(c, b, wn, parts)) {
		return false;
	}
	e = memo_same(c, w, b, parts);
	if (e != NULL) {
		memcpy(h, e->h, ABISA_V2_HASH_LEN);
		*eq = e->eq;
		memo_put(pd, wn->fs[0], w, b, *eq, h);
		return true;
	}
	abisa_v2_salt(salt, pd->p.f.broadcast_id, pd->p.f.timestamp, (uint8_t)pd->p.f.counter,
		      (uint8_t)(b + 1u), (uint8_t)w);
	const int rc = abisa_v2_window_hash(v->cfg.crypto, salt, parts, h);

	if (rc != 0) {
		if (!v->crypto_err_reported) {
			v->crypto_err_reported = true;
			abisa_v_info(v, ABISA_INFO_CRYPTO_ERROR, rc, c->now_us);
		}
		return false;
	}
	v->v2_hashes++;
	*eq = memcmp(h, abisa_payload_hash(&pd->p, b, w), ABISA_V2_HASH_LEN) == 0;
	memo_put(pd, wn->fs[0], w, b, *eq, h);
	return true;
}

/* What the frames of wn say about hash (b, w). */
static int win_obs(const struct ctx *c, unsigned int w, uint8_t b, const struct win *wn)
{
	uint8_t h[ABISA_V2_HASH_LEN];
	bool lost = false, none = false, eq = false;

	switch (wn->st) {
	case W_PENDING:
		return OBS_PENDING;
	case W_GAP:
		return OBS_EMPTY;
	case W_NOFRAMES:
		return OBS_NOFRAMES;
	default:
		break;
	}
	for (unsigned int i = 0; i < ABISA_V2_FRAMES_PER_WINDOW; i++) {
		const uint8_t st = abisa_v_slot_st(c->v, b, wn->fs[i]);

		lost |= st == ABISA_SDU_LOST;
		none |= st != ABISA_SDU_LOST && st != ABISA_SDU_VALID;
	}
	if (lost) {
		return OBS_LOSS;
	}
	if (none || !win_hash(c, w, b, wn, h, &eq)) {
		return OBS_NOFRAMES;
	}
	if (eq) {
		return OBS_MATCH;
	}
	/* A lost slot inside it may have been one of its frames: not a definite mismatch. */
	return wn->skipped_lost != 0 ? OBS_LOSS : OBS_MISMATCH;
}

/*
 * Try window w at `start`. With stop_early, the first definite mismatch ends
 * it (the place is dropped anyway).
 */
static int cand_eval(const struct ctx *c, unsigned int w, int64_t start, bool stop_early,
		     struct win *wn, uint8_t *obs)
{
	bool match = false, mism = false, pend = false;

	walk(c, start, wn);
	for (uint8_t b = 0; b < c->nb; b++) {
		obs[b] = (mism && stop_early) ? (uint8_t)OBS_NONE : (uint8_t)win_obs(c, w, b, wn);
		match |= obs[b] == OBS_MATCH;
		mism |= obs[b] == OBS_MISMATCH;
		pend |= obs[b] == OBS_PENDING;
	}
	if (mism) {
		return match ? C_MIXED : C_REJECTED;
	}
	if (match) {
		return C_FOUND;
	}
	return pend ? C_PENDING : C_OPEN;
}

/* Frame i of the window wn against the frame of slot s: one of the F_ values. */
static int cmp_frame(const struct ctx *c, const struct win *wn, unsigned int i, int64_t s)
{
	int r = F_UNSEEN;

	for (uint8_t b = 0; b < c->nb; b++) {
		uint16_t la = 0, lb = 0;
		const uint8_t *pa = abisa_v_raw(c->v, b, wn->fs[i], &la);
		const uint8_t *pb = abisa_v_raw(c->v, b, s, &lb);

		if (pa == NULL || pb == NULL) {
			continue;
		}
		if (la != lb || memcmp(pa, pb, la) != 0) {
			return F_DIFFERS;
		}
		r = F_SAME;
	}
	return r;
}

/*
 * Whether a frame of wn also sits at another slot of [lo, hi]: there the
 * audio repeats, as silence, a tone or a looped pattern does.
 */
static bool repeats(const struct ctx *c, const struct win *wn, int64_t lo, int64_t hi)
{
	for (int64_t s = lo; s <= hi && s <= c->have; s++) {
		if (abisa_v_slot_kind(c->v, s) != K_FRAME) {
			continue;
		}
		for (unsigned int i = 0; i < ABISA_V2_FRAMES_PER_WINDOW; i++) {
			if (s != wn->fs[i] && cmp_frame(c, wn, i, s) == F_SAME) {
				return true;
			}
		}
	}
	return false;
}

/*
 * Whether the slots from q on can be read as a window that holds the same 10
 * frames as wn without being wn: frames in order, where a slot whose frame
 * wasn't seen (lost, or from before the frames kept) was either an event
 * without a frame or a frame of the window. The latter only if the audio is
 * seen to repeat (`rep`, from repeats()): the unseen frame would have to hold
 * what a frame of wn holds, and frames of varied audio never do. Slots still
 * to come can't rule a reading out.
 *
 * `plain` holds the frame counts reached reading every unseen slot as an
 * event without a frame (which, from wn's own first slot, is wn itself);
 * `other` those of the readings that count one as a frame or start elsewhere.
 */
static bool reads_at(const struct ctx *c, const struct win *wn, bool rep, int64_t q)
{
	const uint32_t full = 1u << ABISA_V2_FRAMES_PER_WINDOW;
	const int64_t end = q + FPW + (int64_t)MAX_SKIP;
	uint32_t plain = 0, other = 0;

	if (q > c->have) {
		return false;
	}
	for (int64_t s = q; s < end && (s == q || (plain | other) != 0); s++) {
		if (s > c->have) {
			return other != 0;
		}
		const int kind = abisa_v_slot_kind(c->v, s);
		uint32_t np = 0, no = 0;

		if (kind == K_EMPTY) {
			if (s == q) {
				return false; /* a window starts with a frame */
			}
			continue;
		}
		if (s == q) {
			/* Its first frame: this slot's, seen or not. */
			const int r = kind == K_FRAME ? cmp_frame(c, wn, 0, q) : F_UNSEEN;

			if (r == F_DIFFERS || (r == F_UNSEEN && !rep)) {
				return false;
			}
			if (r == F_SAME && q == wn->fs[0]) {
				plain = 2;
			} else {
				other = 2;
			}
			continue;
		}
		for (unsigned int i = 1; i < ABISA_V2_FRAMES_PER_WINDOW; i++) {
			const uint32_t bit = 1u << i;

			if (((plain | other) & bit) == 0) {
				continue;
			}
			const int r = kind == K_FRAME ? cmp_frame(c, wn, i, s) : F_UNSEEN;

			if (r == F_SAME) {
				np |= (plain & bit) << 1;
				no |= (other & bit) << 1;
			} else if (r == F_UNSEEN && rep) {
				no |= bit << 1;
			}
		}
		if (kind == K_FRAME) {
			plain = np;
			other = no;
		} else {
			other |= no; /* or an event without a frame: the counts stay */
		}
		if (other & full) {
			return true;
		}
		plain &= full - 1u;
	}
	return false;
}

/*
 * Whether the window found at wn could be anywhere else in [lo, hi]: only
 * when it can't does a matching hash prove where the window sits. In
 * silence or a tone the same frames fit at many places; next to a lost slot
 * they may fit one slot off (the lost frame and the one read in its place
 * being the same).
 */
static bool elsewhere(const struct ctx *c, const struct win *wn, int64_t lo, int64_t hi)
{
	const int64_t reach = FPW + (int64_t)MAX_SKIP;
	const int64_t near_lo = wn->fs[0] - REP_NEAR, near_hi = wn->end + REP_NEAR;
	const bool rep = repeats(c, wn, (lo < near_lo ? lo : near_lo) - reach,
				 (hi > near_hi ? hi : near_hi) + reach);

	for (int64_t q = lo; q <= hi; q++) {
		if (reads_at(c, wn, rep, q)) {
			return true;
		}
	}
	return false;
}

static uint8_t res_of(int obs, bool tamper, bool open)
{
	switch (obs) {
	case OBS_MATCH:
		return ABISA_H_OK;
	case OBS_MISMATCH:
		return tamper ? ABISA_H_TAMPER : (open ? ABISA_H_LOSS : ABISA_H_UNRESOLVED);
	case OBS_LOSS:
		return ABISA_H_LOSS;
	case OBS_EMPTY:
		return ABISA_H_GAP;
	default:
		return ABISA_H_NOFRAMES;
	}
}

static void set_res(const struct ctx *c, unsigned int w, const uint8_t *obs, bool tamper, bool open,
		    uint8_t *res)
{
	for (uint8_t b = 0; b < c->nb; b++) {
		res[idx(c, b, w)] = res_of(obs[b], tamper, open);
	}
}

static void fill_res(const struct ctx *c, unsigned int w, uint8_t r, uint8_t *res)
{
	for (uint8_t b = 0; b < c->nb; b++) {
		res[idx(c, b, w)] = r;
	}
}

/* ---- where a payload may be, by its arrival time ---- */

/*
 * The slots a payload's newest frame may sit at, given when it arrived: the
 * lag window, or the wide window used without a lag field and as a fallback
 * when a broadcaster stamps the lag differently.
 */
static void arrival(const struct ctx *c, bool wide, int64_t *lo, int64_t *hi)
{
	const struct abisa_v2_pending *pd = c->pd;
	const int64_t ps = pa_slots(c->v);
	/* A payload is on air for about 2 PA events: missing more doesn't make it older. */
	const int64_t widen = ps * (pd->missed_pa < 2 ? pd->missed_pa : 2);

	if (!wide && abisa_lag_present(pd->p.f.lag_field)) {
		const int64_t lag = pd->p.f.lag_field & ABISA_LAG_MASK;

		*hi = pd->t_slot - lag + AHEAD;
		*lo = pd->t_slot - lag - (ps + 5) - widen;
	} else {
		*hi = pd->t_slot + AHEAD;
		*lo = pd->t_slot - 6 * ps - widen;
	}
}

/* The slots window w may start at, given when its payload arrived. */
static void start_range(const struct ctx *c, unsigned int w, int64_t *lo, int64_t *hi)
{
	const int64_t back = FPW * c->n - 1 - FPW * (int64_t)w;
	int64_t alo, ahi;

	arrival(c, !abisa_lag_present(c->pd->p.f.lag_field), &alo, &ahi);
	*lo = alo - back - (int64_t)MAX_SKIP;
	*hi = ahi - back;
}

/* ---- anchored: where the counter puts a window ---- */

static void cset_add(struct cset *c, int64_t s)
{
	for (unsigned int i = 0; i < c->n; i++) {
		if (c->s[i] == s) {
			return;
		}
	}
	if (c->n == ABISA_V2_MAX_CAND) {
		c->more = true;
		return;
	}
	c->s[c->n++] = s;
}

static bool grid_fits(const struct grid *g)
{
	return g->f <= g->need && g->need <= g->f + g->l;
}

/*
 * The places window g may start at, given the anchor: need = 10 x the windows
 * in between frames were sent since it, and
 * - a received frame is a frame;
 * - an empty slot isn't;
 * - a lost slot of a short loss (up to 2 x max_slip in a row) was a frame or
 *   an event without one (a late slip);
 * - a longer loss is read both ways, as lost frames and as a stall without
 *   any, and marks the result open, for it may hide a pause too;
 * - after any run of slots without a frame, the broadcaster may have started
 *   a new payload, having dropped the one it was building (at most 10N - 1
 *   frames, sent before the run). The new one starts with the first frame
 *   after the run, or up to max_slip frames later: frames its controller
 *   still held from before the pause go out first.
 */
static void l1_cands(const struct ctx *c, const struct anchor *a, int64_t g, int64_t hi,
		     struct cset *out)
{
	const struct abisa_verifier *v = c->v;
	const int64_t short_max = 2 * (int64_t)v->cfg.max_slip;
	const int64_t partial = FPW * c->n - 1;
	struct grid gr[ABISA_V2_MAX_GRIDS];
	unsigned int ng = 1;
	int64_t frames = 0, lost = 0, runs = 0; /* since the anchor */
	int64_t s = a->end;

	memset(out, 0, sizeof(*out));
	gr[0].need = FPW * (g - a->g - 1);
	gr[0].f = 0;
	gr[0].l = 0;
	while (s <= hi) {
		if (s > c->have) {
			for (unsigned int i = 0; i < ng; i++) {
				out->pending |= gr[i].f <= gr[i].need;
			}
			return;
		}
		int kind = abisa_v_slot_kind(v, s);

		if (kind == K_UNKNOWN) {
			return;
		}
		if (kind == K_FRAME) {
			for (unsigned int i = 0; i < ng; i++) {
				if (grid_fits(&gr[i])) {
					cset_add(out, s);
				}
				gr[i].f++;
			}
			frames++;
			s++;
			continue;
		}
		/* A run of slots without a frame: [s, e). */
		int64_t e = s, nl = 0, tail = 0;

		while (e <= c->have) {
			kind = abisa_v_slot_kind(v, e);
			if (kind != K_EMPTY && kind != K_LOST) {
				break;
			}
			nl += kind == K_LOST;
			tail = kind == K_LOST ? tail + 1 : 0;
			e++;
		}
		const bool closed = e <= c->have && kind == K_FRAME;
		const bool is_short = nl <= short_max;
		const unsigned int ng0 = ng;

		if (!closed && e <= hi) {
			/* Still running: what it is shows once a frame follows. */
			out->pending = true;
		}
		if (!is_short) {
			out->open = true;
			/* The other reading of a long loss: no frames in it, each count goes on. */
			for (unsigned int i = 0; i < ng0; i++) {
				if (ng == ABISA_V2_MAX_GRIDS) {
					out->more = true;
					break;
				}
				gr[ng++] = gr[i];
			}
		}
		for (int64_t q = s; q < e; q++) {
			if (abisa_v_slot_kind(v, q) != K_LOST) {
				continue;
			}
			for (unsigned int i = 0; i < ng0; i++) {
				/* The window may start with this lost frame. */
				out->open |= grid_fits(&gr[i]);
				if (is_short) {
					gr[i].l++;
				} else {
					gr[i].f++;
				}
			}
			lost++;
		}
		runs++;
		if (!closed || e > hi) {
			return;
		}
		/*
		 * A pause: a new payload may start at e. It is payload start g0 if
		 * the frames since the anchor hold the K0 = g0 - anchor - 1 whole
		 * windows in between, and no more than a dropped partial payload
		 * per run besides.
		 */
		const int64_t over = frames - partial * runs;
		const int64_t k_lo = over <= 0 ? 0 : (over + FPW - 1) / FPW;
		const int64_t k_hi = (frames + lost) / FPW;

		for (int64_t k0 = k_lo; k0 <= k_hi; k0++) {
			const int64_t g0 = a->g + 1 + k0;

			if (g0 > g) {
				break;
			}
			if (g0 % c->n != 0) {
				continue;
			}
			/* Its first frames may be the lost slots that end a short run. */
			out->open |= is_short && tail > 0 && g0 == g;
			for (int64_t held = 0; held <= v->cfg.max_slip; held++) {
				if (ng == ABISA_V2_MAX_GRIDS) {
					out->more = true;
					break;
				}
				gr[ng].need = FPW * (g - g0) + held;
				gr[ng].f = 0;
				gr[ng].l = is_short ? tail : 0;
				ng++;
			}
		}
		s = e;
	}
}

/* Judge window w against the places the anchor allows. */
static void locate(const struct ctx *c, const struct anchor *a, unsigned int w, int64_t hi,
		   uint8_t *res, struct wj *o)
{
	struct cset cs;
	struct win wn;
	uint8_t obs[ABISA_MAX_BIS];
	uint8_t kobs[ABISA_MAX_BIS] = {0};
	bool kept = false, kept_match = false, rejected = false, open;
	int found = -1;

	l1_cands(c, a, c->pd->run * c->n + w, hi, &cs);
	open = cs.open || cs.more;
	memset(o, 0, sizeof(*o));
	o->pending = cs.pending;
	o->pos = ABISA_NONE;
	o->end = ABISA_NONE;
	o->first = cs.n > 0 ? cs.s[0] : ABISA_NONE;
	for (unsigned int i = 0; i < cs.n && found < 0; i++) {
		const int r = cand_eval(c, w, cs.s[i], false, &wn, obs);

		if (r == C_FOUND || (r == C_MIXED && cs.n == 1 && !open)) {
			/* A match where a mismatch can't be a wrong place: that BIS was altered. */
			found = (int)i;
			break;
		}
		rejected |= r == C_REJECTED || r == C_MIXED;
		open |= r == C_OPEN || r == C_PENDING;
		o->pending |= r == C_PENDING;
		if (!kept || (r == C_MIXED && !kept_match)) {
			memcpy(kobs, obs, sizeof(kobs));
			kept = true;
			kept_match = r == C_MIXED;
		}
	}
	if (found >= 0) {
		o->outcome = L_FOUND;
		o->pos = wn.fs[0];
		o->end = wn.end;
		o->skipped = wn.skipped;
		/*
		 * Where it is, for the windows after it: only if it can be nowhere
		 * else since the anchor, as far back as its arrival time allows.
		 */
		int64_t lo, unused;

		start_range(c, w, &lo, &unused);
		if (lo > wn.fs[0] - FPW) {
			lo = wn.fs[0] - FPW;
		}
		o->distinct = !elsewhere(c, &wn, lo > a->end ? lo : a->end, hi);
		set_res(c, w, obs, true, false, res);
		return;
	}
	o->mismatch = rejected;
	if (cs.n == 0 && !open && !cs.pending) {
		o->outcome = L_NONE;
		fill_res(c, w, ABISA_H_NOFRAMES, res);
	} else if (rejected && !open) {
		o->outcome = L_REJECTED;
		set_res(c, w, kobs, true, false, res);
	} else {
		o->outcome = L_OPEN;
		if (kept) {
			set_res(c, w, kobs, false, cs.open || cs.more, res);
		} else {
			fill_res(c, w, cs.open ? ABISA_H_LOSS : ABISA_H_NOFRAMES, res);
		}
	}
}

/* ---- searching by arrival time ---- */

/* Whether every slot of [a, b] came in with a frame on every BIS. */
static bool all_valid(const struct ctx *c, int64_t a, int64_t b)
{
	if (b > c->have) {
		return false;
	}
	for (int64_t s = a; s <= b; s++) {
		if (!abisa_v_slot_all_valid(c->v, s)) {
			return false;
		}
	}
	return true;
}

/*
 * Add the places the window after wn may start at: after wn's last frame,
 * or earlier if lost slots that wn passed over were frames of it.
 */
static void next_starts(const struct win *wn, int64_t *st, unsigned int *n)
{
	for (unsigned int k = 0; k <= wn->skipped_lost && k < ABISA_V2_FRAMES_PER_WINDOW; k++) {
		const int64_t s = wn->fs[ABISA_V2_FRAMES_PER_WINDOW - 1u - k] + 1;
		bool have = false;

		for (unsigned int i = 0; i < *n; i++) {
			have |= st[i] == s;
		}
		if (!have && *n < CHAIN_STARTS) {
			st[(*n)++] = s;
		}
	}
}

/*
 * Place the whole payload with window 0 at p0. False if a hash definitely
 * mismatches there: the place is dropped. A window follows the one before
 * it; where that one passed over lost slots, each place it may then end at
 * is tried, so that a lost frame never makes the next window a mismatch.
 */
static bool chain_eval(const struct ctx *c, int64_t p0, struct chain *ch)
{
	int64_t st[CHAIN_STARTS] = {p0};
	unsigned int ns = 1;

	ch->matches = 0;
	ch->last = -1;
	ch->last_end = ABISA_NONE;
	for (unsigned int w = 0; w < (unsigned int)c->n; w++) {
		int64_t nx[CHAIN_STARTS];
		unsigned int nn = 0;
		struct win wn, kept_wn;
		uint8_t obs[ABISA_MAX_BIS], kept_obs[ABISA_MAX_BIS];
		bool found = false, kept = false;

		for (unsigned int i = 0; i < ns && !found; i++) {
			const int r = cand_eval(c, w, st[i], true, &wn, obs);

			if (r == C_REJECTED || r == C_MIXED) {
				continue;
			}
			found = r == C_FOUND;
			if (found || !kept) {
				kept = true;
				kept_wn = wn;
				memcpy(kept_obs, obs, sizeof(kept_obs));
			}
			if (found) {
				nn = 0; /* the windows after it follow from here alone */
			}
			if (wn.st == W_OK) {
				next_starts(&wn, nx, &nn);
			}
		}
		if (!kept) {
			return false; /* wherever it may start, the frames differ */
		}
		ch->pos[w] = found ? kept_wn.fs[0] : ABISA_NONE;
		set_res(c, w, kept_obs, false, true, ch->res);
		for (uint8_t b = 0; b < c->nb; b++) {
			ch->matches += kept_obs[b] == OBS_MATCH;
		}
		if (found) {
			ch->last = (int)w;
			ch->last_end = kept_wn.end;
		}
		if (nn == 0) {
			/* The later windows have nowhere to start from. */
			for (unsigned int k = w + 1u; k < (unsigned int)c->n; k++) {
				ch->pos[k] = ABISA_NONE;
				fill_res(c, k, kept_wn.st == W_GAP ? ABISA_H_GAP : ABISA_H_NOFRAMES,
					 ch->res);
			}
			break;
		}
		memcpy(st, nx, sizeof(st));
		ns = nn;
	}
	return true;
}

/*
 * Look for the payload with window 0 at each frame slot of [lo, hi], newest
 * first, leaving out [x_lo, x_hi]. Returns the number of places it fits at.
 * *best is the one where most hashes match: each match proves its frames,
 * wherever the payload was really sent. Among equals (silence, a tone) it is
 * the one that goes on where the payload before it ended, else the one
 * nearest to where the arrival time puts it, so that payload after payload
 * covers the frames without gaps or overlaps.
 */
static int search_payload(const struct ctx *c, int64_t lo, int64_t hi, int64_t x_lo, int64_t x_hi,
			  struct chain *best)
{
	const struct abisa_verifier *v = c->v;
	const struct abisa_v2_pending *pd = c->pd;
	/* Where it goes on from the payload before it, and where its arrival time puts it. */
	const int64_t tile = v->v2_tile_run == pd->run - 1 ? v->v2_tile_end : ABISA_NONE;
	const int64_t want = pd->t_slot - (FPW * c->n - 1) -
			     (abisa_lag_present(pd->p.f.lag_field)
				      ? (int64_t)(pd->p.f.lag_field & ABISA_LAG_MASK)
				      : pa_slots(v));
	unsigned int budget = ABISA_V2_SEARCH;
	int64_t best_s = ABISA_NONE;
	struct chain ch;
	int fits = 0;

	for (int64_t s = hi; s >= lo && budget > 0; s--) {
		if ((s >= x_lo && s <= x_hi) || s > c->have ||
		    abisa_v_slot_kind(c->v, s) != K_FRAME) {
			continue;
		}
		budget--;
		if (!chain_eval(c, s, &ch) || ch.matches == 0) {
			continue;
		}
		bool take = fits++ == 0;

		if (!take && ch.matches != best->matches) {
			take = ch.matches > best->matches;
		} else if (!take && (s == tile) != (best_s == tile)) {
			take = s == tile;
		} else if (!take) {
			take = (s > want ? s - want : want - s) <
			       (best_s > want ? best_s - want : want - best_s);
		}
		if (take) {
			*best = ch;
			best_s = s;
		}
	}
	return fits;
}

/*
 * Look for window w alone at each frame slot of [lo, hi], newest first.
 * True if it is found and can sit nowhere else in there: wn and obs describe
 * it.
 */
static bool search_window(const struct ctx *c, unsigned int w, int64_t lo, int64_t hi,
			  struct win *wn, uint8_t *obs)
{
	unsigned int budget = ABISA_V2_SEARCH;

	for (int64_t s = hi; s >= lo && budget > 0; s--) {
		if (s > c->have || abisa_v_slot_kind(c->v, s) != K_FRAME) {
			continue;
		}
		budget--;
		if (cand_eval(c, w, s, true, wn, obs) == C_FOUND) {
			/* The same frames elsewhere (repetitive audio): its place stays open. */
			return !elsewhere(c, wn, lo, hi);
		}
	}
	return false;
}

/* ---- results and events ---- */

static void drop_anchor(struct abisa_verifier *v, int64_t now_us)
{
	if (v->v2_anchored) {
		v->v2_anchored = false;
		abisa_v_info(v, ABISA_INFO_UNLOCKED, 0, now_us);
	}
	v->v2_lost = 0;
}

static void set_anchor(struct abisa_verifier *v, const struct anchor *a, int64_t now_us)
{
	v->v2_anchor_g = a->g;
	v->v2_anchor_end = a->end;
	v->v2_lost = 0;
	if (!v->v2_anchored) {
		v->v2_anchored = true;
		abisa_v_info(v, ABISA_INFO_LOCKED, 0, now_us);
	}
}

/*
 * The payload fits nowhere. With every frame it could cover received, it
 * isn't on air: stale after a join, tampering when it happens again.
 * Returns true if it raised the alert.
 */
static bool unplaced(const struct ctx *c, bool full, uint8_t *res)
{
	struct abisa_verifier *v = c->v;
	const unsigned int nh = (unsigned int)c->nb * (unsigned int)c->n;
	uint8_t r = ABISA_H_NOFRAMES;
	bool alerted = false;

	if (full) {
		if (v->v2_unplaced < UINT8_MAX) {
			v->v2_unplaced++;
		}
		if (v->v2_unplaced >= v->cfg.unplaced_to_tamper) {
			abisa_v_alert(v, ABISA_ALERT_UNPLACEABLE, &c->pd->p, 0, v->v2_unplaced,
				     c->now_us);
			alerted = true;
			r = ABISA_H_TAMPER;
		} else {
			abisa_v_info(v, ABISA_INFO_STALE, 0, c->now_us);
			r = ABISA_H_UNPLACED;
		}
	}
	memset(res, r, nh);
	return alerted;
}

/*
 * Window g was found at pos, where the anchor doesn't put it. Account for
 * the frames in between: fewer than the windows in between hold were taken
 * out; more were put in, unless a pause (with its dropped partial payload)
 * or hashing switched off explains them. Returns true if it raised an alert.
 */
static bool report_jump(const struct ctx *c, const struct anchor *a, unsigned int w, int64_t pos)
{
	struct abisa_verifier *v = c->v;
	const int64_t need = FPW * (c->pd->run * c->n + w - a->g - 1);
	int64_t frames = 0, lost = 0, runs = 0;
	bool in_run = false;

	for (int64_t s = a->end; s < pos; s++) {
		const int kind = abisa_v_slot_kind(v, s);

		frames += kind == K_FRAME;
		lost += kind == K_LOST;
		runs += kind != K_FRAME && !in_run;
		in_run = kind != K_FRAME;
	}
	if (frames + lost < need) {
		const int64_t gone = need - frames - lost;

		abisa_v_alert(v, ABISA_ALERT_MISSING_FRAMES, &c->pd->p, (uint8_t)w,
			     (int32_t)(gone > INT32_MAX ? INT32_MAX : gone), c->now_us);
		return true;
	}
	if (frames > need) {
		const int64_t extra = frames - need;
		const int64_t partial = FPW * c->n - 1;
		/*
		 * Hashing off and on would have put the placeholder on air for
		 * the off time and about 100ms more: that many PA reports would
		 * have to be missing for us not to have seen it.
		 */
		const int64_t off = extra - partial;
		const int64_t hide = ((off > 0 ? off : 0) + 10) / pa_slots(v);
		const int max_missed = hide < 1 ? 1 : (hide > 30 ? 30 : (int)hide);

		if (!(runs > 0 && extra <= partial * runs) &&
		    abisa_v_pa_observed(v, a->end, pos - 1, max_missed)) {
			abisa_v_alert(v, ABISA_ALERT_EXTRA_FRAMES, &c->pd->p, (uint8_t)w,
				     (int32_t)(extra > INT32_MAX ? INT32_MAX : extra), c->now_us);
			return true;
		}
	}
	const int64_t d = pos - (a->end + need);

	v->counts.gaps++;
	abisa_v_info(v, ABISA_INFO_GAP, (int32_t)(d > INT16_MAX ? INT16_MAX : d), c->now_us);
	return false;
}

/*
 * Close a payload: credit its verified windows, report it, and free it.
 * pos[w] is where window w was found (or none); first[w], if given, the
 * first place it was tried at.
 */
static void finish(const struct ctx *c, const uint8_t *res, const int64_t *pos,
		   const int64_t *first, int64_t shift, bool alerted)
{
	struct abisa_verifier *v = c->v;
	struct abisa_v2_pending *pd = c->pd;
	const unsigned int n = (unsigned int)c->n;
	const unsigned int nh = (unsigned int)pd->p.f.num_bis * n;
	struct abisa_event ev;
	int64_t start = ABISA_NONE, newest_end = ABISA_NONE;
	int tampered = 0, first_w = -1;

	memset(&ev, 0, sizeof(ev));
	pd->rx_mask = 0;
	for (unsigned int w = 0; pos != NULL && w < n; w++) {
		const int64_t at = pos[w] != ABISA_NONE ? pos[w]
							: (first != NULL ? first[w] : ABISA_NONE);
		struct win wn;
		bool ok = pos[w] != ABISA_NONE;

		if (at == ABISA_NONE) {
			continue;
		}
		walk(c, at, &wn);
		if (wn.st != W_OK) {
			continue;
		}
		if (pos[w] != ABISA_NONE) {
			if (start == ABISA_NONE) {
				start = pos[w] - FPW * w;
			}
			newest_end = wn.end - 1 + FPW * (int64_t)(n - 1u - w);
			if (w == n - 1u) {
				v->v2_tile_run = pd->run;
				v->v2_tile_end = wn.end;
			}
		}
		for (uint8_t b = 0; b < c->nb; b++) {
			const unsigned int i = idx(c, b, w);
			const struct abisa_v2_memo *e = memo_find(pd, wn.fs[0], w, b);

			if (e != NULL) {
				memcpy(pd->rx[i], e->h, ABISA_V2_HASH_LEN);
				pd->rx_mask |= (uint32_t)1 << i;
			}
			ok = ok && res[i] == ABISA_H_OK;
		}
		if (ok) {
			verified(v, &wn, c->now_us);
		}
	}
	ev.type = ABISA_EV_PAYLOAD;
	ev.time_us = c->now_us;
	ev.version = pd->p.f.version;
	ev.counter = pd->p.f.counter;
	ev.timestamp = pd->p.f.timestamp;
	ev.lag_field = pd->p.f.lag_field;
	ev.num_bis = pd->p.f.num_bis;
	ev.hashes_per_bis = pd->p.f.hashes_per_bis;
	ev.placed = start != ABISA_NONE;
	ev.start_slot = start;
	ev.shift =
		(int16_t)(shift > INT16_MAX ? INT16_MAX : (shift < INT16_MIN ? INT16_MIN : shift));
	ev.pa_hashes = &pd->p.ad[ABISA_OFF_HASHES];
	ev.rx_hashes = &pd->rx[0][0];
	ev.rx_mask = pd->rx_mask;
	ev.credit = v->v2_credit;
	for (unsigned int i = 0; i < nh; i++) {
		uint8_t r = i / n < c->nb ? res[i] : (uint8_t)ABISA_H_UNSUPPORTED;

		if (r == ABISA_H_PENDING) {
			r = ABISA_H_UNRESOLVED;
		}
		ev.results[i] = r;
		v->counts.by_result[r]++;
		if (r == ABISA_H_OK) {
			v->counts.hashes_ok++;
			if (v->counts.first_ok_us < 0) {
				v->counts.first_ok_us = c->now_us;
			}
		} else if (r == ABISA_H_TAMPER) {
			v->counts.hashes_tamper++;
			tampered++;
			if (first_w < 0) {
				first_w = (int)(i % n);
			}
		} else {
			v->counts.hashes_cant++;
		}
	}
	/* For the frozen-PA check: where the newest payload's last frame sits. */
	if (v->have_newest && v->newest.f.version == ABISA_VERSION_2 && v->newest_ctr == pd->run) {
		v->newest_end = newest_end;
	}
	abisa_v_emit(v, &ev);
	if (tampered > 0 && !alerted) {
		abisa_v_alert(v, ABISA_ALERT_ALTERED, &pd->p, (uint8_t)first_w, tampered,
			      c->now_us);
	}
	pd->used = false;
}

/* Close a payload that can't be looked at all, with one result for every hash. */
static void close_as(const struct ctx *c, uint8_t r)
{
	uint8_t res[ABISA_V2_MAX_HASHES];

	memset(res, r, sizeof(res));
	finish(c, res, NULL, NULL, 0, false);
}

/* ---- judging a payload ---- */

/* The latest slot window w may start at so that the rest of the payload fits. */
static int64_t start_max(const struct ctx *c, unsigned int w)
{
	return c->pd->t_slot + AHEAD - FPW * (c->n - (int64_t)w) + 1;
}

/*
 * A window isn't where the anchor puts it: at the places tried the frames
 * differ, or there is no room for it. Look for the first such window where
 * the arrival time allows: found there, frames were taken out or put in
 * before it, and the windows after it follow from its place. Both ends are
 * proven by their hashes, so this holds whatever was lost in between.
 */
static bool search_shift(const struct ctx *c, struct anchor *a, struct wj *wj, uint8_t *res,
			 bool *alerted)
{
	const int64_t span = FPW * c->n - 1;
	int64_t lo, hi;

	arrival(c, !abisa_lag_present(c->pd->p.f.lag_field), &lo, &hi);
	for (unsigned int w = 0; w < (unsigned int)c->n; w++) {
		struct win wn;
		uint8_t obs[ABISA_MAX_BIS];
		const int64_t back = span - FPW * (int64_t)w;

		if (wj[w].outcome == L_FOUND) {
			/* Measure from the last window found before the one that moved. */
			if (wj[w].distinct) {
				a->g = c->pd->run * c->n + w;
				a->end = wj[w].end;
			}
			continue;
		}
		if (wj[w].outcome == L_OPEN && !wj[w].mismatch) {
			continue; /* its frames were lost: nothing to look for */
		}
		if (!search_window(c, w, lo - back - (int64_t)MAX_SKIP, hi - back, &wn, obs)) {
			continue;
		}
		*alerted = report_jump(c, a, w, wn.fs[0]);
		a->g = c->pd->run * c->n + w;
		a->end = wn.end;
		wj[w].outcome = L_FOUND;
		wj[w].distinct = true;
		wj[w].pos = wn.fs[0];
		wj[w].end = wn.end;
		wj[w].first = wn.fs[0];
		wj[w].skipped = 0;
		set_res(c, w, obs, true, false, res);
		/* The windows after it follow from there. */
		for (unsigned int k = w + 1u; k < (unsigned int)c->n; k++) {
			locate(c, a, k, start_max(c, k), res, &wj[k]);
			if (wj[k].outcome == L_FOUND && wj[k].distinct) {
				a->g = c->pd->run * c->n + k;
				a->end = wj[k].end;
			}
		}
		return true;
	}
	return false;
}

static bool judge_anchored(const struct ctx *c, bool final)
{
	struct abisa_verifier *v = c->v;
	const unsigned int n = (unsigned int)c->n;
	const int64_t hi_all = c->pd->t_slot + AHEAD;
	struct anchor a = {.g = v->v2_anchor_g, .end = v->v2_anchor_end};
	struct wj wj[ABISA_V2_MAX_HASHES];
	uint8_t res[ABISA_V2_MAX_HASHES];
	int64_t pos[ABISA_V2_MAX_HASHES], first[ABISA_V2_MAX_HASHES];
	bool pending = false, any = false, all = true, evidence = false, none = true;
	bool alerted = false, mismatch = false;
	int64_t shift = 0;

	memset(res, ABISA_H_PENDING, sizeof(res));
	for (unsigned int w = 0; w < n; w++) {
		locate(c, &a, w, start_max(c, w), res, &wj[w]);
		pending |= wj[w].pending;
		if (wj[w].outcome == L_FOUND) {
			any = true;
			if (wj[w].distinct) {
				a.g = c->pd->run * c->n + w;
				a.end = wj[w].end;
			}
		} else {
			all = false;
			evidence |= wj[w].outcome == L_REJECTED || wj[w].outcome == L_NONE;
			mismatch |= wj[w].mismatch;
		}
		none = none && wj[w].outcome == L_NONE;
	}
	/*
	 * Wait for frames still to come, unless every window is found. A
	 * search for shifted frames waits for all the payload may cover.
	 */
	if (!final && c->have < hi_all && !all && (pending || evidence || mismatch)) {
		return false;
	}
	if (evidence || mismatch) {
		/* From the payload's first window again: the anchor as it was before it. */
		struct anchor from = {.g = v->v2_anchor_g, .end = v->v2_anchor_end};

		if (search_shift(c, &from, wj, res, &alerted)) {
			a = from;
			any = true;
		}
	}
	/*
	 * Frames that differ where a window should be, payload after payload
	 * (even if a loss might excuse them), while nothing moves the anchor
	 * on: it no longer tells where the windows are. Look for the next
	 * ones by their arrival time.
	 */
	const bool astray = (evidence || mismatch) && a.g == v->v2_anchor_g;
	const uint8_t lost = v->v2_lost;

	if (any) {
		v->v2_unplaced = 0;
		set_anchor(v, &a, c->now_us);
	} else if (astray && none) {
		/* No room for it where the counter puts it, and found nowhere. */
		int64_t lo, hi;

		arrival(c, false, &lo, &hi);
		alerted = unplaced(c, all_valid(c, lo - (FPW * c->n - 1), hi), res);
	}
	if (astray) {
		v->v2_lost = (uint8_t)(lost + 1u);
		if (v->v2_lost >= LOST_LIMIT) {
			drop_anchor(v, c->now_us);
		}
	}
	for (unsigned int w = 0; w < n; w++) {
		const bool found = wj[w].outcome == L_FOUND;

		pos[w] = found ? wj[w].pos : ABISA_NONE;
		first[w] = wj[w].first;
		if (!found) {
			continue;
		}
		if (wj[w].first != ABISA_NONE && wj[w].pos != wj[w].first) {
			/* After a pause, or a lost slot that carried no frame. */
			const int64_t d = wj[w].pos - wj[w].first;

			if (shift == 0) {
				shift = d;
			}
			v->counts.gaps++;
			abisa_v_info(v, ABISA_INFO_GAP, (int32_t)(d > INT16_MAX ? INT16_MAX : d),
				    c->now_us);
		}
		if (wj[w].skipped > 0) {
			v->counts.slips++;
			abisa_v_info(v, ABISA_INFO_SLIP, wj[w].skipped, c->now_us);
		}
	}
	finish(c, res, pos, first, shift, alerted);
	return true;
}

/*
 * The payload fits at one place only. Anchor on its latest window that can
 * sit nowhere else: a place whose frames weren't received (before the join,
 * say) can't be told apart from the fit, and in repetitive audio the payload
 * may really sit there, so then the alignment stays open. False if no window
 * settles it.
 */
static bool sole_anchor(const struct ctx *c, const struct chain *ch, int64_t p_lo, int64_t p_hi,
			struct anchor *a)
{
	for (int w = (int)c->n - 1; w >= 0; w--) {
		const int64_t off = FPW * w;
		struct win wn;

		if (ch->pos[w] == ABISA_NONE) {
			continue;
		}
		walk(c, ch->pos[w], &wn);
		if (wn.st == W_OK && !elsewhere(c, &wn, p_lo + off, p_hi + off)) {
			a->g = c->pd->run * c->n + w;
			a->end = wn.end;
			return true;
		}
	}
	return false;
}

static bool judge_unanchored(const struct ctx *c, bool final)
{
	struct abisa_verifier *v = c->v;
	const struct abisa_v2_pending *pd = c->pd;
	const int64_t span = FPW * c->n - 1;
	struct chain best;
	uint8_t res[ABISA_V2_MAX_HASHES];
	int64_t lo, hi;
	int fits;

	arrival(c, false, &lo, &hi);
	if (!final && c->have < hi) {
		return false;
	}
	const int64_t p_lo = lo - span - (int64_t)MAX_SKIP, p_hi = hi - span;
	bool full = c->have >= lo && all_valid(c, lo - span, hi < c->have ? hi : c->have);

	fits = search_payload(c, p_lo, p_hi, 1, 0, &best);
	if (fits == 0 && abisa_lag_present(pd->p.f.lag_field)) {
		/*
		 * Only if the lag window's frames were received and simply didn't
		 * match: when they were lost, looking further finds nothing true.
		 */
		int64_t got = 0, total = 0, wlo, whi;

		for (int64_t s = lo - span; s <= hi; s++) {
			total++;
			got += abisa_v_slot_all_valid(v, s);
		}
		if (got * 4 >= total * 3) {
			arrival(c, true, &wlo, &whi);
			fits = search_payload(c, wlo - span - (int64_t)MAX_SKIP, whi - span, p_lo,
					      p_hi, &best);
			if (fits > 0 && best.last >= 0) {
				/* Its newest frame against where the lag field put it. */
				const int64_t lag = pd->p.f.lag_field & ABISA_LAG_MASK;
				int64_t bias = best.last_end - 1 + FPW * (c->n - 1 - best.last) -
					       (pd->t_slot - lag);

				bias = bias > INT16_MAX / 2 ? INT16_MAX / 2
				       : (bias < INT16_MIN / 2 ? INT16_MIN / 2 : bias);
				abisa_v_info(v, ABISA_INFO_LAG_MISMATCH, (int32_t)bias, c->now_us);
			}
			full = full && c->have >= wlo &&
			       all_valid(c, wlo - span, whi < c->have ? whi : c->have);
		}
	}
	if (fits == 0) {
		const bool alerted = unplaced(c, full, res);

		finish(c, res, NULL, NULL, 0, alerted);
		return true;
	}
	v->v2_unplaced = 0;
	struct anchor a;

	if (fits == 1 && sole_anchor(c, &best, p_lo, p_hi, &a)) {
		set_anchor(v, &a, c->now_us);
	} else {
		/* Repetitive audio: verified, but where the windows sit stays open. */
		abisa_v_info(v, ABISA_INFO_AMBIGUOUS, fits, c->now_us);
	}
	finish(c, best.res, best.pos, NULL, 0, false);
	return true;
}

/* Judge a pending payload. False if it has to wait for frames (never when final). */
static bool judge(struct abisa_verifier *v, struct abisa_v2_pending *pd, bool final, int64_t now_us)
{
	struct ctx c = {
		.v = v,
		.pd = pd,
		.now_us = now_us,
		.have = final ? v->latest : abisa_v_min_last(v),
		.n = pd->p.f.hashes_per_bis,
		.nb = abisa_nb_check(v, pd->p.f.num_bis),
	};

	if (pd->t_slot == ABISA_NONE || v->latest == ABISA_NONE) {
		/* It came before any frame did. */
		close_as(&c, ABISA_H_NOFRAMES);
		return true;
	}
	if (c.have == ABISA_NONE) {
		return false; /* a BIS has yet to report */
	}
	if (v->v2_anchored &&
	    (pd->run * c.n <= v->v2_anchor_g || v->v2_anchor_end < v->seg_first ||
	     v->v2_anchor_end <= v->latest - ((int64_t)ABISA_HIST - 64))) {
		/* The anchor has left the history, or isn't before this payload. */
		drop_anchor(v, now_us);
	}
	return v->v2_anchored ? judge_anchored(&c, final) : judge_unanchored(&c, final);
}

static struct abisa_v2_pending *oldest(struct abisa_verifier *v)
{
	struct abisa_v2_pending *o = NULL;

	for (unsigned int i = 0; i < ABISA_V2_MAX_PENDING; i++) {
		struct abisa_v2_pending *pd = &v->u.v2.pend[i];

		if (pd->used && (o == NULL || pd->run < o->run)) {
			o = pd;
		}
	}
	return o;
}

/* Judge the pending payloads, oldest first, as far as their frames are in. */
static void process(struct abisa_verifier *v, bool force, int64_t now_us)
{
	struct abisa_v2_pending *pd;

	while ((pd = oldest(v)) != NULL) {
		const bool final = force || abisa_v_dt(now_us, pd->arrival_us) >= WAIT_US;

		if (!final) {
			const int64_t have = abisa_v_min_last(v);

			if (pd->tried == have) {
				return; /* nothing new since the last try */
			}
			pd->tried = have;
		}
		if (!judge(v, pd, final, now_us)) {
			return;
		}
	}
}

/* ---- interface ---- */

void abisa_track2_new(struct abisa_verifier *v, const struct abisa_payload *p, int64_t run,
		     int64_t t_slot, uint8_t missed_pa, int64_t now_us)
{
	struct abisa_v2_pending *pd = NULL;

	if (v->v2_b != p->f.num_bis || v->v2_n != p->f.hashes_per_bis) {
		if (v->v2_b != 0) {
			abisa_track2_segment_break(v, now_us);
		}
		v->v2_b = p->f.num_bis;
		v->v2_n = p->f.hashes_per_bis;
	}
	for (unsigned int i = 0; i < ABISA_V2_MAX_PENDING && pd == NULL; i++) {
		if (!v->u.v2.pend[i].used) {
			pd = &v->u.v2.pend[i];
		}
	}
	if (pd == NULL) {
		/* Full: judge the oldest with what has arrived. */
		pd = oldest(v);
		(void)judge(v, pd, true, now_us);
	}
	memset(pd, 0, sizeof(*pd));
	pd->used = true;
	pd->p = *p;
	pd->run = run;
	pd->t_slot = t_slot;
	pd->arrival_us = now_us;
	pd->missed_pa = missed_pa;
	pd->tried = ABISA_NONE;
	abisa_track2_frames(v, now_us);
}

void abisa_track2_frames(struct abisa_verifier *v, int64_t now_us)
{
	process(v, false, now_us);
	credit_run(v, now_us);
}

void abisa_track2_deadlines(struct abisa_verifier *v, int64_t now_us)
{
	process(v, false, now_us);
	credit_run(v, now_us);
}

void abisa_track2_segment_break(struct abisa_verifier *v, int64_t now_us)
{
	process(v, true, now_us);
	drop_anchor(v, now_us);
}

void abisa_track2_finalize_all(struct abisa_verifier *v, int64_t now_us)
{
	process(v, true, now_us);
	v->v2_anchored = false;
	v->v2_lost = 0;
}

void abisa_track2_clear(struct abisa_verifier *v)
{
	if (v->stream_version != ABISA_VERSION_1) {
		memset(v->u.v2.pend, 0, sizeof(v->u.v2.pend));
		memset(v->u.v2.len, 0, sizeof(v->u.v2.len));
	}
	v->v2_active = false;
	v->v2_anchored = false;
	v->v2_b = 0;
	v->v2_n = 0;
	v->v2_unplaced = 0;
	v->v2_lost = 0;
	v->v2_debt = 0;
	v->v2_gain = 0;
	v->v2_credit = ABISA_V2_CREDIT_MAX;
	v->v2_anchor_g = 0;
	v->v2_anchor_end = ABISA_NONE;
	v->v2_acct_next = ABISA_NONE;
	v->v2_tile_run = ABISA_NONE;
	v->v2_tile_end = ABISA_NONE;
	v->counts.credit = ABISA_V2_CREDIT_MAX;
}

void abisa_track2_new_segment(struct abisa_verifier *v, int64_t first_slot, int64_t now_us)
{
	/*
	 * The frames of the segment that ends can't be verified any more: what
	 * is still open there was played without a hash.
	 */
	if (v->v2_active && v->latest != ABISA_NONE && v->v2_acct_next != ABISA_NONE) {
		const int64_t hist_lo = v->latest - (int64_t)ABISA_HIST + 9;

		for (int64_t s = v->v2_acct_next > hist_lo ? v->v2_acct_next : hist_lo;
		     s <= v->latest; s++) {
			account(v, s, now_us);
		}
	}
	v->v2_acct_next = first_slot;
}

void abisa_track2_activate(struct abisa_verifier *v, bool on, int64_t now_us)
{
	(void)now_us;
	if (on == v->v2_active) {
		return;
	}
	v->v2_active = on;
	v->v2_credit = ABISA_V2_CREDIT_MAX;
	v->v2_debt = 0;
	v->v2_gain = 0;
	v->counts.credit = ABISA_V2_CREDIT_MAX;
	if (on && v->latest != ABISA_NONE) {
		/* Frames too old for any payload still to come were played before: not counted. */
		const int64_t from = v->latest - credit_delay(v) + 1;

		v->v2_acct_next = from > v->seg_first ? from : v->seg_first;
	} else {
		v->v2_acct_next = ABISA_NONE;
	}
}
