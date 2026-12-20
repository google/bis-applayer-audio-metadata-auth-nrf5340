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
 * Verifier placement and judgement.
 *
 * A payload's windows sit at slot base + 5k + shift, where k = counter * N +
 * window. Acquisition searches the slots the lag field points at for
 * alignments that explain the payload without tampering; several surviving
 * alignments (repetitive audio) are kept as hypotheses until distinctive
 * frames prune them. Tracking predicts the next payload from the counter
 * and runs a small trellis over the shift, from the last window whose
 * verdict is final through the new payload, allowing benign transitions:
 * early slips (1-2 hashed frames dropped, the window holding them may
 * mismatch) and late slips (1-2 inserted slots without frames). Inserted
 * frames and missing frames beyond a slip cost a tamper verdict. The best
 * path minimizes tamper verdicts, then slips. A window's verdict becomes
 * final once a later window matches on the path, or at a deadline, so a
 * mismatch in a payload's last window waits for the next payload. When the
 * prediction explains nothing, the payload is searched for elsewhere and
 * the jump is accounted for: missing frames, extra frames, or a benign gap.
 */
#include <string.h>

#include "abisa_verifier_int.h"

#define R ABISA_DP_RANGE
#define NS (2 * ABISA_DP_RANGE + 1)
#define COST_T ((uint32_t)1 << 20)
#define COST_S ((uint32_t)1 << 10)
#define COST_P ((uint32_t)1 << 15) /* a pending mismatch in the last window */
#define COST_INF UINT32_MAX

enum { TR_NONE = 0, TR_EARLY, TR_LATE, TR_EXTRA, TR_MISSING, TR_GAP, TR_HOFF };
enum { TS_FREE = 0, TS_WAIT, TS_PLACED };
enum { TENT_NONE = 0, TENT_LAG };

struct cand {
	int64_t base;
	int64_t s0;      /* slot of window 0 under the alignment of the last match */
	int64_t k_lm;    /* last matched window */
	int16_t shift_lm;
	int matches;
	int slips;       /* shift changes inside the payload */
	int64_t k_dist;  /* last distinctively matched window, ABISA_NONE if none */
	int16_t shift_dist;
	bool in_soft;    /* no lag field: where the soft lag puts it */
};

static int64_t iv_us(const struct abisa_verifier *v)
{
	return v->stream.sdu_interval_us;
}

static int64_t pa_slots(const struct abisa_verifier *v)
{
	int64_t p = v->stream.pa_interval_us / v->stream.sdu_interval_us;

	return p > 0 ? p : 1;
}

static struct abisa_tracked *find_tracked(struct abisa_verifier *v, int64_t ctr)
{
	for (unsigned int i = 0; i < ABISA_MAX_TRACKED; i++) {
		struct abisa_tracked *t = &v->u.v1.tracked[i];

		if (t->used && t->ctr == ctr) {
			return t;
		}
	}
	return NULL;
}

static int nh_of(const struct abisa_tracked *t)
{
	return t->p.f.num_bis * t->p.f.hashes_per_bis;
}

/* ---- results and events ---- */

static void finish(struct abisa_verifier *v, struct abisa_tracked *t, int64_t now_us)
{
	struct abisa_event ev;
	const int nh = nh_of(t);
	const int n = t->p.f.hashes_per_bis;

	memset(&ev, 0, sizeof(ev));
	ev.type = ABISA_EV_PAYLOAD;
	ev.time_us = now_us;
	ev.version = t->p.f.version;
	ev.counter = t->p.f.counter;
	ev.timestamp = t->p.f.timestamp;
	ev.lag_field = t->p.f.lag_field;
	ev.num_bis = t->p.f.num_bis;
	ev.hashes_per_bis = t->p.f.hashes_per_bis;
	ev.placed = t->placed;
	ev.start_slot = t->placed ? t->start_slot : ABISA_NONE;
	ev.shift = t->shift;
	ev.pa_hashes = &t->p.ad[ABISA_OFF_HASHES];
	if (t->placed && n > 0 && n <= (int)ABISA_MAX_HASHES) {
		memcpy(ev.win_shift, t->win_shift, (size_t)n);
	}
	int tampered = 0, first_w = -1;

	for (int i = 0; i < nh; i++) {
		uint8_t r = t->res[i];

		/* Placed where a later re-acquisition showed it could have dodged
		 * altered frames: can't verify. */
		if (r == ABISA_H_PENDING || (r == ABISA_H_OK && t->suspect)) {
			r = ABISA_H_UNRESOLVED;
		}
		ev.results[i] = r;
		v->counts.by_result[r]++;
		if (r == ABISA_H_OK) {
			v->counts.hashes_ok++;
			if (v->counts.first_ok_us < 0) {
				v->counts.first_ok_us = now_us;
			}
		} else if (r == ABISA_H_TAMPER) {
			v->counts.hashes_tamper++;
			tampered++;
			if (first_w < 0) {
				first_w = i % n;
			}
		} else {
			v->counts.hashes_cant++;
		}
	}
	abisa_v_emit(v, &ev);
	if (tampered > 0 && !t->alerted) {
		abisa_v_alert(v, ABISA_ALERT_ALTERED, &t->p, (uint8_t)first_w, tampered, now_us);
	}
	if (v->newest_tracked == (int)(t - v->u.v1.tracked)) {
		v->newest_tracked = -1;
	}
	t->used = false;
	t->final = true;
	t->state = TS_FREE;
}

/*
 * Close every undecided window of t with reason r. Provisional verdicts
 * other than OK weren't confirmed by a later match, so they become r too;
 * so do OKs judged under a placement that was never confirmed.
 */
static void close_payload(struct abisa_verifier *v, struct abisa_tracked *t, uint8_t r,
			  int64_t now_us)
{
	const int nh = nh_of(t);

	for (int i = 0; i < nh; i++) {
		if (!t->fin[i]) {
			bool keep = (t->res[i] == ABISA_H_OK && !t->tentative) ||
				    (t->alerted && t->res[i] == ABISA_H_TAMPER);

			if (!keep || t->state == TS_WAIT) {
				t->res[i] = r;
			}
			t->fin[i] = 1;
		}
	}
	finish(v, t, now_us);
}

static void close_older(struct abisa_verifier *v, int64_t ctr, uint8_t r, int64_t now_us)
{
	for (unsigned int i = 0; i < ABISA_MAX_TRACKED; i++) {
		struct abisa_tracked *t = &v->u.v1.tracked[i];

		if (t->used && t->ctr < ctr) {
			close_payload(v, t, r, now_us);
		}
	}
}

static void finish_complete(struct abisa_verifier *v, int64_t now_us)
{
	for (unsigned int i = 0; i < ABISA_MAX_TRACKED; i++) {
		struct abisa_tracked *t = &v->u.v1.tracked[i];
		bool all = t->used && t->state == TS_PLACED;

		for (int h = 0; all && h < nh_of(t); h++) {
			all = t->fin[h] != 0;
		}
		if (all) {
			finish(v, t, now_us);
		}
	}
}

static void note_slip(struct abisa_verifier *v, int64_t slot, int d, int64_t now_us)
{
	int64_t iv = iv_us(v);
	int64_t win = iv > 0 ? 1000000 / iv : 100;
	int recent = 1;

	if (win < 1) {
		win = 1;
	}
	v->counts.slips++;
	abisa_v_info(v, ABISA_INFO_SLIP, d, now_us);
	for (unsigned int i = 0; i < ABISA_SLIP_HIST; i++) {
		if (v->slip_times[i] != ABISA_NONE && slot - v->slip_times[i] <= win &&
		    slot >= v->slip_times[i]) {
			recent++;
		}
	}
	for (unsigned int i = ABISA_SLIP_HIST - 1u; i > 0; i--) {
		v->slip_times[i] = v->slip_times[i - 1];
	}
	v->slip_times[0] = slot;
	if (recent > v->cfg.slips_per_s) {
		abisa_v_info(v, ABISA_INFO_SLIP_ANOMALY, recent, now_us);
	}
}

/* ---- the trellis ---- */

static void transition(const struct abisa_verifier *v, int64_t base, int64_t kprev, int64_t k,
		       int sp, int sn, int *tr, int *tn, bool *excuse, int *tam, int *slip)
{
	const int d = sn - sp;
	const int max_slip = v->cfg.max_slip;

	*tr = TR_NONE;
	*tn = 0;
	*excuse = false;
	*tam = 0;
	*slip = 0;
	if (d == 0) {
		return;
	}
	if (d < 0) {
		*excuse = true;
		if (-d <= max_slip) {
			*tr = TR_EARLY;
			*tn = d;
			*slip = 1;
		} else {
			*tr = TR_MISSING;
			*tn = -d;
			*tam = 1;
		}
		return;
	}
	/* Slots inserted after window kprev: they must hold no frames. */
	int64_t a = base + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * kprev + sp;
	int64_t b = base + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * k + sn;
	int nonframe = 0, gap_nonframe = 0;

	for (int64_t s = a; s < b; s++) {
		bool nf = abisa_v_slot_kind(v, s) != K_FRAME;

		nonframe += nf;
		gap_nonframe += nf && s >= a + (int64_t)ABISA_V1_FRAMES_PER_WINDOW;
	}
	if (nonframe >= d) {
		*tr = TR_LATE;
		*tn = d;
		*slip = d <= max_slip ? 1 : 2;
		return;
	}
	/*
	 * Hashing off and on again also starts a new payload, so only at a
	 * payload boundary may unhashed frames be explained that way, and only
	 * if the placeholder it puts on air could have gone unseen: at least 2
	 * PA reports in a row are missing there.
	 */
	const bool boundary = abisa_floor_div(k, v->track_n) * v->track_n == k;

	if (boundary && !abisa_v_pa_observed(v, a, b - 1, 1)) {
		/* No physical evidence: like an early slip, it needs a confirmation
		 * at the new shift, so another slip can't undo it to excuse a window. */
		*tr = TR_HOFF;
		*tn = d;
		*slip = 2;
		return;
	}
	/*
	 * An audio gap at a payload boundary: the broadcaster dropped a partial
	 * payload (fewer than 5N frames, no counter value used) and sent empty
	 * events, or the receiver lost them. The dropped frames have no hash.
	 */
	if (boundary && gap_nonframe > 0 &&
	    d - gap_nonframe < (int)ABISA_V1_FRAMES_PER_WINDOW * v->track_n) {
		*tr = TR_GAP;
		*tn = d;
		*slip = 1;
		return;
	}
	*tr = TR_EXTRA;
	*tn = d - nonframe;
	*tam = 1;
}

static int mismatches(const uint8_t *obs, uint8_t nbc)
{
	int m = 0;

	for (uint8_t b = 0; b < nbc; b++) {
		m += obs[b] == OBS_MISMATCH;
	}
	return m;
}

/*
 * Run the trellis over windows k0 .. k0+nw-1. Window k0 starts at shift
 * ref_shift; if first_is_ref, it is a window already judged and isn't costed.
 *
 * Benign shift changes (slips) may excuse mismatches: the window before an
 * early slip (where the dropped frames were), and the window after an early
 * slip of 2 frames. Every slip must be confirmed by a later window matching
 * at its new shift before another slip may happen, and excuses still
 * unconfirmed at the end of the run cost like tamper verdicts. (Otherwise a
 * chain of slips could explain away any mismatch or missing frames.) During
 * acquisition (no reference) window 0 is never excused: its position is the
 * candidate.
 *
 * A state is (shift, post-excuse flag, e): e = 0 nothing pending, 1 a slip
 * awaiting confirmation, 2 and 3 the same with 1 or 2 excused mismatches.
 */
#define NSF (8 * NS)
#define STATE(si, f, e) (((si) * 2 + (f)) * 4 + (e))

struct trans_cache {
	uint8_t tr;
	int8_t tn;
	uint8_t excuse;
	uint8_t tam;
	uint8_t slip;
};

static bool window_matches(const uint8_t *obs, uint8_t nbc)
{
	bool any = false;

	for (uint8_t b = 0; b < nbc; b++) {
		if (obs[b] == OBS_MISMATCH) {
			return false;
		}
		any |= obs[b] == OBS_MATCH;
	}
	return any;
}

static int popcount16(uint16_t x)
{
	int c = 0;

	for (; x != 0; x &= (uint16_t)(x - 1)) {
		c++;
	}
	return c;
}

/* Windows k and k2 hashed the same content (both payloads still tracked). */
static bool same_content(struct abisa_verifier *v, int64_t k, int64_t k2, uint8_t nbc)
{
	const int64_t n = v->track_n;
	const int64_t c1 = abisa_floor_div(k, n), c2 = abisa_floor_div(k2, n);
	const struct abisa_tracked *t1 = find_tracked(v, c1);
	const struct abisa_tracked *t2 = find_tracked(v, c2);

	if (t1 == NULL || t2 == NULL) {
		return false;
	}
	for (uint8_t b = 0; b < nbc; b++) {
		if (memcmp(abisa_payload_hash(&t1->p, b, (unsigned int)(k - c1 * n)),
			   abisa_payload_hash(&t2->p, b, (unsigned int)(k2 - c2 * n)),
			   ABISA_V1_HASH_LEN) != 0) {
			return false;
		}
	}
	return true;
}

/*
 * init_lo..init_hi: shifts window k0 may start at, relative to ref_shift, for
 * a hypothesis whose shift is uncertain: slips can go unseen in repetitive
 * audio (late ones only where non-frame slots were seen).
 */
static void dp_run(struct abisa_verifier *v, int64_t k0, int nw, int64_t base, int16_t ref_shift,
		   bool first_is_ref, int init_lo, int init_hi, bool free_start,
		   struct abisa_dp_out *out)
{
	const int64_t n = v->track_n;
	const uint8_t nbc = abisa_nb_check(v, v->track_b);
	const int max_slip = v->cfg.max_slip;
	uint32_t cost[NSF], ncost[NSF];
	struct trans_cache tc[NS][NS];
	uint16_t mmask[ABISA_DP_MAX_WIN];   /* shifts at which window i matches */
	uint16_t xmask[ABISA_DP_MAX_WIN];   /* ... at which it mismatches */
	uint16_t nmask[ABISA_DP_MAX_WIN];   /* ... at which its frames aren't in (yet) */
	bool uni[ABISA_DP_MAX_WIN];         /* window i: same hash as i+1, i+1 shift-invariant */
	const struct abisa_tracked *tw[ABISA_DP_MAX_WIN];
	unsigned int ww[ABISA_DP_MAX_WIN];

	memset(out, 0, sizeof(*out));
	v->trellis_runs++;
	out->nwin = nw;
	out->last_match = -1;
	out->last_dist = -1;
	for (int i = 0; i < nw; i++) {
		int64_t k = k0 + i;
		int64_t ctr = abisa_floor_div(k, n);
		unsigned int w = (unsigned int)(k - ctr * n);
		const struct abisa_tracked *t = find_tracked(v, ctr);

		tw[i] = t;
		ww[i] = w;
		mmask[i] = 0;
		xmask[i] = 0;
		nmask[i] = 0;
		for (int si = 0; si < NS; si++) {
			int64_t s =
				base + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * k + ref_shift + si - R;

			for (uint8_t b = 0; b < nbc; b++) {
				v->u.v1.dp_obs[i][si][b] =
					(t == NULL || (first_is_ref && i == 0))
						? (uint8_t)OBS_NONE
						: (uint8_t)abisa_v_win_obs(
							  v, b, s, abisa_payload_hash(&t->p, b, w));
			}
			if (window_matches(v->u.v1.dp_obs[i][si], nbc)) {
				mmask[i] |= (uint16_t)(1u << si);
			} else if (mismatches(v->u.v1.dp_obs[i][si], nbc) > 0) {
				xmask[i] |= (uint16_t)(1u << si);
			}
			for (uint8_t b = 0; b < nbc; b++) {
				uint8_t o = v->u.v1.dp_obs[i][si][b];

				if (o == OBS_NOFRAMES || o == OBS_PENDING || o == OBS_NONE) {
					nmask[i] |= (uint16_t)(1u << si);
				}
			}
		}
	}
	/*
	 * Distinctive: the window matches at one shift only, its frames are in at
	 * every shift (at a join, earlier shifts weren't received and prove
	 * nothing), and at least half the other shifts were seen to mismatch
	 * (losses may hide the rest). A window that hashed the same content as a
	 * neighbour (silence, a steady tone) needs every other shift seen to
	 * mismatch: at the edge of such a run, the lost shifts on the run's side
	 * would match too. Otherwise mark it so it never compares equal to a
	 * single-shift mask.
	 */
	for (int i = 0; i < nw; i++) {
		if (popcount16(mmask[i]) != 1 || nmask[i] != 0 ||
		    popcount16(xmask[i]) < (NS - 1) / 2 ||
		    (popcount16(xmask[i]) < NS - 1 &&
		     (same_content(v, k0 + i, k0 + i - 1, nbc) ||
		      same_content(v, k0 + i, k0 + i + 1, nbc)))) {
			mmask[i] |= (uint16_t)(1u << 15);
		}
	}
	/*
	 * In repetitive audio (window i+1 matches at several shifts and window i
	 * hashed the same content) dropping a frame changes nothing, so an early
	 * slip can't explain a mismatch of window i.
	 */
	for (int i = 0; i < nw; i++) {
		bool same = i + 1 < nw && tw[i] != NULL && tw[i + 1] != NULL &&
			    popcount16((uint16_t)(mmask[i + 1] & 0x7FFFu)) >= 2;

		for (uint8_t b = 0; same && b < nbc; b++) {
			same = memcmp(abisa_payload_hash(&tw[i]->p, b, ww[i]),
				      abisa_payload_hash(&tw[i + 1]->p, b, ww[i + 1]),
				      ABISA_V1_HASH_LEN) == 0;
		}
		uni[i] = same;
	}
	for (int x = 0; x < NSF; x++) {
		cost[x] = COST_INF;
	}
	for (int d = init_lo; d <= init_hi; d++) {
		int si = R + d;
		int ad = d < 0 ? -d : d;

		if (si < 0 || si >= NS) {
			continue;
		}
		/*
		 * A hidden slip may move the start, but not to a shift at which the
		 * reference window (judged earlier, not costed here) mismatches:
		 * that would hide an anomaly in it.
		 */
		if (d != 0 && first_is_ref && !free_start) {
			/* The received content there must equal what was judged. */
			bool bad = false;
			int64_t s0 = base + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * k0 + ref_shift;

			for (uint8_t b = 0; b < nbc && !bad; b++) {
				uint8_t h_old[ABISA_V1_HASH_LEN], h_new[ABISA_V1_HASH_LEN];

				bad = abisa_v_win_hash(v, b, s0, h_old) &&
				      abisa_v_win_hash(v, b, s0 + d, h_new) &&
				      memcmp(h_old, h_new, ABISA_V1_HASH_LEN) != 0;
			}
			if (bad) {
				continue;
			}
		}
		cost[STATE(si, 0, 0)] =
			(uint32_t)((ad + max_slip - 1) / (max_slip > 0 ? max_slip : 1)) * COST_S +
			(uint32_t)ad;
	}
	for (int i = 1; i < nw; i++) {
		const bool pre_fixed = (i - 1 == 0) && !first_is_ref;

		for (int si = 0; si < NS; si++) {
			for (int sj = 0; sj < NS; sj++) {
				int tr, tn, tam, slip;
				bool excuse;

				transition(v, base, k0 + i - 1, k0 + i, ref_shift + si - R,
					   ref_shift + sj - R, &tr, &tn, &excuse, &tam, &slip);
				tc[si][sj].tr = (uint8_t)tr;
				tc[si][sj].tn = (int8_t)tn;
				tc[si][sj].excuse =
					(uint8_t)(excuse && !pre_fixed && tr == TR_EARLY && !uni[i - 1]);
				tc[si][sj].tam = (uint8_t)tam;
				tc[si][sj].slip = (uint8_t)slip;
			}
		}
		for (int x = 0; x < NSF; x++) {
			ncost[x] = COST_INF;
		}
		for (int x = 0; x < NSF; x++) {
			if (cost[x] == COST_INF) {
				continue;
			}
			const int si = x / 8, f = (x / 4) % 2, e = x % 4;
			const uint8_t *ob = v->u.v1.dp_obs[i - 1][si];
			const int mm = mismatches(ob, nbc);
			/*
			 * Window i-1 under earlier slips: a distinctive match (at this
			 * shift only) confirms them. Repetitive audio matches at any
			 * shift and confirms nothing.
			 */
			const bool dist = mmask[i - 1] == (uint16_t)(1u << si);
			int e_mid = dist ? 0 : e;
			uint32_t base_cost = cost[x];

			/* excused as the window after a 2-frame slip (not in repetitive audio) */
			const bool f_excuse = f == 1 && mm > 0 && !uni[i - 1];

			if (f_excuse) {
				e_mid = (e_mid < 1 ? 1 : e_mid) + 1;
			}
			for (int sj = 0; sj < NS; sj++) {
				const struct trans_cache *q = &tc[si][sj];
				int ej = e_mid;
				uint32_t cc = base_cost;

				if (sj != si && q->tr != TR_LATE && q->tr != TR_GAP) {
					/*
					 * Early slips (and tamper transitions) wait for a match at
					 * the new shift before another may happen. Late slips and
					 * gaps show up as empty or lost slots and excuse nothing,
					 * so they need no confirmation and may sit between an early
					 * slip and its confirmation.
					 */
					if (e_mid > 0) {
						continue; /* an earlier slip isn't confirmed yet */
					}
					ej = 1;
				}
				if (mm > 0 && !f_excuse) {
					if (q->excuse) {
						ej++;
					} else if (q->tr != TR_MISSING) {
						cc += (uint32_t)mm * COST_T;
					}
				}
				if (ej > 3) {
					ej = 3;
				}
				cc += (uint32_t)q->tam * COST_T + (uint32_t)q->slip * COST_S +
				      (uint32_t)(sj > R ? sj - R : R - sj);
				int fj = (q->tr == TR_EARLY && q->tn == -2) ? 1 : 0;
				int y = STATE(sj, fj, ej);

				if (cc < ncost[y]) {
					ncost[y] = cc;
					v->u.v1.dp_prev[i][y] = (uint8_t)x;
					v->u.v1.dp_tr[i][y] = q->tr;
					v->u.v1.dp_tn[i][y] = q->tn;
				}
			}
		}
		memcpy(cost, ncost, sizeof(cost));
	}
	{
		uint32_t cmin = COST_INF;

		for (int x = 0; x < NSF; x++) {
			cmin = cost[x] < cmin ? cost[x] : cmin;
		}
		out->tamper_committed = cmin == COST_INF ? 0 : (int)(cmin / COST_T);
	}
	/*
	 * Excuses still unconfirmed at the end cost like tamper verdicts. A
	 * mismatch in the last window waits for the next payload, but costs a
	 * little more than a slip: a path on which it matches is preferred.
	 */
	int best = -1;
	uint32_t best_cost = COST_INF;

	for (int x = 0; x < NSF; x++) {
		if (cost[x] == COST_INF) {
			continue;
		}
		int e = x % 4;
		int f = (x / 4) % 2;
		const int mm_last = mismatches(v->u.v1.dp_obs[nw - 1][x / 8], nbc);

		if (mmask[nw - 1] == (uint16_t)(1u << (x / 8))) {
			e = 0; /* a distinctive last window confirms pending slips too */
		}
		if (f == 1 && mm_last > 0) {
			/* The last window excused as the one after a 2-frame slip:
			 * nothing has confirmed that slip yet. */
			e = (e < 1 ? 1 : e) + 1;
		}
		/*
		 * An early slip nothing has confirmed yet costs one more slip:
		 * otherwise, with nothing to excuse, it ties with a late slip that
		 * empty slots prove, and wins on distance.
		 */
		uint32_t cc = cost[x] + (uint32_t)(e > 1 ? e - 1 : 0) * COST_T +
			      (e == 1 ? COST_S : 0);

		if (f == 0) {
			cc += (uint32_t)mm_last * COST_P;
		}
		if (best < 0 || cc < best_cost) {
			best = x;
			best_cost = cc;
		}
	}
	out->tamper = (int)(best_cost / COST_T);

	/* Backtrack. */
	int x = best;

	if (x < 0) {
		return;
	}
	for (int i = nw - 1; i >= 0; i--) {
		int32_t sh = (int32_t)ref_shift + x / 8 - R;

		if (sh < INT16_MIN) {
			sh = INT16_MIN;
		} else if (sh > INT16_MAX) {
			sh = INT16_MAX;
		}
		out->shift[i] = (int16_t)sh;
		if (i > 0) {
			out->trans[i] = v->u.v1.dp_tr[i][x];
			out->trans_n[i] = v->u.v1.dp_tn[i][x];
			x = v->u.v1.dp_prev[i][x];
		}
	}
	for (int i = 0; i < nw; i++) {
		int sidx = (int)out->shift[i] - (int)ref_shift + R;

		if (sidx < 0) {
			sidx = 0;
		} else if (sidx >= NS) {
			sidx = NS - 1;
		}
		bool pre_fixed = (i == 0) && !first_is_ref;
		bool excused = (!pre_fixed && i + 1 < nw && out->trans[i + 1] == TR_MISSING) ||
			       (!uni[i] && ((!pre_fixed && i + 1 < nw && out->trans[i + 1] == TR_EARLY) ||
					    (i > 0 && out->trans[i] == TR_EARLY &&
					     out->trans_n[i] == -2)));
		bool late_adj = out->trans[i] == TR_LATE ||
				(i + 1 < nw && out->trans[i + 1] == TR_LATE);
		bool matched = false;

		for (uint8_t b = 0; b < nbc; b++) {
			uint8_t r;

			switch (v->u.v1.dp_obs[i][sidx][b]) {
			case OBS_MATCH:
				r = ABISA_H_OK;
				matched = true;
				break;
			case OBS_MISMATCH:
				r = (i == nw - 1 && !excused)
					    ? ABISA_H_PENDING
					    : (excused ? ABISA_H_SLIP : ABISA_H_TAMPER);
				break;
			case OBS_LOSS:
				r = ABISA_H_LOSS;
				break;
			case OBS_EMPTY:
				r = late_adj ? ABISA_H_SLIP : ABISA_H_GAP;
				/*
				 * More empty events than any slip leaves, inside a window
				 * whose neighbours match distinctively at the same shift:
				 * hashed frames were replaced by empty events (an audio gap
				 * drops its partial payload, so no published window covers
				 * one).
				 */
				if (!late_adj && i > 0 && i + 1 < nw &&
				    out->shift[i - 1] == out->shift[i] &&
				    out->shift[i + 1] == out->shift[i] &&
				    mmask[i - 1] == (uint16_t)(1u << sidx) &&
				    mmask[i + 1] == (uint16_t)(1u << sidx) &&
				    abisa_v_win_empty(
					    v, b,
					    base + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * (k0 + i) +
						    out->shift[i]) > v->cfg.max_slip) {
					r = ABISA_H_TAMPER;
				}
				break;
			case OBS_NOFRAMES:
				r = ABISA_H_NOFRAMES;
				break;
			default:
				r = ABISA_H_PENDING;
				break;
			}
			out->res[i][b] = r;
		}
		if (matched) {
			out->matches++;
			out->last_match = i;
			if (mmask[i] == (uint16_t)(1u << sidx)) {
				out->last_dist = i;
			}
		}
	}
	for (int i = 1; i < nw; i++) {
		out->slips += out->trans[i] == TR_EARLY || out->trans[i] == TR_LATE;
	}
}

/* ---- acquisition ---- */

/*
 * The soft lag: how long after its newest frame a payload arrives, learned
 * from confirmed placements (lag field or not). It stands in for the lag
 * field when a payload has none, so that a placement a whole period of
 * periodic audio early can't pass unconfirmed.
 */
static bool soft_lag(const struct abisa_verifier *v, int64_t *d_lo, int64_t *d_hi)
{
	int64_t lo = INT64_MAX, hi = INT64_MIN;

	if (v->soft_n < 3) {
		return false;
	}
	/* Its whole observed range: a jittery delay just widens it. */
	for (unsigned int i = 0; i < v->soft_n; i++) {
		lo = v->soft_d[i] < lo ? v->soft_d[i] : lo;
		hi = v->soft_d[i] > hi ? v->soft_d[i] : hi;
	}
	*d_lo = lo;
	*d_hi = hi;
	return true;
}

/* Forget the old delay: 3 samples of the one just confirmed. */
static void soft_seed(struct abisa_verifier *v, int64_t d)
{
	if (d < -16 || d > 2000) {
		v->soft_n = 0;
		v->soft_i = 0;
		return;
	}
	for (unsigned int i = 0; i < 3; i++) {
		v->soft_d[i] = (int16_t)d;
	}
	v->soft_n = 3;
	v->soft_i = 3;
}

static void soft_learn(struct abisa_verifier *v, int64_t d)
{
	if (d < -16 || d > 2000) {
		return;
	}
	v->soft_d[v->soft_i] = (int16_t)d;
	v->soft_i = (uint8_t)((v->soft_i + 1) % 8);
	if (v->soft_n < 8) {
		v->soft_n++;
	}
}

/*
 * Without a lag field, the window the soft lag gives (at least one PA
 * interval of delivery spread, as with a lag). It only labels placements:
 * outside it, a placement is tentative.
 */
static bool soft_range(const struct abisa_verifier *v, const struct abisa_tracked *t, int64_t *lo,
		       int64_t *hi)
{
	int64_t ps = pa_slots(v);
	int64_t widen = ps * (t->missed_pa < 2 ? t->missed_pa : 2);
	int64_t d_lo, d_hi;

	if (abisa_lag_present(t->p.f.lag_field) || t->t_slot == ABISA_NONE ||
	    !soft_lag(v, &d_lo, &d_hi)) {
		return false;
	}
	*hi = t->t_slot - d_lo + 8;
	*lo = t->t_slot - (d_hi > d_lo + ps ? d_hi : d_lo + ps) - 5 - widen;
	return true;
}

/*
 * Where t's newest frame may be: the lag window (around the slot the lag
 * field points at), or the wide window used without a lag field and as a
 * fallback when a broadcaster's lag convention differs from ours.
 */
static void acq_range(const struct abisa_verifier *v, const struct abisa_tracked *t, bool wide,
		      int64_t *lo, int64_t *hi)
{
	int64_t ps = pa_slots(v);
	/* A payload is normally on air for about 2 PA events: missing more
	 * than that before it doesn't make it older. */
	int64_t widen = ps * (t->missed_pa < 2 ? t->missed_pa : 2);

	if (!wide && abisa_lag_present(t->p.f.lag_field)) {
		int64_t lag = t->p.f.lag_field & ABISA_LAG_MASK;

		*hi = t->t_slot - lag + 8;
		*lo = t->t_slot - lag - (ps + 5) - widen;
	} else {
		*hi = t->t_slot + 8;
		*lo = t->t_slot - 6 * ps - widen;
	}
}

/*
 * Whether some window of t matches at one of the shifts a trellis based at
 * `base` would look at. Without one, dp_run() finds no match and the
 * candidate is dropped: this is the same lookup (the same windows, shifts
 * and BISes) without the trellis, which costs far more. When t's content was
 * altered, nothing matches anywhere and a search would otherwise run the
 * trellis at every position of its window.
 */
static bool cand_may_match(struct abisa_verifier *v, const struct abisa_tracked *t, int64_t base)
{
	const int64_t n = v->track_n;
	const uint8_t nbc = abisa_nb_check(v, v->track_b);

	for (int64_t k = t->ctr * n; k < t->ctr * n + n; k++) {
		int64_t ctr = abisa_floor_div(k, n);
		unsigned int w = (unsigned int)(k - ctr * n);
		const struct abisa_tracked *tw = find_tracked(v, ctr);

		if (tw == NULL) {
			continue;
		}
		for (int si = 0; si < NS; si++) {
			int64_t s = base + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * k + si - R;

			for (uint8_t b = 0; b < nbc; b++) {
				if (abisa_v_win_obs(v, b, s, abisa_payload_hash(&tw->p, b, w)) ==
				    OBS_MATCH) {
					return true;
				}
			}
		}
	}
	return false;
}

/* Search a window for alignments that explain t with no tampering. */
static int search_range(struct abisa_verifier *v, const struct abisa_tracked *t, bool wide,
			struct cand *out, int max, bool *full_frames)
{
	const int64_t n = v->track_n;
	const int64_t fpw = ABISA_V1_FRAMES_PER_WINDOW;
	struct abisa_dp_out *dp = &v->u.v1.dp_scratch;
	int nc = 0;
	int64_t lo, hi;

	*full_frames = false;
	if (t->t_slot == ABISA_NONE) {
		return 0;
	}
	acq_range(v, t, wide, &lo, &hi);
	for (int64_t s_new = hi; s_new >= lo; s_new--) {
		int64_t s0 = s_new - (fpw * n - 1);
		int64_t base = s0 - fpw * t->ctr * n;

		if (!cand_may_match(v, t, base)) {
			continue;
		}
		dp_run(v, t->ctr * n, (int)n, base, 0, false, 0, 0, false, dp);
		if (dp->tamper != 0 || dp->matches == 0) {
			continue;
		}
		struct cand c = {
			.base = base,
			.s0 = s0 + dp->shift[dp->last_match],
			.k_lm = t->ctr * n + dp->last_match,
			.shift_lm = dp->shift[dp->last_match],
			.matches = dp->matches,
			.slips = dp->slips,
			.k_dist = dp->last_dist >= 0 ? t->ctr * n + dp->last_dist : ABISA_NONE,
			.shift_dist = dp->last_dist >= 0 ? dp->shift[dp->last_dist] : 0,
		};
		int64_t key = base + fpw * c.k_lm + c.shift_lm;
		int dup = -1;

		for (int i = 0; i < nc; i++) {
			if (out[i].base + fpw * out[i].k_lm + out[i].shift_lm == key) {
				dup = i;
			}
		}
		if (dup >= 0) {
			/* Same alignment: keep the simpler explanation. */
			if (c.slips < out[dup].slips ||
			    (c.slips == out[dup].slips && c.matches > out[dup].matches)) {
				out[dup] = c;
			}
			continue;
		}
		if (nc < max) {
			out[nc++] = c;
		} else {
			int worst = 0;

			for (int i = 1; i < nc; i++) {
				if (out[i].matches < out[worst].matches) {
					worst = i;
				}
			}
			if (c.matches > out[worst].matches) {
				out[worst] = c;
			}
		}
	}
	if (nc == 0) {
		/*
		 * Every frame it could cover was received: it isn't on air
		 * anywhere. Not unless the oldest place it could be has come in:
		 * a payload judged at its deadline because SDUs stopped arriving
		 * (the receiver's queue overflowed, say, while PA reports kept
		 * coming) can't verify, it hasn't failed to.
		 */
		int64_t last = abisa_v_min_last(v);
		int64_t end = hi + R;
		bool full = last != ABISA_NONE && last >= lo;

		if (full && end > last) {
			end = last;
		}
		for (int64_t s = lo - (fpw * n - 1); full && s <= end; s++) {
			full = abisa_v_slot_all_valid(v, s);
		}
		*full_frames = full;
	}
	return nc;
}

/*
 * The lag window first; then, for a payload with a lag field, the wide
 * window, in case this broadcaster stamps the lag differently. The offset
 * isn't learned: in periodic audio the wide window can hold an earlier
 * period of the same content, and learning that would misplace every later
 * payload by a period.
 */
static int search(struct abisa_verifier *v, const struct abisa_tracked *t, struct cand *out,
		  int max, bool *full_frames, bool *from_wide, int64_t now_us)
{
	int nc = search_range(v, t, false, out, max, full_frames);
	bool full_wide;
	int64_t slo, shi;

	*from_wide = false;
	if (!abisa_lag_present(t->p.f.lag_field)) {
		/*
		 * The wide range: tentative if the soft lag puts every candidate
		 * elsewhere (a whole period early in periodic audio, say), or, at
		 * the join before a soft lag exists, if every candidate's newest
		 * frame lies more than 3 slots after the PA arrived (a period-late
		 * copy, or a deep controller queue that 3 payloads will confirm).
		 */
		if (nc > 0 && t->t_slot != ABISA_NONE) {
			bool have_soft = soft_range(v, t, &slo, &shi);
			bool inside = false;

			for (int i = 0; i < nc; i++) {
				int64_t newest = out[i].s0 - 1 +
						 (int64_t)ABISA_V1_FRAMES_PER_WINDOW * v->track_n;

				out[i].in_soft = have_soft ? (newest >= slo - 2 && newest <= shi + 2)
							   : (newest <= t->t_slot + 3);
				inside = inside || out[i].in_soft;
			}
			*from_wide = !inside;
		}
		return nc;
	}
	if (nc > 0 || t->t_slot == ABISA_NONE) {
		return nc;
	}
	/*
	 * Only if the lag window's frames were received and simply didn't match:
	 * when they were lost, looking further back finds nothing true, and in
	 * periodic audio it finds an earlier period.
	 */
	{
		int64_t lo, hi, got = 0, all = 0;

		acq_range(v, t, false, &lo, &hi);
		for (int64_t s = lo - (int64_t)ABISA_V1_FRAMES_PER_WINDOW * v->track_n + 1; s <= hi;
		     s++) {
			all++;
			got += abisa_v_slot_all_valid(v, s);
		}
		if (all == 0 || got * 4 < all * 3) {
			return 0;
		}
	}
	nc = search_range(v, t, true, out, max, &full_wide);
	if (nc > 0) {
		/* The newest frame under the best candidate vs. where the lag put it. */
		int64_t lag = t->p.f.lag_field & ABISA_LAG_MASK;
		int64_t newest = out[0].s0 + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * v->track_n - 1;
		int64_t bias = newest - (t->t_slot - lag);

		if (bias > INT16_MAX / 2) {
			bias = INT16_MAX / 2;
		} else if (bias < INT16_MIN / 2) {
			bias = INT16_MIN / 2;
		}
		abisa_v_info(v, ABISA_INFO_LAG_MISMATCH, (int32_t)bias, now_us);
		*full_frames = false;
		*from_wide = true;
	} else {
		*full_frames = *full_frames && full_wide;
	}
	return nc;
}

/* ---- applying trellis results ---- */

static uint8_t merge(uint8_t a, uint8_t b)
{
	if (a == b) {
		return a;
	}
	if (a == ABISA_H_PENDING || b == ABISA_H_PENDING) {
		return ABISA_H_PENDING;
	}
	if (a == ABISA_H_OK || b == ABISA_H_OK) {
		return ABISA_H_AMBIGUOUS;
	}
	if (a == ABISA_H_TAMPER) {
		return b;
	}
	return a;
}

/* A window of a placed payload whose verdict isn't final yet. */
static bool window_open(struct abisa_verifier *v, int64_t k)
{
	const int64_t n = v->track_n;
	int64_t ctr = abisa_floor_div(k, n);
	unsigned int w = (unsigned int)(k - ctr * n);
	const struct abisa_tracked *t = find_tracked(v, ctr);

	if (t == NULL || t->final || t->state != TS_PLACED) {
		return false;
	}
	for (uint8_t b = 0; b < v->track_b; b++) {
		if (!t->fin[b * (unsigned int)n + w]) {
			return true;
		}
	}
	return false;
}

/*
 * k is the excused window: the one just before the window into which a
 * TR_EXTRA or TR_MISSING transition was just reported. Finalize any SLIP
 * verdict on it (other open verdicts stay open) so k_final and shift advance
 * past it instead of re-evaluating the transition on later payloads.
 */
static void finalize_excused_window(struct abisa_verifier *v, int64_t k)
{
	const int64_t n = v->track_n;
	const int64_t ctr = abisa_floor_div(k, n);
	const unsigned int w = (unsigned int)(k - ctr * n);
	struct abisa_tracked *t = find_tracked(v, ctr);

	if (t == NULL || t->final) {
		return;
	}
	for (uint8_t b = 0; b < v->track_b; b++) {
		unsigned int idx = b * (unsigned int)n + w;

		if (!t->fin[idx] && t->res[idx] == ABISA_H_SLIP) {
			t->fin[idx] = 1;
		}
	}
}

static void apply_results(struct abisa_verifier *v, const int64_t *k0, const int *nwh,
			  bool first_is_ref, int64_t now_us)
{
	const int64_t n = v->track_n;
	const uint8_t nb = v->track_b;
	const int skip = first_is_ref ? 1 : 0;
	int64_t k_lo = INT64_MAX, k_hi = INT64_MIN, final_k = INT64_MAX, final_ok = INT64_MAX;
	bool certain = v->n_hyp > 0;
	bool tentative = false;

	if (v->n_hyp == 0) {
		finish_complete(v, now_us);
		return;
	}

	/* A placement the lag field doesn't support decides nothing until confirmed. */
	for (unsigned int h = 0; h < v->n_hyp; h++) {
		tentative = tentative || v->u.v1.hyp[h].tentative;
	}

	/*
	 * Finality. A match is a match: OK (and verdicts that only depend on
	 * what was received) are final once a later window matches. Verdicts
	 * that depend on the chosen path (tamper, slip, ambiguous) wait for a
	 * later distinctive match, since repetitive audio could still hide the
	 * explanation, unless every alignment needs tampering whatever comes.
	 */
	for (unsigned int h = 0; h < v->n_hyp; h++) {
		int lm = v->u.v1.dp[h].last_match;
		int ld = v->u.v1.dp[h].last_dist;
		int64_t fk = (ld >= skip) ? k0[h] + ld : k0[h] + skip - 1;
		int64_t fo = (lm >= skip) ? k0[h] + lm : k0[h] + skip - 1;

		if (k0[h] + skip < k_lo) {
			k_lo = k0[h] + skip;
		}
		if (k0[h] + nwh[h] - 1 > k_hi) {
			k_hi = k0[h] + nwh[h] - 1;
		}
		if (fk < final_k) {
			final_k = fk;
		}
		if (fo < final_ok) {
			final_ok = fo;
		}
		certain = certain && v->u.v1.dp[h].tamper_committed > 0;
	}
	for (int64_t k = k_lo; k <= k_hi; k++) {
		int64_t ctr = abisa_floor_div(k, n);
		unsigned int w = (unsigned int)(k - ctr * n);
		struct abisa_tracked *t = find_tracked(v, ctr);

		if (t == NULL || t->final) {
			continue;
		}
		t->tentative = tentative;
		for (uint8_t b = 0; b < nb; b++) {
			unsigned int idx = b * (unsigned int)n + w;
			bool have = false;
			uint8_t r = ABISA_H_PENDING;

			if (t->fin[idx]) {
				continue;
			}
			if (b >= v->stream.num_bis) {
				t->res[idx] = ABISA_H_UNSUPPORTED;
				t->fin[idx] = 1;
				continue;
			}
			for (unsigned int h = 0; h < v->n_hyp; h++) {
				int64_t i = k - k0[h];

				if (i < skip || i >= nwh[h]) {
					continue;
				}
				uint8_t cur = v->u.v1.dp[h].res[i][b];

				r = have ? merge(r, cur) : cur;
				have = true;
			}
			if (!have) {
				continue;
			}
			t->res[idx] = r;
			bool stable = r == ABISA_H_OK || r == ABISA_H_LOSS || r == ABISA_H_GAP ||
				      r == ABISA_H_NOFRAMES;

			if (!tentative && !t->suspect &&
			    (k <= final_k || (k <= final_ok && (stable || (certain && r == ABISA_H_TAMPER))))) {
				if (r == ABISA_H_PENDING) {
					t->res[idx] = ABISA_H_UNRESOLVED;
				}
				t->fin[idx] = 1;
				if (r == ABISA_H_TAMPER && !t->alerted) {
					t->alerted = true;
					abisa_v_alert(v, ABISA_ALERT_ALTERED, &t->p, (uint8_t)w, 1,
						     now_us);
				}
			}
		}
	}

	/* Transitions that became final: slips, extra and missing frames. */
	if (v->n_hyp == 1 && !tentative) {
		const struct abisa_dp_out *d = &v->u.v1.dp[0];

		for (int i = 1; i < nwh[0]; i++) {
			int64_t k = k0[0] + i;
			bool tam = d->trans[i] == TR_EXTRA || d->trans[i] == TR_MISSING;

			if ((k > final_k && !(certain && tam && k <= final_ok)) || i < skip) {
				continue;
			}
			if (d->trans[i] == TR_NONE) {
				continue;
			}
			int64_t ctr = abisa_floor_div(k, n);
			struct abisa_tracked *t = find_tracked(v, ctr);
			const struct abisa_payload *p = t != NULL ? &t->p : NULL;
			uint8_t w = (uint8_t)(k - ctr * n);
			int64_t slot = v->u.v1.hyp[0].base +
				       (int64_t)ABISA_V1_FRAMES_PER_WINDOW * k + d->shift[i];

			if (t != NULL && w < 64u) {
				if ((t->trans_done & (1ULL << w)) != 0u) {
					continue;
				}
				t->trans_done |= 1ULL << w;
			}

			switch (d->trans[i]) {
			case TR_EARLY:
			case TR_LATE:
			case TR_HOFF:
				note_slip(v, slot, d->trans_n[i], now_us);
				break;
			case TR_GAP:
				v->counts.gaps++;
				abisa_v_info(v, ABISA_INFO_GAP, d->trans_n[i], now_us);
				break;
			case TR_EXTRA:
				finalize_excused_window(v, k - 1);
				abisa_v_alert(v, ABISA_ALERT_EXTRA_FRAMES, p, w, d->trans_n[i], now_us);
				break;
			case TR_MISSING:
				finalize_excused_window(v, k - 1);
				abisa_v_alert(v, ABISA_ALERT_MISSING_FRAMES, p, w, d->trans_n[i],
					     now_us);
				break;
			default:
				break;
			}
		}
	}

	/*
	 * Advance the hypotheses and note where the newest payload sits. The
	 * next run starts at the last match, but not past a window whose
	 * verdict is still open, so that it can be judged again.
	 */
	for (unsigned int h = 0; h < v->n_hyp; h++) {
		int lm = v->u.v1.dp[h].last_match;
		int ld = v->u.v1.dp[h].last_dist;

		for (int i = skip; i <= lm; i++) {
			if (window_open(v, k0[h] + i)) {
				lm = i - 1;
				break;
			}
		}
		if (lm >= skip) {
			v->u.v1.hyp[h].k_final = k0[h] + lm;
			v->u.v1.hyp[h].shift = v->u.v1.dp[h].shift[lm];
		}
		if (ld >= skip) {
			v->u.v1.hyp[h].k_dist = k0[h] + ld;
			v->u.v1.hyp[h].shift_dist = v->u.v1.dp[h].shift[ld];
			v->u.v1.hyp[h].anchored =
				v->u.v1.hyp[h].anchored || (v->n_hyp == 1 && !tentative);
		}
	}
	for (unsigned int i = 0; i < ABISA_MAX_TRACKED; i++) {
		struct abisa_tracked *t = &v->u.v1.tracked[i];
		int64_t kw0 = t->ctr * n;
		int64_t i0 = kw0 - k0[0];
		int64_t i1 = kw0 + n - 1 - k0[0];

		if (!t->used || t->state != TS_PLACED || i0 < 0 || i1 >= nwh[0]) {
			continue;
		}
		t->placed = true;
		t->start_slot = v->u.v1.hyp[0].base + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * kw0 +
				v->u.v1.dp[0].shift[i0];
		t->shift = v->u.v1.dp[0].shift[i1];
		for (int w = 0; w < n && w < (int)ABISA_MAX_HASHES; w++) {
			t->win_shift[w] =
				(int8_t)(v->u.v1.dp[0].shift[i0 + w] - v->u.v1.dp[0].shift[i0]);
		}
		if (v->newest_tracked == (int)i) {
			/*
			 * Where the newest payload ends, for the frozen-PA check, only if
			 * a distinctive match placed it; in repetitive audio the frozen
			 * check takes the latest end the lag field allows instead.
			 */
			const struct abisa_hyp *h0 = &v->u.v1.hyp[0];

			v->newest_end = ABISA_NONE;
			if (v->n_hyp == 1 && h0->anchored && h0->k_dist != ABISA_NONE &&
			    h0->k_dist >= kw0) {
				v->newest_end =
					h0->base +
					(int64_t)ABISA_V1_FRAMES_PER_WINDOW * (kw0 + n - 1) +
					v->u.v1.dp[0].shift[i1] + 4;
				if (!tentative && t->t_slot != ABISA_NONE) {
					soft_learn(v, t->t_slot - v->newest_end);
				}
			}
		}
	}
	finish_complete(v, now_us);
}

static void measure_pending(struct abisa_verifier *v, const struct abisa_tracked *t,
			    int64_t now_us);

/*
 * Make the candidates the hypotheses and judge t under them. A tentative
 * placement (the lag field doesn't support it) decides nothing until a later
 * payload confirms it.
 */
static void commit(struct abisa_verifier *v, struct abisa_tracked *t, const struct cand *c, int nc,
		   bool wide, int64_t now_us)
{
	const int64_t n = v->track_n;
	int64_t k0[ABISA_MAX_HYP] = {0};
	int nwh[ABISA_MAX_HYP] = {0};
	bool collapsed = false;
	int64_t from = t->ctr;

	/*
	 * Payloads judged under a tentative placement that this one replaces are
	 * judged again under the new one: placed a period early in periodic
	 * audio, an altered payload matched the previous cycle's frames.
	 */
	if (!v->seg_break && v->n_hyp > 0) {
		bool was_unanchored = true;

		for (unsigned int h = 0; h < v->n_hyp; h++) {
			was_unanchored = was_unanchored && !v->u.v1.hyp[h].anchored;
		}
		for (unsigned int i = 0; was_unanchored && i < ABISA_MAX_TRACKED; i++) {
			const struct abisa_tracked *o = &v->u.v1.tracked[i];

			if (o->used && o->state == TS_PLACED && o->ctr < from &&
			    (t->ctr - o->ctr + 1) * n + 1 <= (int64_t)ABISA_DP_MAX_WIN) {
				from = o->ctr;
			}
		}
	}
	/*
	 * A payload whose windows all hashed the same content (silence, a steady
	 * tone) fits everywhere; its alignments are equivalent for checking
	 * content. Keep the one nearest where the lag field puts it, unanchored:
	 * a contradiction later re-acquires without classifying a jump.
	 */
	if (nc > 1) {
		const uint8_t nbc = abisa_nb_check(v, v->track_b);
		bool uniform = true;

		for (int64_t w = 1; uniform && w < n; w++) {
			for (uint8_t b = 0; uniform && b < nbc; b++) {
				uniform = memcmp(abisa_payload_hash(&t->p, b, 0),
						 abisa_payload_hash(&t->p, b, (unsigned int)w),
						 ABISA_V1_HASH_LEN) == 0;
			}
		}
		if (uniform && t->t_slot != ABISA_NONE) {
			int64_t want = t->t_slot - (abisa_lag_present(t->p.f.lag_field)
							    ? (t->p.f.lag_field & ABISA_LAG_MASK)
							    : 0) -
				       (int64_t)ABISA_V1_FRAMES_PER_WINDOW * n - 2;
			int best = 0;

			for (int h = 1; h < nc; h++) {
				int64_t dh = c[h].s0 - want, db = c[best].s0 - want;

				if ((dh < 0 ? -dh : dh) < (db < 0 ? -db : db)) {
					best = h;
				}
			}
			c = &c[best];
			nc = 1;
			collapsed = true;
		}
	}
	/*
	 * Judge the earlier tentative payloads again only from a placement that
	 * anchors (one candidate, matched distinctively). From any other, they
	 * can't be judged: they are never OK.
	 */
	const bool anchorable = nc == 1 && !collapsed && c[0].k_dist != ABISA_NONE && !wide;
	const bool rejudge = from < t->ctr && anchorable;
	const uint8_t tent = wide ? TENT_LAG : TENT_NONE;

	if (from < t->ctr) {
		for (unsigned int i = 0; i < ABISA_MAX_TRACKED; i++) {
			struct abisa_tracked *o = &v->u.v1.tracked[i];

			if (!o->used || o->state != TS_PLACED || o->ctr < from || o->ctr >= t->ctr) {
				continue;
			}
			if (!anchorable) {
				o->suspect = true;
			} else if (!o->alerted) {
				for (int j = 0; j < nh_of(o); j++) {
					o->fin[j] = 0;
				}
			}
		}
		if (!anchorable) {
			from = t->ctr;
		}
	}

	close_older(v, from, ABISA_H_UNRESOLVED, now_us);
	v->n_hyp = (uint8_t)nc;
	v->tent_count = 0;
	for (int h = 0; h < nc; h++) {
		v->u.v1.hyp[h].base = c[h].base;
		v->u.v1.hyp[h].k_final = c[h].k_lm;
		v->u.v1.hyp[h].shift = c[h].shift_lm;
		v->u.v1.hyp[h].k_dist = c[h].k_dist;
		v->u.v1.hyp[h].shift_dist =
			c[h].k_dist != ABISA_NONE ? c[h].shift_dist : c[h].shift_lm;
		/* Confirmed only when nothing else fits: one candidate, matched distinctively. */
		v->u.v1.hyp[h].anchored = anchorable && tent == TENT_NONE;
		v->u.v1.hyp[h].tentative = tent;
		if (rejudge) {
			/*
			 * From the window before the oldest such payload, as a
			 * placeholder reference, so that its window 0 may be excused
			 * by a slip; a slip in between may also have moved it.
			 */
			k0[h] = from * n - 1;
			nwh[h] = (int)((t->ctr - from + 1) * n + 1);
			dp_run(v, k0[h], nwh[h], c[h].base, 0, true, -v->cfg.max_slip, v->cfg.max_slip,
			       true, &v->u.v1.dp[h]);
		} else {
			k0[h] = t->ctr * n;
			nwh[h] = (int)n;
			dp_run(v, k0[h], (int)n, c[h].base, 0, false, 0, 0, false, &v->u.v1.dp[h]);
		}
		if (tent != TENT_NONE) {
			/* The next run judges t again, from its first window. */
			v->u.v1.hyp[h].k_final = t->ctr * n - 1;
		}
	}
	v->seg_break = false;
	v->unplaced_streak = 0;
	v->no_match_streak = 0;
	t->state = TS_PLACED;
	if (nc > 1 || !v->u.v1.hyp[0].anchored) {
		v->locked = false;
		abisa_v_info(v, ABISA_INFO_AMBIGUOUS, nc, now_us);
		apply_results(v, k0, nwh, rejudge, now_us);
	} else {
		if (!v->locked) {
			v->locked = true;
			abisa_v_info(v, ABISA_INFO_LOCKED, 0, now_us);
		}
		apply_results(v, k0, nwh, rejudge, now_us);
		measure_pending(v, t, now_us);
	}
}

/* t matched nowhere. */
static void unplaced(struct abisa_verifier *v, struct abisa_tracked *t, bool full_frames,
		     int64_t now_us)
{
	uint8_t r = ABISA_H_NOFRAMES;

	if (full_frames) {
		v->unplaced_streak++;
		if (v->unplaced_streak >= v->cfg.unplaced_to_tamper) {
			abisa_v_alert(v, ABISA_ALERT_UNPLACEABLE, &t->p, 0, v->unplaced_streak,
				     now_us);
			t->alerted = true;
			r = ABISA_H_TAMPER;
		} else {
			abisa_v_info(v, ABISA_INFO_STALE, 0, now_us);
			r = ABISA_H_UNPLACED;
		}
	}
	t->state = TS_PLACED;
	close_payload(v, t, r, now_us);
}

/* How a jump between the last judged window and a re-placed payload reads. */
enum { JUMP_SLIP, JUMP_GAP, JUMP_MISSING, JUMP_EXTRA };

struct jump {
	int kind;
	int64_t delta;  /* slots against the cadence prediction */
	int64_t frames; /* missing or extra frames */
};

/*
 * The cadence put t at s0_pred but it sits at s0. Account for the jump
 * between the last judged window and t: a slip, a benign gap (empty events,
 * losses, hashing off), missing frames, or extra frames.
 */
static struct jump classify_jump(const struct abisa_verifier *v, const struct abisa_tracked *t,
				 const struct abisa_hyp *h, const struct cand *c)
{
	const int64_t n = v->track_n;
	const int64_t fpw = ABISA_V1_FRAMES_PER_WINDOW;
	const int max_slip = v->cfg.max_slip;
	const int64_t s0 = c->s0;
	const bool uncertain = h->anchored && h->k_dist != ABISA_NONE && h->k_dist < h->k_final;
	const int16_t ref_shift = uncertain ? h->shift_dist : h->shift;
	int64_t s0_pred = h->base + fpw * t->ctr * n + ref_shift;
	struct jump j = {.kind = JUMP_SLIP, .delta = s0 - s0_pred, .frames = 0};

	if (j.delta >= -max_slip && j.delta <= max_slip) {
		return j;
	}
	if (j.delta < 0) {
		j.kind = JUMP_MISSING;
		j.frames = -j.delta;
		return j;
	}
	/*
	 * Since the last distinctive match, repetitive audio may have hidden late
	 * slips: count from there, so their empty slots are seen.
	 */
	int64_t k_ref = uncertain ? h->k_dist : h->k_final;
	/*
	 * Up to t's last matching window: slips inside t, before it, leave their
	 * empty slots there.
	 */
	int64_t a = h->base + fpw * (k_ref + 1) + ref_shift;
	int64_t s_end = c->base + fpw * c->k_lm + c->shift_lm;
	int64_t expected = fpw * (c->k_lm - (k_ref + 1));
	int64_t frames = 0, lost = 0, empty = 0;

	for (int64_t s = a; s < s_end; s++) {
		frames += abisa_v_slot_kind(v, s) == K_FRAME;
	}
	/*
	 * An audio gap drops its partial payload (the extra frames, sent where
	 * a payload would have started under the old alignment) and then sends
	 * empty events, or the receiver loses them, until the next payload
	 * starts. A long run (3 slots or more) is that gap if it starts right
	 * after the extra frames from a payload start under the old alignment
	 * (slips since may have moved the new one); a short run only where a
	 * payload starts under t's alignment. Losses elsewhere don't explain
	 * extra frames.
	 */
	{
		const int64_t g_end = c->s0 < s_end ? c->s0 : s_end;
		int64_t extra0 = frames - expected;
		int64_t r = 0, re = 0, r0 = 0;

		for (int64_t s = a; s <= g_end; s++) {
			int kind = s < g_end ? abisa_v_slot_kind(v, s) : K_FRAME;

			if (kind != K_FRAME) {
				if (r == 0) {
					r0 = s;
				}
				r++;
				re += kind == K_EMPTY;
				continue;
			}
			if (r >= 3 && r > lost + empty) {
				bool after_partial = false;

				for (int64_t m = abisa_floor_div(k_ref + n, n); !after_partial && m <= t->ctr;
				     m++) {
					int64_t p = r0 - (h->base + fpw * m * n + ref_shift);

					after_partial = p >= extra0 - max_slip && p <= extra0 + max_slip;
				}
				if (after_partial) {
					lost = r - re;
					empty = re;
				}
			}
			r = 0;
			re = 0;
		}
	}
	for (int64_t kb = abisa_floor_div(k_ref + n, n) * n; kb <= t->ctr * n; kb += n) {
		/* The candidate's own alignment of window 0 (a slip inside t moves s0). */
		int64_t start = c->base + fpw * kb;

		/*
		 * Within a slip either way: a slip inside t moves the candidate's
		 * window 0 off the gap (onto a late slip's empty slots, or past an
		 * early slip's dropped frames).
		 */
		for (int64_t d = -v->cfg.max_slip; d <= v->cfg.max_slip; d++) {
			int64_t r = 0, rl = 0, re = 0;

			for (int64_t s = start + d - 1; s >= a && abisa_v_slot_kind(v, s) != K_FRAME; s--) {
				r++;
				re += abisa_v_slot_kind(v, s) == K_EMPTY;
			}
			rl = r - re;
			if (r > lost + empty) {
				lost = rl;
				empty = re;
			}
		}
	}
	int64_t extra = frames - expected;
	/*
	 * Hashing off and on would have put the placeholder on air for at least
	 * the off time (beyond a dropped partial payload) plus about 100ms (the
	 * next payload takes 5N frames): that many PA reports would have to be
	 * missing for us not to have seen it.
	 */
	int64_t off = extra - (fpw * n - 1);
	int64_t hide = ((off > 0 ? off : 0) + 10) / pa_slots(v);
	int max_missed = hide < 1 ? 1 : (hide > 30 ? 30 : (int)hide);

	/* A dropped partial payload and a gap (empty events, or lost if NULL events are
	 * reported that way), losses, or hashing off: benign. */
	if (extra <= max_slip || lost >= extra || (empty + lost > 0 && extra < fpw * n) ||
	    !abisa_v_pa_observed(v, a, s_end - 1, max_missed)) {
		j.kind = JUMP_GAP;
		return j;
	}
	j.kind = JUMP_EXTRA;
	j.frames = extra;
	return j;
}

static void report_jump(struct abisa_verifier *v, const struct abisa_tracked *t,
			const struct jump *j, int64_t s0, int64_t now_us)
{
	switch (j->kind) {
	case JUMP_SLIP:
		if (j->delta != 0) {
			note_slip(v, s0, (int)j->delta, now_us);
		}
		break;
	case JUMP_GAP:
		v->counts.gaps++;
		abisa_v_info(v, ABISA_INFO_GAP, (int32_t)j->delta, now_us);
		break;
	case JUMP_MISSING:
		abisa_v_alert(v, ABISA_ALERT_MISSING_FRAMES, &t->p, 0, (int32_t)j->frames, now_us);
		break;
	default:
		abisa_v_alert(v, ABISA_ALERT_EXTRA_FRAMES, &t->p, 0, (int32_t)j->frames, now_us);
		break;
	}
}

/*
 * Leaving an anchored alignment without measuring the jump (t fits only
 * repetitive content, or nothing): keep it, to measure the jump against
 * once a distinctive match anchors the new one.
 */
static void remember_ref(struct abisa_verifier *v)
{
	if (v->n_hyp == 1 && v->u.v1.hyp[0].anchored && !v->u.v1.hyp[0].tentative) {
		v->pend_ref = v->u.v1.hyp[0];
		v->pend_valid = true;
	}
}

/*
 * Anchored again (by a confirmed placement): account for the jump from a
 * remembered alignment.
 */
static void measure_pending(struct abisa_verifier *v, const struct abisa_tracked *t, int64_t now_us)
{
	const struct abisa_hyp *nh = &v->u.v1.hyp[0];
	const int64_t n = v->track_n;

	if (!v->pend_valid || v->n_hyp != 1 || !nh->anchored || nh->k_dist == ABISA_NONE ||
	    nh->tentative) {
		return;
	}
	v->pend_valid = false;
	/* Over longer spans benign slips add up: measure only within 10 s. */
	if (nh->k_dist - v->pend_ref.k_final > 200) {
		return;
	}
	struct cand c = {
		.base = nh->base,
		.s0 = nh->base + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * t->ctr * n + nh->shift_dist,
		.k_lm = nh->k_dist,
		.shift_lm = nh->shift_dist,
		.k_dist = nh->k_dist,
		.shift_dist = nh->shift_dist,
	};
	struct jump j = classify_jump(v, t, &v->pend_ref, &c);

	report_jump(v, t, &j, c.s0, now_us);
}

/*
 * Without a lag field, keep the candidates the soft lag puts where they
 * belong if there are any: copies of periodic audio a period away fit the
 * wide range too.
 */
static int prefer_soft(struct cand *c, int nc)
{
	int ns = 0;

	for (int i = 0; i < nc; i++) {
		ns += c[i].in_soft;
	}
	if (ns == 0 || ns == nc) {
		return nc;
	}
	ns = 0;
	for (int i = 0; i < nc; i++) {
		if (c[i].in_soft) {
			c[ns++] = c[i];
		}
	}
	return ns;
}

/*
 * A jump of delta from h is unmeasurable if the audio repeats with that
 * period: the last distinctively matched window, and the one before it,
 * read the same delta slots on (and are distinctive across +-R).
 */
static bool periodic_jump(const struct abisa_verifier *v, const struct abisa_hyp *h, int64_t delta)
{
	const uint8_t nbc = abisa_nb_check(v, v->track_b);

	if ((delta >= -R && delta <= R) || h->k_dist == ABISA_NONE) {
		return false;
	}
	for (int64_t k = h->k_dist - 1; k <= h->k_dist; k++) {
		int64_t s = h->base + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * k + h->shift_dist;
		uint8_t x[ABISA_MAX_BIS][ABISA_V1_HASH_LEN];

		for (uint8_t b = 0; b < nbc; b++) {
			uint8_t y[ABISA_V1_HASH_LEN];

			if (!abisa_v_win_hash(v, b, s, x[b]) ||
			    !abisa_v_win_hash(v, b, s + delta, y) ||
			    memcmp(x[b], y, ABISA_V1_HASH_LEN) != 0) {
				return false;
			}
		}
		for (int off = -R; off <= R; off++) {
			bool diff = false;

			if (off == 0) {
				continue;
			}
			for (uint8_t b = 0; b < nbc && !diff; b++) {
				uint8_t z[ABISA_V1_HASH_LEN];

				diff = !abisa_v_win_hash(v, b, s + off, z) ||
				       memcmp(x[b], z, ABISA_V1_HASH_LEN) != 0;
			}
			if (!diff) {
				return false;
			}
		}
	}
	return true;
}

/*
 * Locked a period late on periodic audio (for example when write delay exceeds
 * the period without a lag field), an audio gap shifts the stream by a partial
 * payload plus the gap while snapping to the true alignment: check whether an
 * earlier period of h explains the move as a benign gap.
 */
static bool periodic_gap_jump(const struct abisa_verifier *v, const struct abisa_tracked *t,
			      const struct abisa_hyp *h, const struct cand *c, struct jump *out)
{
	const int64_t max_p = 6 * pa_slots(v);

	if (h->k_dist == ABISA_NONE) {
		return false;
	}
	for (int64_t p = R + 1; p <= max_p; p++) {
		if (!periodic_jump(v, h, -p)) {
			continue;
		}
		struct abisa_hyp hp = *h;

		hp.base -= p;
		struct jump j = classify_jump(v, t, &hp, c);

		if (j.kind == JUMP_GAP) {
			*out = j;
			return true;
		}
	}
	return false;
}

/*
 * committed: the path at the prediction commits to tamper. In repetitive
 * content the search's survivors are the positions that dodge the
 * mismatching frames; moving there measures nothing, so the tamper stands.
 */
static bool try_reanchor(struct abisa_verifier *v, struct abisa_tracked *t, bool committed,
			 int64_t now_us)
{
	struct cand c[ABISA_MAX_HYP];
	bool full, wide;
	int nc = search(v, t, c, ABISA_MAX_HYP, &full, &wide, now_us);

	if (nc == 0) {
		return false;
	}
	bool anchored = false;

	for (unsigned int h = 0; h < v->n_hyp; h++) {
		anchored = anchored || v->u.v1.hyp[h].anchored;
	}
	/*
	 * No alignment was ever confirmed (tentative placements never are):
	 * this is the acquisition. If tamper the old placement committed to made
	 * it and t fits only repetitive content elsewhere, the new place may
	 * merely dodge altered frames: t is never OK.
	 */
	if (!anchored) {
		if (committed) {
			bool dist = false;

			for (int i = 0; i < nc; i++) {
				dist = dist || c[i].k_dist != ABISA_NONE;
			}
			t->suspect = t->suspect || !dist;
		}
		nc = prefer_soft(c, nc);
		commit(v, t, c, nc, wide, now_us);
		return true;
	}
	/*
	 * Coming from a known alignment, keep the candidate with a benign
	 * explanation if there is one (repetitive audio can fit several), then
	 * one where the soft lag puts it, then the smallest jump.
	 */
	int best = 0;
	struct jump jb = classify_jump(v, t, &v->u.v1.hyp[0], &c[0]);

	for (int i = 1; i < nc; i++) {
		struct jump ji = classify_jump(v, t, &v->u.v1.hyp[0], &c[i]);
		bool bi = ji.kind == JUMP_SLIP || ji.kind == JUMP_GAP;
		bool bb = jb.kind == JUMP_SLIP || jb.kind == JUMP_GAP;
		bool di = c[i].k_dist != ABISA_NONE;
		bool db = c[best].k_dist != ABISA_NONE;
		int64_t ai = ji.delta < 0 ? -ji.delta : ji.delta;
		int64_t ab = jb.delta < 0 ? -jb.delta : jb.delta;

		if ((bi && !bb) ||
		    (bi == bb && ((c[i].in_soft && !c[best].in_soft) ||
				  (c[i].in_soft == c[best].in_soft &&
				   ((di && !db) || (di == db && ai < ab)))))) {
			best = i;
			jb = ji;
		}
	}
	/*
	 * A jump by a whole period of the audio measures nothing: acquire
	 * afresh, with nothing to measure later either. Likewise if h was
	 * locked a period late and an audio gap snapped t to the true phase.
	 */
	if (jb.kind != JUMP_SLIP && jb.kind != JUMP_GAP) {
		struct jump jg;

		if (periodic_jump(v, &v->u.v1.hyp[0], jb.delta)) {
			nc = prefer_soft(c, nc);
			commit(v, t, c, nc, wide, now_us);
			return true;
		}
		if (!abisa_lag_present(t->p.f.lag_field) && c[best].k_dist != ABISA_NONE &&
		    periodic_gap_jump(v, t, &v->u.v1.hyp[0], &c[best], &jg)) {
			jb = jg;
		}
	}
	/*
	 * Missing or extra frames only on the word of a candidate that matched
	 * distinctively: repetitive content fits several places and measures no
	 * jump. Without one, acquire afresh, and measure the jump from the old
	 * alignment once a distinctive match anchors the new one.
	 */
	if (c[best].k_dist == ABISA_NONE) {
		if (jb.kind != JUMP_SLIP && jb.kind != JUMP_GAP) {
			/* A few slots over valid frames: a dodge, not a move. */
			if (committed && jb.delta >= -R && jb.delta <= R) {
				return false;
			}
			remember_ref(v);
			nc = prefer_soft(c, nc);
			commit(v, t, c, nc, wide, now_us);
			return true;
		}
		remember_ref(v);
	}
	report_jump(v, t, &jb, c[best].s0, now_us);
	commit(v, t, &c[best], 1, wide, now_us);
	return true;
}

static void acquire(struct abisa_verifier *v, struct abisa_tracked *t, int64_t now_us)
{
	struct cand c[ABISA_MAX_HYP];
	bool full, wide;
	int nc = search(v, t, c, ABISA_MAX_HYP, &full, &wide, now_us);

	if (nc == 0) {
		unplaced(v, t, full, now_us);
		return;
	}
	nc = prefer_soft(c, nc);
	commit(v, t, c, nc, wide, now_us);
}

/* Drop the hypotheses and acquire t afresh. */
static void start_over(struct abisa_verifier *v, struct abisa_tracked *t, int64_t now_us)
{
	remember_ref(v);
	v->n_hyp = 0;
	v->locked = false;
	v->no_match_streak = 0;
	acquire(v, t, now_us);
}

/* True if any window of t matches what was received at some slot from lo to hi. */
static bool any_window_matches(const struct abisa_verifier *v, const struct abisa_tracked *t,
			       int64_t lo, int64_t hi)
{
	const int64_t n = v->track_n;
	const uint8_t nbc = abisa_nb_check(v, v->track_b);

	for (int64_t s = lo; s <= hi; s++) {
		for (int64_t w = 0; w < n; w++) {
			for (uint8_t b = 0; b < nbc; b++) {
				if (abisa_v_win_obs(v, b, s,
						   abisa_payload_hash(&t->p, b, (unsigned int)w)) ==
				    OBS_MATCH) {
					return true;
				}
			}
		}
	}
	return false;
}

/*
 * t matched nowhere on the predicted path, and isn't anywhere in the search
 * windows either. Count its windows whose frames were all received and
 * match at no shift around the prediction: 2 or more mean its content
 * isn't on air (sustained alteration), not that its frames went missing.
 * With N = 1 a payload has at most 1 such window, so track() adds the count
 * up over consecutive locked payloads (no_match_streak) and alerts at 2.
 */
static int no_match_evidence(const struct abisa_verifier *v, const struct abisa_tracked *t,
			     uint64_t *mask)
{
	const int64_t n = v->track_n;
	const int64_t fpw = ABISA_V1_FRAMES_PER_WINDOW;
	const uint8_t nbc = abisa_nb_check(v, v->track_b);
	int least = INT_MAX;

	*mask = 0;
	if (v->n_hyp == 0) {
		return 0;
	}
	/*
	 * If any of its windows is on air somewhere near (frames went missing or
	 * were inserted beyond the trellis' reach), the next payload's re-anchor
	 * accounts for the jump: that isn't altered content.
	 */
	{
		int64_t lo, hi;
		int64_t pred = v->u.v1.hyp[0].base + fpw * t->ctr * n + v->u.v1.hyp[0].shift;

		acq_range(v, t, true, &lo, &hi);
		lo -= fpw * n;
		if (pred - fpw * n - R < lo) {
			lo = pred - fpw * n - R;
		}
		if (pred + 2 * fpw * n + R > hi) {
			hi = pred + 2 * fpw * n + R;
		}
		if (any_window_matches(v, t, lo, hi)) {
			return 0;
		}
	}
	for (unsigned int hi = 0; hi < v->n_hyp; hi++) {
		const struct abisa_hyp *h = &v->u.v1.hyp[hi];
		int count = 0;

		for (int64_t w = 0; w < n; w++) {
			int64_t k = t->ctr * n + w;
			int64_t s = h->base + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * k + h->shift;
			bool all = true;

			for (int si = -R; all && si <= R; si++) {
				for (uint8_t b = 0; all && b < nbc; b++) {
					all = abisa_v_win_obs(v, b, s + si,
							     abisa_payload_hash(&t->p, b,
									       (unsigned int)w)) ==
					      OBS_MISMATCH;
				}
			}
			count += all;
			if (all && hi == 0 && w < 64) {
				*mask |= 1ULL << w;
			}
		}
		if (count < least) {
			least = count;
		}
	}
	return v->n_hyp > 0 ? least : 0;
}

/*
 * Locked, yet t's content is on air nowhere: windows whose frames were all
 * received match at no shift. Tampering (for example every frame altered).
 */
static void altered_unplaced(struct abisa_verifier *v, struct abisa_tracked *t, uint64_t mask,
			     int64_t now_us)
{
	const int64_t n = v->track_n;
	const uint8_t nb = v->track_b;
	int tampered = 0, first = -1;

	for (int64_t w = 0; w < n; w++) {
		for (uint8_t b = 0; b < nb; b++) {
			unsigned int idx = b * (unsigned int)n + (unsigned int)w;
			bool ev = w < 64 && (mask & (1ULL << w)) != 0;

			t->res[idx] = b >= v->stream.num_bis ? ABISA_H_UNSUPPORTED
							     : (ev ? ABISA_H_TAMPER : ABISA_H_UNPLACED);
			t->fin[idx] = 1;
			if (ev && b < v->stream.num_bis) {
				tampered++;
				if (first < 0) {
					first = (int)w;
				}
			}
		}
	}
	t->alerted = true;
	t->state = TS_PLACED;
	abisa_v_alert(v, ABISA_ALERT_ALTERED, &t->p, (uint8_t)(first < 0 ? 0 : first), tampered,
		     now_us);
	finish(v, t, now_us);
}

static void summarize_hyps(const struct abisa_verifier *v, const struct abisa_tracked *t,
			   const int64_t *k0, const int *nwh, unsigned int *out_valid,
			   int *out_min_t, bool *out_any_match)
{
	const int64_t n = v->track_n;
	unsigned int valid = 0;
	int min_t = INT_MAX;
	bool any_match = false;

	for (unsigned int h = 0; h < v->n_hyp; h++) {
		if (nwh[h] < 0) {
			continue;
		}
		valid++;
		if (v->u.v1.dp[h].tamper < min_t) {
			min_t = v->u.v1.dp[h].tamper;
		}
		for (int i = (int)(t->ctr * n - k0[h]); i < nwh[h]; i++) {
			for (uint8_t b = 0; i >= 0 && b < abisa_nb_check(v, v->track_b); b++) {
				any_match |= v->u.v1.dp[h].res[i][b] == ABISA_H_OK;
			}
		}
	}
	*out_valid = valid;
	*out_min_t = min_t;
	*out_any_match = any_match;
}

static void track(struct abisa_verifier *v, struct abisa_tracked *t, int64_t now_us)
{
	const int64_t n = v->track_n;
	const int64_t k_end = t->ctr * n + n - 1;
	int64_t k0[ABISA_MAX_HYP] = {0};
	int nwh[ABISA_MAX_HYP] = {0};
	int min_t = INT_MAX;
	bool any_match = false;
	unsigned int valid = 0;

	bool anchored = false;

	for (unsigned int h = 0; h < v->n_hyp; h++) {
		struct abisa_hyp *hy = &v->u.v1.hyp[h];
		int lo = 0, hi = 0;

		/* Keep int16_t shift small so dp_run() shift arithmetic can never wrap. */
		if (hy->shift > 1000 || hy->shift < -1000) {
			int32_t delta = hy->shift;

			hy->base += delta;
			hy->shift = 0;
			if (hy->k_dist != ABISA_NONE) {
				int32_t sd = (int32_t)hy->shift_dist - delta;

				if (sd < INT16_MIN) {
					sd = INT16_MIN;
				} else if (sd > INT16_MAX) {
					sd = INT16_MAX;
				}
				hy->shift_dist = (int16_t)sd;
			}
		}

		anchored = anchored || hy->anchored;
		k0[h] = hy->k_final;
		nwh[h] = (int)(k_end - k0[h] + 1);
		if (nwh[h] < 2 || nwh[h] > (int)ABISA_DP_MAX_WIN) {
			nwh[h] = -1;
			continue;
		}
		if (hy->anchored && hy->k_dist != ABISA_NONE && hy->k_dist < hy->k_final) {
			/*
			 * Repetitive audio since the last distinctive match: slips may
			 * have gone unseen, late ones only where slots held no frame.
			 */
			int64_t a = hy->base +
				    (int64_t)ABISA_V1_FRAMES_PER_WINDOW * (hy->k_dist + 1) +
				    hy->shift_dist;
			int64_t b = hy->base + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * hy->k_final +
				    hy->shift;
			int credit = 0;

			/* Around the shift at the last distinctive match: in between,
			 * the shift was unobservable. */
			for (int64_t s = a; s < b && credit < R; s++) {
				credit += abisa_v_slot_kind(v, s) != K_FRAME;
			}
			lo = hy->shift_dist - v->cfg.max_slip - hy->shift;
			hi = hy->shift_dist + credit - hy->shift;
			lo = lo < -R ? -R : (lo > R ? R : lo);
			hi = hi < -R ? -R : (hi > R ? R : hi);
			if (lo > 0) {
				lo = 0;
			}
			if (hi < 0) {
				hi = 0;
			}
		}
		dp_run(v, k0[h], nwh[h], hy->base, hy->shift, true, lo, hi, false, &v->u.v1.dp[h]);
	}
	summarize_hyps(v, t, k0, nwh, &valid, &min_t, &any_match);
	bool all_committed = valid > 0;

	for (unsigned int h = 0; h < v->n_hyp; h++) {
		all_committed = all_committed && (nwh[h] < 0 || v->u.v1.dp[h].tamper_committed > 0);
	}
	if (valid > 0 && any_match && min_t > 0 && !anchored &&
	    try_reanchor(v, t, all_committed, now_us)) {
		/* Never confirmed, and every alignment needs tampering: acquire anew. */
		return;
	}
	/*
	 * Tentative placements: the wide window placed them (the lag window held
	 * nothing: a dropped frame spoiled window 0, the content there was
	 * altered, or the broadcaster stamps the lag differently), or the soft
	 * lag puts them elsewhere. In periodic audio they can be a whole period
	 * off. Each payload confirms or corrects them.
	 */
	bool any_tent = false;

	for (unsigned int h = 0; h < v->n_hyp; h++) {
		any_tent = any_tent || (v->u.v1.hyp[h].tentative != TENT_NONE && nwh[h] > 0);
	}
	if (any_tent && t->t_slot != ABISA_NONE) {
		const bool has_lag = abisa_lag_present(t->p.f.lag_field);
		bool confirmed = false;

		if (has_lag) {
			int64_t lo, hi;
			unsigned int kept = 0;

			acq_range(v, t, false, &lo, &hi);
			/* Those whose prediction is where the lag field says: confirmed. */
			for (unsigned int h = 0; h < v->n_hyp; h++) {
				int64_t newest;

				if (nwh[h] < 0) {
					continue;
				}
				newest =
					v->u.v1.hyp[h].base +
					(int64_t)ABISA_V1_FRAMES_PER_WINDOW * (t->ctr * n + n - 1) +
					v->u.v1.dp[h].shift[nwh[h] - 1] + 4;
				if (newest < lo - 2 || newest > hi + 2) {
					continue;
				}
				if (kept != h) {
					v->u.v1.hyp[kept] = v->u.v1.hyp[h];
					v->u.v1.dp[kept] = v->u.v1.dp[h];
					k0[kept] = k0[h];
					nwh[kept] = nwh[h];
				}
				kept++;
			}
			if (kept > 0) {
				v->n_hyp = (uint8_t)kept;
				summarize_hyps(v, t, k0, nwh, &valid, &min_t, &any_match);
				confirmed = true;
			} else {
				/* Found distinctively where the lag field says: judge again there. */
				struct cand c[ABISA_MAX_HYP];
				bool full, dist = false;
				int nc = search_range(v, t, false, c, ABISA_MAX_HYP, &full);

				for (int i = 0; i < nc; i++) {
					dist = dist || c[i].k_dist != ABISA_NONE;
				}
				if (nc > 0 && dist) {
					commit(v, t, c, nc, false, now_us);
					return;
				}
			}
		} else if (v->soft_n < 3) {
			/*
			 * Tentative at the join without a lag field (every candidate's
			 * newest frame lay > 3 slots after its PA arrived): as soon as a
			 * payload has a distinctive candidate on or before t_slot + 3,
			 * anchor there instead of staying a period late.
			 */
			unsigned int kept = 0;

			for (unsigned int h = 0; h < v->n_hyp; h++) {
				int64_t newest;

				if (nwh[h] < 0) {
					continue;
				}
				newest =
					v->u.v1.hyp[h].base +
					(int64_t)ABISA_V1_FRAMES_PER_WINDOW * (t->ctr * n + n - 1) +
					v->u.v1.dp[h].shift[nwh[h] - 1] + 4;
				if (newest > t->t_slot + 3) {
					continue;
				}
				if (kept != h) {
					v->u.v1.hyp[kept] = v->u.v1.hyp[h];
					v->u.v1.dp[kept] = v->u.v1.dp[h];
					k0[kept] = k0[h];
					nwh[kept] = nwh[h];
				}
				kept++;
			}
			if (kept > 0) {
				v->n_hyp = (uint8_t)kept;
				summarize_hyps(v, t, k0, nwh, &valid, &min_t, &any_match);
				confirmed = true;
			} else {
				struct cand c[ABISA_MAX_HYP];
				bool full, from_wide, dist = false;
				int nc = search(v, t, c, ABISA_MAX_HYP, &full, &from_wide, now_us);

				if (nc > 0 && !from_wide) {
					nc = prefer_soft(c, nc);
					for (int i = 0; i < nc; i++) {
						dist = dist || c[i].k_dist != ABISA_NONE;
					}
					if (dist) {
						commit(v, t, c, nc, false, now_us);
						return;
					}
				}
			}
		}
		if (!confirmed) {
			/*
			 * Not where the lag field (or the soft lag) says: a broadcaster
			 * stamping the lag differently, or a changed delay. Three payloads
			 * in a row that every hypothesis matches fully, distinctively,
			 * confirm them; tamper resets the count, and repetitive payloads
			 * neither count nor reset it.
			 */
			bool full_match = true, contra = false, dist = false;

			for (unsigned int h = 0; h < v->n_hyp; h++) {
				int i_first = (int)(t->ctr * n - k0[h]);

				if (nwh[h] < 0) {
					continue;
				}
				full_match = full_match && v->u.v1.dp[h].tamper == 0 &&
					     v->u.v1.dp[h].matches > 0;
				contra = contra || v->u.v1.dp[h].tamper_committed > 0;
				dist = dist || (i_first >= 0 && v->u.v1.dp[h].last_dist >= i_first);
			}
			if (contra) {
				v->tent_count = 0;
			} else if (full_match && dist) {
				v->tent_count++;
			}
			confirmed = v->tent_count >= 3;
			if (confirmed && !has_lag && v->n_hyp == 1 && nwh[0] > 0) {
				/* The delay changed: start again from the one confirmed. */
				int64_t newest =
					v->u.v1.hyp[0].base +
					(int64_t)ABISA_V1_FRAMES_PER_WINDOW * (t->ctr * n + n - 1) +
					v->u.v1.dp[0].shift[nwh[0] - 1] + 4;

				soft_seed(v, t->t_slot - newest);
			}
		}
		if (confirmed) {
			for (unsigned int h = 0; h < v->n_hyp; h++) {
				v->u.v1.hyp[h].tentative = TENT_NONE;
			}
			v->tent_count = 0;
		}
	}
	/*
	 * Re-anchoring needs a contradiction: t's windows mismatch where the
	 * prediction puts them. If they just weren't received (a loss burst),
	 * there's no sign it is anywhere else.
	 */
	bool contradiction = false, dist_match = false, committed_any = false;

	for (unsigned int h = 0; h < v->n_hyp; h++) {
		if (nwh[h] < 0) {
			continue;
		}
		/*
		 * A mismatch that an early slip would excuse if a later window
		 * confirmed it (silence or losses follow) doesn't show that the
		 * prediction is off: only tamper the path commits to does.
		 */
		const bool committed = v->u.v1.dp[h].tamper_committed > 0;

		dist_match = dist_match || v->u.v1.dp[h].last_dist >= (int)(t->ctr * n - k0[h]);
		contradiction = contradiction || committed;
		committed_any = committed_any || committed;
		for (int i = (int)(t->ctr * n - k0[h]); i >= 0 && i < nwh[h]; i++) {
			for (uint8_t b = 0; b < abisa_nb_check(v, v->track_b); b++) {
				/* A published payload never covers empty events (an audio gap
				 * drops its partial payload): GAP is a contradiction too. */
				uint8_t rb = v->u.v1.dp[h].res[i][b];

				contradiction = contradiction ||
						(committed && rb == ABISA_H_TAMPER) ||
						rb == ABISA_H_PENDING ||
						rb == ABISA_H_SLIP ||
						rb == ABISA_H_GAP;
			}
		}
	}
	/*
	 * Matches that repetitive audio would give anywhere don't vouch for the
	 * prediction: with a contradiction, no distinctive match, and a reason
	 * for the prediction to be off (an audio gap or hashing off may have
	 * dropped a partial payload since the last final window), look for t
	 * elsewhere first.
	 */
	if (valid > 0 && any_match && contradiction && !dist_match) {
		const struct abisa_hyp *h0 = &v->u.v1.hyp[0];
		int64_t a = h0->base + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * (h0->k_final + 1) +
			    h0->shift;
		int64_t b = h0->base + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * t->ctr * n + h0->shift;
		bool gap = !abisa_v_pa_observed(v, a, b - 1, 1);

		for (int64_t s = a; s < b && !gap; s++) {
			gap = abisa_v_slot_kind(v, s) != K_FRAME;
		}
		if (gap && try_reanchor(v, t, committed_any, now_us)) {
			return;
		}
	}
	/*
	 * Periodic audio can match a shifted copy within the trellis' reach. A
	 * path that needs tampering and puts t's newest frame where its lag
	 * field says it can't be: look where the lag points first.
	 */
	if (valid > 0 && any_match && contradiction && nwh[0] > 0 &&
	    abisa_lag_present(t->p.f.lag_field) && t->t_slot != ABISA_NONE) {
		int64_t lo, hi;
		int i_last = (int)(t->ctr * n + n - 1 - k0[0]);
		int64_t newest = v->u.v1.hyp[0].base +
				 (int64_t)ABISA_V1_FRAMES_PER_WINDOW * (t->ctr * n + n - 1) +
				 v->u.v1.dp[0].shift[i_last] + 4;

		acq_range(v, t, false, &lo, &hi);
		if ((newest < lo - 2 || newest > hi + 2) && try_reanchor(v, t, committed_any, now_us)) {
			return;
		}
	}
	if (valid == 0 || (!any_match && contradiction)) {
		/*
		 * The prediction doesn't place t anywhere it matches: is it
		 * elsewhere? (When t does match, tamper verdicts on the path stand.)
		 */
		if (try_reanchor(v, t, valid > 0 && committed_any, now_us)) {
			return;
		}
		/*
		 * The hypotheses can't reach t any more (a long jump), or never
		 * were confirmed and t is nowhere near where they put it (repetitive
		 * content placed by a guess): start over. Only content that is on
		 * air nowhere while locked is an alteration.
		 */
		if (valid == 0 || v->n_hyp != 1 || !v->u.v1.hyp[0].anchored) {
			start_over(v, t, now_us);
			return;
		}
		uint64_t mask;
		int ev = no_match_evidence(v, t, &mask);

		if (ev >= 2 || (n == 1 && ev > 0 && ev + (int)v->no_match_streak >= 2)) {
			if (n == 1 && v->no_match_streak < 255u) {
				v->no_match_streak++;
			}
			altered_unplaced(v, t, mask, now_us);
			return;
		}
		if (n == 1 && ev > 0) {
			if (v->no_match_streak < 255u) {
				v->no_match_streak++;
			}
		} else {
			v->no_match_streak = 0;
		}
	}
	/* Keep the hypotheses that need the fewest tamper verdicts. */
	bool clean_dist = false;
	const uint8_t nbc_keep = abisa_nb_check(v, v->track_b);

	for (unsigned int g = 0; min_t == 0 && g < v->n_hyp && !clean_dist; g++) {
		int ig0 = (int)(t->ctr * n - k0[g]);
		bool pend = false;

		if (nwh[g] < 0 || v->u.v1.dp[g].tamper != 0 || ig0 < 0 ||
		    v->u.v1.dp[g].last_dist < ig0) {
			continue;
		}
		for (int i = ig0; i < nwh[g] && !pend; i++) {
			for (uint8_t b = 0; b < nbc_keep; b++) {
				pend = pend || v->u.v1.dp[g].res[i][b] == ABISA_H_PENDING;
			}
		}
		clean_dist = !pend;
	}
	unsigned int kept = 0;

	for (unsigned int h = 0; h < v->n_hyp; h++) {
		int i_first = (int)(t->ctr * n - k0[h]);

		if (nwh[h] < 0) {
			continue;
		}
		if (v->u.v1.dp[h].tamper != min_t) {
			int ld = v->u.v1.dp[h].last_dist;

			if (i_first >= 0 && ld >= i_first) {
				int64_t kw = k0[h] + ld;
				int64_t s_h = v->u.v1.hyp[h].base +
					      (int64_t)ABISA_V1_FRAMES_PER_WINDOW * kw +
					      v->u.v1.dp[h].shift[ld];
				bool same = false;

				for (unsigned int g = 0; g < v->n_hyp && !same; g++) {
					int ig = (int)(kw - k0[g]);

					if (nwh[g] < 0 || v->u.v1.dp[g].tamper != min_t ||
					    ig < 0 || ig >= nwh[g]) {
						continue;
					}
					same = v->u.v1.hyp[g].base +
					       (int64_t)ABISA_V1_FRAMES_PER_WINDOW * kw +
					       v->u.v1.dp[g].shift[ig] == s_h;
				}
				if (!same) {
					t->suspect = true;
				}
			}
			continue;
		}
		if (clean_dist && !v->u.v1.hyp[h].anchored && i_first >= 0 &&
		    v->u.v1.dp[h].last_match < i_first) {
			bool pend = false;

			for (int i = i_first; i < nwh[h] && !pend; i++) {
				for (uint8_t b = 0; b < nbc_keep; b++) {
					pend = pend || v->u.v1.dp[h].res[i][b] == ABISA_H_PENDING;
				}
			}
			if (pend) {
				continue;
			}
		}
		if (kept != h) {
			v->u.v1.hyp[kept] = v->u.v1.hyp[h];
			v->u.v1.dp[kept] = v->u.v1.dp[h];
			k0[kept] = k0[h];
			nwh[kept] = nwh[h];
		}
		kept++;
	}
	v->n_hyp = (uint8_t)kept;
	t->state = TS_PLACED;
	if (any_match) {
		v->unplaced_streak = 0;
		v->no_match_streak = 0;
	}
	apply_results(v, k0, nwh, true, now_us);

	/* Merge hypotheses that converged. */
	for (unsigned int a = 0; a < v->n_hyp; a++) {
		for (unsigned int b = a + 1; b < v->n_hyp;) {
			struct abisa_hyp *x = &v->u.v1.hyp[a], *y = &v->u.v1.hyp[b];

			if (x->k_final == y->k_final && x->base + x->shift == y->base + y->shift) {
				x->anchored = x->anchored || y->anchored;
				x->tentative = x->tentative != TENT_NONE ? x->tentative : y->tentative;
				if (y->k_dist != ABISA_NONE && (x->k_dist == ABISA_NONE || y->k_dist > x->k_dist)) {
					x->k_dist = y->k_dist;
					x->shift_dist = y->shift_dist;
				}
				v->u.v1.hyp[b] = v->u.v1.hyp[v->n_hyp - 1];
				v->n_hyp--;
			} else {
				b++;
			}
		}
	}
	if (v->n_hyp == 1 && v->u.v1.hyp[0].tentative == TENT_NONE &&
	    v->u.v1.hyp[0].k_dist != ABISA_NONE && v->u.v1.hyp[0].k_dist >= t->ctr * n) {
		v->u.v1.hyp[0].anchored = true;
	}
	if (v->n_hyp == 1 && v->u.v1.hyp[0].anchored) {
		if (!v->locked) {
			v->locked = true;
			abisa_v_info(v, ABISA_INFO_LOCKED, 0, now_us);
		}
		measure_pending(v, t, now_us);
	} else {
		v->locked = false;
	}
}

/* ---- scheduling ---- */

static int64_t wait_limit_us(const struct abisa_verifier *v)
{
	(void)v;
	return 600000;
}

static bool frames_ready(const struct abisa_verifier *v, const struct abisa_tracked *t)
{
	const int64_t n = v->track_n;
	int64_t need = ABISA_NONE;
	int64_t have = abisa_v_min_last(v);

	if (t->t_slot == ABISA_NONE) {
		return true; /* no frames at all: judge now */
	}
	if (v->n_hyp == 0 || v->seg_break) {
		int64_t lo, hi;

		acq_range(v, t, false, &lo, &hi);
		need = hi + R;
	} else {
		for (unsigned int h = 0; h < v->n_hyp; h++) {
			int64_t e = v->u.v1.hyp[h].base +
				    (int64_t)ABISA_V1_FRAMES_PER_WINDOW * (t->ctr * n + n - 1) +
				    v->u.v1.hyp[h].shift + 4 + R;
			if (need == ABISA_NONE || e > need) {
				need = e;
			}
		}
		/*
		 * A prediction far beyond where the lag field puts the payload
		 * (frames went missing, so later ones came early): don't wait for
		 * frames that may never be its own; judge once the lag window is in.
		 */
		if (abisa_lag_present(t->p.f.lag_field)) {
			int64_t lo, hi;

			acq_range(v, t, false, &lo, &hi);
			if (need > hi + 3 * R) {
				need = hi + R;
			}
		}
	}
	return have != ABISA_NONE && have >= need;
}

static void place(struct abisa_verifier *v, struct abisa_tracked *t, int64_t now_us)
{
	if (v->n_hyp == 0 || v->seg_break) {
		acquire(v, t, now_us);
	} else {
		track(v, t, now_us);
	}
}

static struct abisa_tracked *oldest_waiting(struct abisa_verifier *v)
{
	struct abisa_tracked *o = NULL;

	for (unsigned int i = 0; i < ABISA_MAX_TRACKED; i++) {
		struct abisa_tracked *t = &v->u.v1.tracked[i];

		if (t->used && t->state == TS_WAIT && (o == NULL || t->ctr < o->ctr)) {
			o = t;
		}
	}
	return o;
}

void abisa_track_frames(struct abisa_verifier *v, int64_t now_us)
{
	struct abisa_tracked *t;

	while ((t = oldest_waiting(v)) != NULL && frames_ready(v, t)) {
		place(v, t, now_us);
	}
}

void abisa_track_deadlines(struct abisa_verifier *v, int64_t now_us)
{
	struct abisa_tracked *t;

	while ((t = oldest_waiting(v)) != NULL &&
	       (frames_ready(v, t) || abisa_v_dt(now_us, t->arrival_us) >= wait_limit_us(v))) {
		place(v, t, now_us);
	}
	for (unsigned int i = 0; i < ABISA_MAX_TRACKED; i++) {
		t = &v->u.v1.tracked[i];
		if (!t->used || t->state != TS_PLACED) {
			continue;
		}
		int64_t due =
			(int64_t)ABISA_V1_FRAMES_PER_WINDOW * t->p.f.hashes_per_bis * iv_us(v) +
			(int64_t)v->cfg.deadline_ms * 1000;

		if (abisa_v_dt(now_us, t->arrival_us) >= due) {
			close_payload(v, t, ABISA_H_UNRESOLVED, now_us);
		}
	}
}

void abisa_track_new(struct abisa_verifier *v, const struct abisa_payload *p, int64_t ctr,
		    int64_t t_slot, uint8_t missed_pa, int64_t now_us)
{
	if (v->track_b != p->f.num_bis || v->track_n != p->f.hashes_per_bis) {
		if (v->track_b != 0) {
			abisa_track_segment_break(v, now_us);
		}
		v->track_b = p->f.num_bis;
		v->track_n = p->f.hashes_per_bis;
	}
	struct abisa_tracked *t = NULL;

	for (unsigned int i = 0; i < ABISA_MAX_TRACKED; i++) {
		if (!v->u.v1.tracked[i].used) {
			t = &v->u.v1.tracked[i];
			break;
		}
	}
	if (t == NULL) {
		struct abisa_tracked *o = &v->u.v1.tracked[0];

		for (unsigned int i = 1; i < ABISA_MAX_TRACKED; i++) {
			if (v->u.v1.tracked[i].ctr < o->ctr) {
				o = &v->u.v1.tracked[i];
			}
		}
		close_payload(v, o, o->state == TS_WAIT ? ABISA_H_NOFRAMES : ABISA_H_UNRESOLVED,
			      now_us);
		t = o;
	}
	memset(t, 0, sizeof(*t));
	t->used = true;
	t->state = TS_WAIT;
	t->p = *p;
	t->ctr = ctr;
	t->t_slot = t_slot;
	t->arrival_us = now_us;
	t->missed_pa = missed_pa;
	t->start_slot = ABISA_NONE;
	v->newest_tracked = (int)(t - v->u.v1.tracked);
	abisa_track_frames(v, now_us);
}

void abisa_track_segment_break(struct abisa_verifier *v, int64_t now_us)
{
	for (unsigned int i = 0; i < ABISA_MAX_TRACKED; i++) {
		struct abisa_tracked *t = &v->u.v1.tracked[i];

		if (t->used) {
			close_payload(v, t,
				      t->state == TS_WAIT ? ABISA_H_NOFRAMES : ABISA_H_UNRESOLVED,
				      now_us);
		}
	}
	if (v->n_hyp > 0) {
		abisa_v_info(v, ABISA_INFO_UNLOCKED, 0, now_us);
	}
	v->n_hyp = 0;
	v->seg_break = true;
	v->locked = false;
	v->pend_valid = false;
	v->tent_count = 0;
	v->no_match_streak = 0;
	v->newest_end = ABISA_NONE;
	v->frozen_evicted_frames = 0;
	v->frozen_evicted_to = ABISA_NONE;
}

void abisa_track_finalize_all(struct abisa_verifier *v, int64_t now_us)
{
	for (unsigned int i = 0; i < ABISA_MAX_TRACKED; i++) {
		struct abisa_tracked *t = &v->u.v1.tracked[i];

		if (t->used) {
			close_payload(v, t,
				      t->state == TS_WAIT ? ABISA_H_NOFRAMES : ABISA_H_UNRESOLVED,
				      now_us);
		}
	}
	v->n_hyp = 0;
	v->seg_break = true;
	v->pend_valid = false;
	v->no_match_streak = 0;
}

void abisa_track_clear(struct abisa_verifier *v)
{
	if (v->stream_version == ABISA_VERSION_1) {
		memset(v->u.v1.tracked, 0, sizeof(v->u.v1.tracked));
	}
	v->n_hyp = 0;
	v->seg_break = true;
	v->locked = false;
	v->pend_valid = false;
	v->tent_count = 0;
	v->soft_n = 0;
	v->soft_i = 0;
	v->unplaced_streak = 0;
	v->no_match_streak = 0;
	v->track_b = 0;
	v->track_n = 0;
	v->newest_tracked = -1;
	for (unsigned int i = 0; i < ABISA_SLIP_HIST; i++) {
		v->slip_times[i] = ABISA_NONE;
	}
}
