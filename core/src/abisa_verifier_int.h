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
 * Internal interface between the verifier's intake (abisa_verifier.c) and its
 * placement and judgement (abisa_track.c for version 1, abisa_track2.c for
 * version 2).
 */
#ifndef ABISA_VERIFIER_INT_H
#define ABISA_VERIFIER_INT_H

#include <limits.h>
#include "abisa/abisa_verifier.h"

#define ABISA_NONE INT64_MIN

/* Observation of one hash at one start slot. */
enum {
	OBS_NONE = 0,  /* no hash to compare (window of an unseen payload) */
	OBS_MATCH,
	OBS_MISMATCH,  /* all 5 frames received, hash differs */
	OBS_LOSS,      /* a lost or invalid frame in the window */
	OBS_EMPTY,     /* an empty event (no frame sent) in the window */
	OBS_NOFRAMES,  /* outside the received history */
	OBS_PENDING,   /* not all frames received yet */
};

/* Kind of one slot across the synced BISes. */
enum {
	K_UNKNOWN = 0,
	K_FRAME,       /* at least one BIS has a frame */
	K_EMPTY,       /* no frame, an empty event */
	K_LOST,        /* no frame, lost */
};

/* PA content kinds in the PA log. */
enum {
	PK_NONE = 0,
	PK_ABISA,
	PK_PLACEHOLDER,
	PK_NOT_ABISA,
	PK_MALFORMED,
	PK_UNSUPPORTED,
};

static inline int64_t abisa_floor_div(int64_t a, int64_t b)
{
	int64_t q = a / b;

	return (a % b != 0 && ((a < 0) != (b < 0))) ? q - 1 : q;
}

static inline uint8_t abisa_nb_check(const struct abisa_verifier *v, uint8_t num_bis)
{
	return num_bis < v->stream.num_bis ? num_bis : v->stream.num_bis;
}

/* abisa_verifier.c */
int64_t abisa_v_dt(int64_t a, int64_t b); /* a - b, saturated */
void abisa_v_emit(struct abisa_verifier *v, struct abisa_event *ev);
void abisa_v_alert(struct abisa_verifier *v, enum abisa_alert a, const struct abisa_payload *p,
		  uint8_t window, int32_t frames, int64_t now_us);
void abisa_v_info(struct abisa_verifier *v, enum abisa_info i, int32_t value, int64_t now_us);
int abisa_v_slot_kind(const struct abisa_verifier *v, int64_t s);
bool abisa_v_slot_all_valid(const struct abisa_verifier *v, int64_t s);
int abisa_v_win_obs(const struct abisa_verifier *v, uint8_t bis, int64_t s, const uint8_t *hash);
int abisa_v_win_empty(const struct abisa_verifier *v, uint8_t bis, int64_t s); /* empty slots */
bool abisa_v_win_hash(const struct abisa_verifier *v, uint8_t bis, int64_t s,
		     uint8_t out[ABISA_V1_HASH_LEN]); /* the received window's hash, if all VALID */
bool abisa_v_pa_observed(const struct abisa_verifier *v, int64_t a, int64_t b, int max_missed);
int64_t abisa_v_min_last(const struct abisa_verifier *v);
uint8_t abisa_v_slot_st(const struct abisa_verifier *v, uint8_t bis, int64_t s);
struct abisa_slot_entry *abisa_v_slot(struct abisa_verifier *v, int64_t s);
const uint8_t *abisa_v_raw(const struct abisa_verifier *v, uint8_t bis, int64_t s, uint16_t *len);

/* abisa_track.c */
void abisa_track_new(struct abisa_verifier *v, const struct abisa_payload *p, int64_t ctr,
		    int64_t t_slot, uint8_t missed_pa, int64_t now_us);
void abisa_track_frames(struct abisa_verifier *v, int64_t now_us);
void abisa_track_deadlines(struct abisa_verifier *v, int64_t now_us);
void abisa_track_segment_break(struct abisa_verifier *v, int64_t now_us);
void abisa_track_finalize_all(struct abisa_verifier *v, int64_t now_us);
void abisa_track_clear(struct abisa_verifier *v);

/* abisa_track2.c: version 2 placement, judgement and coverage credit */
void abisa_track2_new(struct abisa_verifier *v, const struct abisa_payload *p, int64_t run,
		     int64_t t_slot, uint8_t missed_pa, int64_t now_us);
void abisa_track2_frames(struct abisa_verifier *v, int64_t now_us);
void abisa_track2_deadlines(struct abisa_verifier *v, int64_t now_us);
void abisa_track2_segment_break(struct abisa_verifier *v, int64_t now_us);
void abisa_track2_finalize_all(struct abisa_verifier *v, int64_t now_us);
void abisa_track2_clear(struct abisa_verifier *v);
/* A new run of slot numbers starts at first_slot; call it before v->seg_first moves. */
void abisa_track2_new_segment(struct abisa_verifier *v, int64_t first_slot, int64_t now_us);
/* Turn the coverage credit on (the stream carries version 2) or off. */
void abisa_track2_activate(struct abisa_verifier *v, bool on, int64_t now_us);

#endif /* ABISA_VERIFIER_INT_H */
