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
 * Receiver side of the ABISA core. It takes the ISO SDUs and the periodic
 * advertising reports of one broadcast, places each ABISA payload against the
 * received frames, and reports per-hash results. It reports tampering only
 * when no benign event explains what it sees; everything else is "can't
 * verify" with a reason. See docs/verifier.md.
 *
 * Portable C99: no Zephyr, no heap, no clock calls (time is an argument).
 */
#ifndef ABISA_VERIFIER_H
#define ABISA_VERIFIER_H

#include <stdbool.h>
#include "abisa/abisa_crypto.h"
#include "abisa/abisa_wire.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef ABISA_HIST
#define ABISA_HIST 512u        /* slots of history kept, a power of 2 */
#endif
#define ABISA_MAX_TRACKED 6u   /* payloads awaiting a final verdict */
#define ABISA_MAX_HYP 16u      /* alignment hypotheses while ambiguous */
#define ABISA_DP_MAX_WIN 64u   /* windows the shift trellis spans at once */
#define ABISA_DP_RANGE 6       /* shift states: -6..+6 slots around the reference */
#define ABISA_REPLAY_IDS 4u
#define ABISA_REPLAY_DIGESTS 32u
#define ABISA_PA_LOG 48u
#define ABISA_MAX_KEYS 4u
#define ABISA_SLIP_HIST 16u

enum abisa_sdu_status {
	ABISA_SDU_UNKNOWN = 0, /* internal: not received */
	ABISA_SDU_VALID = 1,   /* a frame (non-empty SDU) */
	ABISA_SDU_EMPTY = 2,   /* valid, zero length: the broadcaster sent nothing */
	ABISA_SDU_LOST = 3,    /* lost or invalid */
};

enum abisa_hash_result {
	ABISA_H_PENDING = 0,  /* not decided yet */
	ABISA_H_OK,           /* verified */
	ABISA_H_TAMPER,       /* tampering */
	ABISA_H_LOSS,         /* can't verify: a frame was lost or invalid */
	ABISA_H_SLIP,         /* can't verify: the window spans a controller slip */
	ABISA_H_GAP,          /* can't verify: empty events (audio gap) in the window */
	ABISA_H_NOFRAMES,     /* can't verify: frames not received or out of history */
	ABISA_H_AMBIGUOUS,    /* can't verify: repetitive audio, alignment still open */
	ABISA_H_UNRESOLVED,   /* can't verify: undecided at the deadline */
	ABISA_H_UNPLACED,     /* can't verify: the payload matched nowhere (stale?) */
	ABISA_H_UNSUPPORTED,  /* can't verify: BIS beyond what the receiver syncs */
	ABISA_H_COUNT
};

enum abisa_alert {
	ABISA_ALERT_NONE = 0,
	ABISA_ALERT_ALTERED,
	ABISA_ALERT_EXTRA_FRAMES,
	ABISA_ALERT_MISSING_FRAMES,
	ABISA_ALERT_FROZEN_PA,
	ABISA_ALERT_REPLAY,
	ABISA_ALERT_SIGNATURE,
	ABISA_ALERT_BROADCAST_ID,
	ABISA_ALERT_MALFORMED,
	ABISA_ALERT_UNPLACEABLE,
	ABISA_ALERT_COUNT
};

enum abisa_info {
	ABISA_INFO_HASH_OFF = 0,      /* placeholder seen */
	ABISA_INFO_NO_ABISA,           /* PA without any ABISA AD */
	ABISA_INFO_UNSUPPORTED,       /* payload version other than 1 */
	ABISA_INFO_LOCKED,            /* alignment unique */
	ABISA_INFO_AMBIGUOUS,         /* several alignments fit (value = count) */
	ABISA_INFO_UNLOCKED,          /* segment break: re-acquiring */
	ABISA_INFO_SLIP,              /* benign slip (value = shift change) */
	ABISA_INFO_SLIP_ANOMALY,      /* more slips than plausible */
	ABISA_INFO_GAP,               /* benign gap, re-anchored (value = slots) */
	ABISA_INFO_COUNTER_JUMP,      /* payloads not seen (value = count) */
	ABISA_INFO_STALE,             /* first payload after a join didn't place */
	ABISA_INFO_COUNTER_BACK,      /* newer timestamp, older counter: broadcaster restart? */
	ABISA_INFO_LAG_MISMATCH,      /* placed outside the lag window (value = offset, slots) */
	ABISA_INFO_CRYPTO_ERROR,      /* crypto backend error while verifying (value = code) */
	ABISA_INFO_COUNT
};

enum abisa_event_type {
	ABISA_EV_PAYLOAD = 0,
	ABISA_EV_ALERT,
	ABISA_EV_INFO,
};

struct abisa_event {
	enum abisa_event_type type;
	int64_t time_us;
	/* PAYLOAD (and the payload an ALERT refers to, if any) */
	uint16_t counter;
	uint32_t timestamp;
	uint16_t lag_field;
	uint8_t num_bis;
	uint8_t hashes_per_bis;
	bool placed;
	int64_t start_slot;  /* slot of window 0 on the chosen alignment */
	int16_t shift;       /* shift of the last window, slots */
	uint8_t results[ABISA_MAX_HASHES]; /* enum abisa_hash_result, AD order */
	const uint8_t *pa_hashes; /* B x N 4-octet PA hashes in AD order (PAYLOAD), or NULL */
	int8_t win_shift[ABISA_MAX_HASHES]; /* window w slot offset from start_slot + 5*w */
	/* ALERT */
	enum abisa_alert alert;
	uint8_t window;
	int32_t frames;      /* extra or missing frames, or tampered hashes */
	/* INFO */
	enum abisa_info info;
	int32_t value;
};

struct abisa_counts {
	uint32_t payloads;      /* distinct payloads accepted */
	uint32_t repeats;
	uint32_t hashes_ok;
	uint32_t hashes_tamper;
	uint32_t hashes_cant;
	uint32_t by_result[ABISA_H_COUNT];
	uint32_t alerts[ABISA_ALERT_COUNT];
	uint32_t slips;
	uint32_t gaps;
	int64_t first_ok_us;    /* time of the first verified hash, -1 if none */
};

struct abisa_verifier_cfg {
	const struct abisa_crypto *crypto;
	const uint8_t (*keys)[ABISA_KEY_LEN]; /* trusted public keys */
	uint8_t num_keys;
	void (*on_event)(void *user, const struct abisa_event *ev);
	void *user;
	/* Tuning; 0 selects the default. */
	uint16_t frozen_margin_ms;  /* 200: frozen alarm after payload period + 2 PA intervals + this */
	uint16_t deadline_ms;       /* 400: judge a payload this long after the next was due */
	uint8_t max_slip;           /* 2 frames */
	uint8_t slips_per_s;        /* 2: more is reported as an anomaly */
	uint8_t unplaced_to_tamper; /* 2 consecutive unplaceable payloads with all frames */
	uint32_t replay_forget_s;   /* 43200 (12 h) after an ID's last payload */
};

/* Parameters of the synced stream, from the BASE, BIGInfo and PA sync. */
struct abisa_stream {
	uint32_t broadcast_id;
	uint8_t num_bis;          /* BISes fed to the verifier, BIS order, <= ABISA_MAX_BIS */
	uint8_t base_bis_count;   /* BISes in the BASE subgroup */
	uint32_t sdu_interval_us; /* e.g. 10000 */
	uint32_t pa_interval_us;  /* e.g. 100000 */
};

/* ---- Internal state: allocate struct abisa_verifier, don't use its fields. ---- */

struct abisa_slot_entry {
	int64_t slot;
	uint8_t st[ABISA_MAX_BIS];   /* enum abisa_sdu_status */
	uint8_t wst[ABISA_MAX_BIS];  /* window starting here: 0 pending, 1 hashed, 2 none */
	uint8_t h[ABISA_MAX_BIS][ABISA_HASH_LEN];
};

struct abisa_sdu_ring {
	int64_t slot[8];
	uint16_t len[8];
	uint8_t data[8][ABISA_MAX_SDU];
};

struct abisa_tracked {
	bool used;
	bool final;
	bool placed;
	bool alerted;             /* an "altered" alert was raised for it */
	uint8_t state;            /* internal placement state */
	struct abisa_payload p;
	int64_t ctr;              /* unwrapped counter */
	int64_t t_slot;           /* receiver slot when it arrived */
	int64_t arrival_us;
	int64_t start_slot;
	int16_t shift;
	int8_t win_shift[ABISA_MAX_HASHES];
	uint8_t missed_pa;        /* PA events missed just before it arrived */
	bool tentative;           /* judged under a tentative placement: OKs not final */
	bool suspect;             /* its tamper was dodged by a re-acquisition: never OK */
	uint8_t res[ABISA_MAX_HASHES];
	uint8_t fin[ABISA_MAX_HASHES]; /* window results final (per hash) */
	uint64_t trans_done;           /* bit w: transition into window w already reported */
};

struct abisa_hyp {
	int64_t base;     /* window k starts at base + 5k + shift */
	int16_t shift;    /* shift at window k_final */
	int64_t k_final;  /* last window whose verdict is final */
	int64_t k_dist;   /* last window that matched distinctively (only at its shift) */
	int16_t shift_dist; /* the shift there */
	bool anchored;    /* the alignment was ever confirmed by a distinctive match */
	uint8_t tentative; /* placed without the lag field's support, not yet confirmed */
};

struct abisa_replay {
	bool used;
	bool have_last;
	uint32_t bid;
	uint32_t ts_max;
	uint16_t ctr_max;
	int64_t last_us;
	uint8_t n;
	uint8_t head;
	uint8_t last_sig[8];       /* the newest accepted payload: a repeat, not a replay */
	uint8_t digest[ABISA_REPLAY_DIGESTS][8];
};

struct abisa_pa_rec {
	int64_t slot;
	int64_t time_us;
	uint8_t kind;  /* internal */
};

struct abisa_dp_out {
	int tamper;
	int tamper_committed;              /* tamper verdicts no later window can explain away */
	int slips;
	int nwin;
	int16_t shift[ABISA_DP_MAX_WIN];
	uint8_t trans[ABISA_DP_MAX_WIN];   /* transition into window i */
	int16_t trans_n[ABISA_DP_MAX_WIN];
	uint8_t res[ABISA_DP_MAX_WIN][ABISA_MAX_BIS];
	int last_match;                    /* index of the last window with a match, -1 */
	int last_dist;                     /* ... with a distinctive match, -1 */
	int matches;
};

struct abisa_verifier {
	struct abisa_verifier_cfg cfg;
	struct abisa_stream stream;
	bool running;
	struct abisa_counts counts;

	/* slot timeline */
	struct abisa_slot_entry slots[ABISA_HIST];
	struct abisa_sdu_ring ring[ABISA_MAX_BIS];
	int64_t last_b[ABISA_MAX_BIS];
	int64_t latest;
	int64_t latest_us;
	int64_t seg_first;        /* first slot of the current segment */
	bool ep_started;
	uint16_t ep_seq;
	int64_t ep_slot;
	bool ep_ts_valid;
	uint32_t ep_ts;

	/* PA intake */
	struct abisa_pa_rec pa_log[ABISA_PA_LOG];
	uint8_t pa_head;
	uint8_t pa_n;
	uint8_t pa_state;          /* internal: last PA content kind */
	bool have_newest;
	struct abisa_payload newest;
	int64_t newest_ctr;
	bool newest_frozen_alerted;
	int newest_tracked;        /* index into tracked[], -1 */
	int64_t newest_t_slot;
	int64_t newest_end;        /* placed slot of the newest payload's last frame, or none */
	/* Frozen-PA check: frames received after the newest payload's coverage that have already
	 * left the ABISA_HIST window, and the highest evicted slot already accounted for (or
	 * none), so the frozen-PA check can count beyond the ABISA_HIST window. */
	int64_t frozen_evicted_frames;
	int64_t frozen_evicted_to;
	uint8_t rejected_ad[256];  /* last AD rejected (signature, ID, replay, malformed) */
	uint16_t rejected_len;
	uint8_t rejected_kind;     /* enum abisa_alert of the last rejected AD */
	bool have_rejected;
	uint8_t last_bad_sig_ad[ABISA_MAX_AD_SIZE];
	uint16_t last_bad_sig_len;
	bool crypto_err_reported;
	struct abisa_replay replay[ABISA_REPLAY_IDS];

	/* tracking */
	struct abisa_tracked tracked[ABISA_MAX_TRACKED];
	struct abisa_hyp hyp[ABISA_MAX_HYP];
	uint8_t n_hyp;
	bool seg_break;            /* re-acquire on the next payload */
	bool locked;               /* one anchored hypothesis (LOCKED reported) */
	uint8_t unplaced_streak;
	uint8_t no_match_streak;   /* N = 1: consecutive locked payloads with no-match evidence */
	bool pend_valid;           /* pend_ref holds an alignment to measure a jump from */
	uint8_t tent_count;        /* tentative: payloads in a row fully matched there */
	uint8_t soft_n;            /* soft lag: samples held */
	uint8_t soft_i;            /* soft lag: next sample slot */
	int16_t soft_d[8];         /* arrival - newest frame of confirmed placements, slots */
	struct abisa_hyp pend_ref;  /* anchored alignment left without measuring a jump */
	uint8_t track_b;           /* B and N of the tracked sequence */
	uint8_t track_n;
	int64_t slip_times[ABISA_SLIP_HIST]; /* recent slip slots, for the anomaly check */

	/* scratch for the trellis: states are shift x post-excuse x pending slip state */
	uint32_t trellis_runs;     /* trellis runs so far (cost, for tests and profiling) */
	struct abisa_dp_out dp[ABISA_MAX_HYP];
	struct abisa_dp_out dp_scratch;
	uint8_t dp_prev[ABISA_DP_MAX_WIN][8 * (2 * ABISA_DP_RANGE + 1)];
	uint8_t dp_tr[ABISA_DP_MAX_WIN][8 * (2 * ABISA_DP_RANGE + 1)];
	int8_t dp_tn[ABISA_DP_MAX_WIN][8 * (2 * ABISA_DP_RANGE + 1)];
	uint8_t dp_obs[ABISA_DP_MAX_WIN][2 * ABISA_DP_RANGE + 1][ABISA_MAX_BIS];
};

int abisa_verifier_init(struct abisa_verifier *v, const struct abisa_verifier_cfg *cfg);

/* Start on a (new) stream; keeps the replay memory and the counts. */
void abisa_verifier_start(struct abisa_verifier *v, const struct abisa_stream *s, int64_t now_us);

/* Sync lost: finalize what can be finalized and stop. */
void abisa_verifier_stop(struct abisa_verifier *v, int64_t now_us);

/* Clear the counts and the replay memory (the assistant's "abisa reset"). */
void abisa_verifier_reset(struct abisa_verifier *v);

/* One received ISO SDU (or a lost/invalid one) of BIS index bis (0-based, BIS order). */
void abisa_rx_sdu(struct abisa_verifier *v, uint8_t bis, uint16_t seq_num, bool ts_valid,
		 uint32_t ts_us, enum abisa_sdu_status status, const uint8_t *sdu, size_t len,
		 int64_t now_us);

/* One periodic advertising report (its whole data, BASE included). */
void abisa_rx_pa(struct abisa_verifier *v, const uint8_t *pa, size_t len, int64_t now_us);

/* Deadlines; call at least every 100ms. */
void abisa_rx_tick(struct abisa_verifier *v, int64_t now_us);

const struct abisa_counts *abisa_verifier_counts(const struct abisa_verifier *v);

/*
 * Read the 4-octet window hash computed from the 5 received frames starting at
 * slot on BIS index bis (0-based). Returns false if those frames were not all
 * received valid or have scrolled out of the 512-slot history.
 */
bool abisa_verifier_window_hash(const struct abisa_verifier *v, uint8_t bis, int64_t slot,
			       uint8_t out[ABISA_HASH_LEN]);

const char *abisa_hash_result_str(enum abisa_hash_result r);
char abisa_hash_result_char(enum abisa_hash_result r);
const char *abisa_alert_str(enum abisa_alert a);
const char *abisa_info_str(enum abisa_info i);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_VERIFIER_H */
