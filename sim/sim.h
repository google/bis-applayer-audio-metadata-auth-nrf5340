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
 * abisa_sim: an end-to-end host simulation of an ABISA broadcast. The
 * broadcaster engine (logic/src/abisa_tx.c) drives a model of the SoftDevice
 * Controller's ISO TX queue in time-of-arrival mode; frames and periodic
 * advertising go through a channel model to the assistant's verifier
 * (core/src/abisa_verifier.c) and the gate (logic/src/abisa_gate.c) with a fake BASS
 * server. Every reported verdict is scored against what the broadcaster
 * actually did.
 *
 * Discrete events on a microsecond time base with seeded random numbers, so
 * every run is reproducible from its seed.
 */
#ifndef ABISA_SIM_H
#define ABISA_SIM_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "abisa/abisa_signal.h"
#include "abisa/abisa_tx.h"
#include "abisa/abisa_verifier.h"
#include "abisa_crypto_openssl.h"
#if defined(SIM_HAVE_GATE)
#include "abisa/abisa_gate.h"
#endif

/* ---- random numbers (xoshiro256**, seeded with splitmix64) ---- */

struct sim_rng {
	uint64_t s[4];
};

void rng_seed(struct sim_rng *r, uint64_t seed);
uint64_t rng_next(struct sim_rng *r);
double rng_unit(struct sim_rng *r);                            /* [0, 1) */
int64_t rng_range(struct sim_rng *r, int64_t lo, int64_t hi);  /* [lo, hi] */
bool rng_chance(struct sim_rng *r, double p);
int64_t rng_exp_us(struct sim_rng *r, double rate_hz);         /* exponential gap */

/* ---- audio: LC3 frames of a test signal, encoded once per run ---- */

struct sim_audio;

struct sim_audio *sim_audio_new(enum abisa_signal_mode mode, uint32_t tone_hz, uint16_t sdu_len,
				uint32_t frames);
void sim_audio_free(struct sim_audio *a);
void sim_audio_frame(const struct sim_audio *a, uint32_t ordinal, uint8_t *out, uint16_t len);

/* ---- configuration ---- */

enum sim_profile {
	SIM_PROFILE_NRF = 0, /* our broadcaster: PA every 100ms */
	SIM_PROFILE_PA110,   /* peer broadcaster: PA every 110ms, slower signing */
};

struct sim_cfg {
	uint64_t seed;
	enum abisa_signal_mode signal;
	uint32_t tone_hz;
	enum sim_profile profile;
	int64_t duration_us;

	/* broadcaster */
	uint8_t num_bis;
	uint8_t hashes_per_bis;
	uint8_t queue_depth;
	uint8_t sent_lag;
	uint8_t ctlr_depth;
	uint32_t pa_interval_us;
	uint32_t spacing_ms;
	uint32_t sign_lo_us, sign_hi_us;   /* signing time in the PA writer */
	double stall_hz;                   /* host stalls of the TX thread per second */
	uint32_t stall_lo_ms, stall_hi_ms;
	double ctl_drop_hz;                /* controller drops a queued SDU (early slip) */

	/* channel */
	double sdu_loss;                   /* independent loss per SDU */
	double ge_enter, ge_leave, ge_loss; /* Gilbert-Elliott per ISO event; 0 = off */
	double pa_loss;
	double unreported;                 /* lost SDUs the receiver never reports */
	int32_t rx_ppm;                    /* receiver clock error */

	/* receiver */
	bool gate;

	/* output */
	const char *log_dir;               /* tx.log and asst.log, or NULL */
	int verbose;
};

void sim_cfg_defaults(struct sim_cfg *c, enum sim_profile profile);

/* ---- the world ---- */

struct sim;
struct sim_score;

typedef void (*sim_step_fn)(struct sim *s, void *ctx);

struct sim *sim_new(const struct sim_cfg *cfg, struct sim_score *sc);
void sim_free(struct sim *s);

/* Run the scenario: step is called at the times it asks for with sim_at(). */
void sim_run(struct sim *s, sim_step_fn step, void *ctx);

int64_t sim_now(const struct sim *s);
struct sim_rng *sim_rng(struct sim *s);
const struct sim_cfg *sim_cfg(const struct sim *s);
void sim_at(struct sim *s, int64_t t_us);  /* call step again at t_us */

/* Scenario actions. */
int sim_fault(struct sim *s, const char *words);  /* "alter 1 2": the shell's words */
bool sim_fault_idle(struct sim *s);               /* no fault armed or active */
void sim_hash(struct sim *s, bool on);
void sim_lag(struct sim *s, bool on);
void sim_blackout(struct sim *s, uint32_t ms);
void sim_rx_join(struct sim *s);
void sim_rx_leave(struct sim *s);
bool sim_rx_joined(const struct sim *s);
bool sim_tx_lag_on(const struct sim *s);
bool sim_tx_hash_on(const struct sim *s);
void sim_tx_status(struct sim *s, struct abisa_tx_status *st);
const struct abisa_counts *sim_rx_counts(const struct sim *s);

struct sim_stats {
	uint64_t iso_events;
	uint64_t null_events;
	uint64_t ctl_drops;
	uint64_t stalls;
	uint64_t send_errors;
	uint64_t pa_events;
	uint64_t pa_writes;
	uint64_t pa_too_long;
	uint64_t sdu_lost;
	uint64_t pa_lost;
	uint32_t joins;
	uint32_t gate_deauths;
	uint32_t gate_reauths;
	uint32_t bass_writes;
};

const struct sim_stats *sim_stats(const struct sim *s);

/* ---- scoring ---- */

enum sim_mark {
	SIM_MARK_RESUME = 0,  /* audio resumed after a suspend */
	SIM_MARK_BURST_END,   /* a loss burst ended */
	SIM_MARK_HASH_ON,
	SIM_MARK_COUNT
};

struct sim_score *score_new(void);
void score_free(struct sim_score *sc);

/* From the world. */
void score_tx_line(struct sim_score *sc, int64_t t, const char *line);
void score_rx_pa(struct sim_score *sc, int64_t t, int32_t counter);
void score_rx_event(struct sim_score *sc, int64_t t, const struct abisa_event *ev);
void score_join(struct sim_score *sc, int64_t t, bool lag_on);
void score_leave(struct sim_score *sc, int64_t t);
void score_gate(struct sim_score *sc, int64_t t, bool deauth);
void score_bud_bis(struct sim_score *sc, int64_t t, uint32_t bis_sync);

/* From the scenario. */
void score_fault_armed(struct sim_score *sc, int64_t t, const char *words);
void score_mark(struct sim_score *sc, enum sim_mark m, int64_t t);
void score_disrupt(struct sim_score *sc, int64_t t);  /* censors open A5 marks */

struct score_req {
	bool a1;              /* no false alarm */
	bool a2;              /* >= 98 % verified after the first */
	bool a3;              /* joins verify within 2 s */
	bool a4;              /* every tamper fault detected with its class */
	bool a5;              /* verifying again within 1 s */
	bool a6;              /* gate */
	bool a9;              /* alarm latency */
	bool content_faults;  /* frame faults must be detected (varied audio) */
};

/* Print the report; returns true if every required check passed. */
bool score_report(struct sim_score *sc, const struct sim_cfg *cfg, const struct sim_stats *st,
		  const struct score_req *req, const char *scenario, FILE *out);

#endif /* ABISA_SIM_H */
