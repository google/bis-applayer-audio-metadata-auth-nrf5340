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
 * PCM plumbing for the receiver's USB audio. Portable C99, no allocation:
 * - abisa_pcm_ring: a single-producer, single-consumer ring of 16-bit samples.
 *   The producer (a decoder clocked by the broadcaster) and the consumer (an
 *   output clocked by the USB host) may run in different threads.
 * - abisa_pcm_reader: the consumer side. It resamples by up to max_ppm with
 *   linear interpolation, steering the ring's fill toward a target, so that
 *   the 2 clocks never drift apart. After an underrun it waits for the
 *   target fill again. After a pause in the reads it starts again from the
 *   newest audio. Each read is a heartbeat: when the producer sees none for
 *   idle_ms on its own clock, it discards. No timestamp crosses threads.
 * - abisa_pcm_gain: a gain that ramps between 0 and 1 without clicks.
 * - abisa_pcm_meter: sums of squares and peaks per channel.
 * - G.711 mu-law, for compact captures.
 */
#ifndef ABISA_PCM_H
#define ABISA_PCM_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct abisa_pcm_ring {
	int16_t *buf;
	uint32_t mask;      /* size - 1; the size is a power of 2 */
	uint32_t w;         /* samples written, wraps; written by the producer */
	uint32_t r;         /* samples consumed, wraps; written by the consumer */
	uint32_t reads;     /* read calls, wraps; written by the consumer */
	uint32_t idle_ms;   /* producer discards after no read for this long */
	/* Producer only, on the producer's clock. */
	bool seen_valid;
	uint32_t seen_reads;
	int64_t alive_ms;   /* when the consumer's reads last moved */
	uint32_t overflows; /* blocks that didn't fit */
	uint32_t discarded; /* blocks discarded while the reads paused */
};

/* size must be a power of 2, at least 2. idle_ms: see abisa_pcm_ring_write(). */
void abisa_pcm_ring_init(struct abisa_pcm_ring *q, int16_t *buf, uint32_t size, uint32_t idle_ms);

/* Samples written and not yet consumed; any thread. */
uint32_t abisa_pcm_ring_fill(const struct abisa_pcm_ring *q);

/*
 * Producer: append n samples at now_ms (the producer's clock). Returns false,
 * writing nothing, when they don't fit (counted in overflows), or when the
 * consumer's reads haven't moved for idle_ms of the producer's time (counted
 * in discarded; the reader starts again from new audio anyway).
 */
bool abisa_pcm_ring_write(struct abisa_pcm_ring *q, const int16_t *s, uint32_t n, int64_t now_ms);

struct abisa_pcm_reader_cfg {
	uint32_t target;      /* fill to steer to, in samples */
	uint32_t max_excess;  /* above target + this, skip ahead to the target */
	uint32_t rate_hz;     /* sample rate, for the controller's gains */
	uint32_t calls_per_s; /* expected read calls per second (1000 for USB) */
	int32_t max_ppm;      /* largest correction, in ppm */
};

struct abisa_pcm_reader {
	struct abisa_pcm_reader_cfg cfg;
	struct abisa_pcm_ring *q;
	uint32_t target;      /* any thread may set it (abisa_pcm_reader_set_target) */
	int32_t ppm_pub;      /* the correction, rounded; any thread may read it */
	/* Consumer only. */
	uint32_t frac;        /* fractional read position, Q32 */
	int64_t avg_q8;       /* fill average, samples Q8 */
	int64_t integ_q16;    /* integral term, ppm Q16 */
	int64_t ppm_q16;      /* the correction in use, ppm Q16 */
	int64_t kp_q16;       /* ppm Q16 per sample of fill error */
	int64_t ki_q16;       /* ppm Q16 per sample of fill error, per call */
	int64_t last_read_ms; /* the consumer's clock */
	bool running;         /* false: waiting for the target fill */
	bool started;         /* a read has happened */
	uint32_t underruns;
	uint32_t skips;
	uint32_t restarts;    /* reads after a pause, starting from new audio */
	uint64_t played;      /* output samples of audio (not silence) */
};

void abisa_pcm_reader_init(struct abisa_pcm_reader *rd, struct abisa_pcm_ring *q,
			  const struct abisa_pcm_reader_cfg *cfg);

/* A new fill target, in samples; any thread. The reader steers to it. */
void abisa_pcm_reader_set_target(struct abisa_pcm_reader *rd, uint32_t target);

/*
 * Consumer: n output samples into out at now_ms (the consumer's clock).
 * Returns true when they are audio, false when they are silence (waiting for
 * the target fill).
 */
bool abisa_pcm_reader_read(struct abisa_pcm_reader *rd, int16_t *out, uint32_t n, int64_t now_ms);

/* The correction in use, in ppm (positive: consuming faster than nominal); any thread. */
int32_t abisa_pcm_reader_ppm(const struct abisa_pcm_reader *rd);

struct abisa_pcm_gain {
	uint32_t g_q16;    /* current gain, 0..65536 */
	uint32_t step_q16; /* change per sample */
};

/* ramp_samples: samples for a full ramp (at least 1). */
void abisa_pcm_gain_init(struct abisa_pcm_gain *g, bool on, uint32_t ramp_samples);

/*
 * Interleaved stereo from mono: the left channel through the gain, ramping
 * toward on or off; the right channel unchanged.
 */
void abisa_pcm_gated_stereo(struct abisa_pcm_gain *g, bool on, const int16_t *mono, int16_t *lr,
			   uint32_t n);

struct abisa_pcm_meter {
	uint64_t sum_l;
	uint64_t sum_r;
	uint32_t peak_l;
	uint32_t peak_r;
	uint32_t frames;
};

void abisa_pcm_meter_add(struct abisa_pcm_meter *m, const int16_t *lr, uint32_t frames);

/* RMS of a channel in centi-dBFS (-9600 for silence), from a meter's sums. */
int32_t abisa_pcm_rms_cdb(uint64_t sum, uint32_t frames);

/* G.711 mu-law: a 16-bit sample to 8 bits, and back. */
uint8_t abisa_pcm_ulaw_encode(int16_t s);
int16_t abisa_pcm_ulaw_decode(uint8_t u);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_PCM_H */
