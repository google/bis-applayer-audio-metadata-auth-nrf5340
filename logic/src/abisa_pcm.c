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
 * PCM ring, drift-steering reader, gain ramp and meter; see abisa_pcm.h.
 */
#include "abisa/abisa_pcm.h"

#include <math.h>
#include <string.h>

/* Ring indexes cross threads: acquire on load, release on store. */
#define LOAD_ACQ(p)     __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define STORE_REL(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define INC_RLX(p)      ((void)__atomic_add_fetch((p), 1u, __ATOMIC_RELAXED))

/*
 * Controller: a proportional term of KP_PPM_PER_MS ppm per ms of fill error
 * (time constant 1000 / KP_PPM_PER_MS s) and an integral term with time
 * constant TI_S, both on the fill averaged over FILL_AVG_CALLS reads.
 */
#define KP_PPM_PER_MS  200
#define TI_S           20
#define FILL_AVG_CALLS 256

void abisa_pcm_ring_init(struct abisa_pcm_ring *q, int16_t *buf, uint32_t size, uint32_t idle_ms)
{
	memset(q, 0, sizeof(*q));
	q->buf = buf;
	q->mask = size - 1u;
	q->idle_ms = idle_ms;
}

uint32_t abisa_pcm_ring_fill(const struct abisa_pcm_ring *q)
{
	/* r first: w only grows, so the difference can't underflow. */
	uint32_t r = LOAD_ACQ(&q->r);

	return LOAD_ACQ(&q->w) - r;
}

bool abisa_pcm_ring_write(struct abisa_pcm_ring *q, const int16_t *s, uint32_t n, int64_t now_ms)
{
	uint32_t size = q->mask + 1u;
	uint32_t w = q->w;
	uint32_t r = LOAD_ACQ(&q->r);
	uint32_t reads = LOAD_ACQ(&q->reads);

	if (!q->seen_valid) {
		/* Never read yet: as if the last read were long ago. */
		q->seen_valid = true;
		q->seen_reads = reads;
		q->alive_ms = reads != 0 ? now_ms : now_ms - (int64_t)q->idle_ms - 1;
	} else if (reads != q->seen_reads) {
		q->seen_reads = reads;
		q->alive_ms = now_ms;
	}
	if (now_ms - q->alive_ms > (int64_t)q->idle_ms) {
		INC_RLX(&q->discarded);
		return false;
	}
	if (n > size || w - r > size - n) {
		INC_RLX(&q->overflows);
		return false;
	}
	for (uint32_t i = 0; i < n; i++) {
		q->buf[(w + i) & q->mask] = s[i];
	}
	STORE_REL(&q->w, w + n);
	return true;
}

void abisa_pcm_reader_init(struct abisa_pcm_reader *rd, struct abisa_pcm_ring *q,
			  const struct abisa_pcm_reader_cfg *cfg)
{
	int64_t calls = cfg->calls_per_s ? (int64_t)cfg->calls_per_s : 1000;
	int64_t rate = cfg->rate_hz ? (int64_t)cfg->rate_hz : 16000;

	memset(rd, 0, sizeof(*rd));
	rd->cfg = *cfg;
	rd->q = q;
	rd->target = cfg->target;
	rd->kp_q16 = (int64_t)KP_PPM_PER_MS * 1000 * 65536 / rate;
	rd->ki_q16 = (rd->kp_q16 + TI_S * calls / 2) / (TI_S * calls);
	if (rd->ki_q16 < 1) {
		rd->ki_q16 = 1;
	}
}

void abisa_pcm_reader_set_target(struct abisa_pcm_reader *rd, uint32_t target)
{
	STORE_REL(&rd->target, target);
}

static int64_t clamp64(int64_t v, int64_t lim)
{
	return v > lim ? lim : (v < -lim ? -lim : v);
}

bool abisa_pcm_reader_read(struct abisa_pcm_reader *rd, int16_t *out, uint32_t n, int64_t now_ms)
{
	struct abisa_pcm_ring *q = rd->q;
	uint32_t target = LOAD_ACQ(&rd->target);
	uint32_t w = LOAD_ACQ(&q->w);
	uint32_t r = q->r;
	uint32_t fill;

	if (!rd->started || now_ms - rd->last_read_ms > (int64_t)q->idle_ms) {
		/* First read, or after a pause: start from new audio. */
		if (rd->started) {
			INC_RLX(&rd->restarts);
		}
		rd->started = true;
		r = w;
		STORE_REL(&q->r, r);
		rd->frac = 0;
		rd->running = false;
	}
	rd->last_read_ms = now_ms;
	STORE_REL(&q->reads, q->reads + 1u);

	fill = w - r;
	if (fill > target + rd->cfg.max_excess) {
		r = w - target;
		STORE_REL(&q->r, r);
		rd->frac = 0;
		INC_RLX(&rd->skips);
		fill = target;
		rd->avg_q8 = (int64_t)fill * 256;
	}
	if (!rd->running) {
		if (fill < target || fill < n + 2u) {
			memset(out, 0, (size_t)n * sizeof(out[0]));
			return false;
		}
		rd->running = true;
		rd->avg_q8 = (int64_t)fill * 256;
	}

	int64_t step = ((int64_t)1 << 32) + rd->ppm_q16 * 65536 / 1000000;
	uint64_t pos = rd->frac;
	uint32_t need = (uint32_t)((pos + (uint64_t)step * n) >> 32) + 2u;

	if (fill < need) {
		rd->running = false;
		INC_RLX(&rd->underruns);
		memset(out, 0, (size_t)n * sizeof(out[0]));
		return false;
	}
	for (uint32_t i = 0; i < n; i++) {
		uint32_t idx = r + (uint32_t)(pos >> 32);
		int32_t s0 = q->buf[idx & q->mask];
		int32_t s1 = q->buf[(idx + 1u) & q->mask];
		int32_t f15 = (int32_t)((uint32_t)pos >> 17);

		out[i] = (int16_t)(s0 + (s1 - s0) * f15 / 32768);
		pos += (uint64_t)step;
	}
	r += (uint32_t)(pos >> 32);
	rd->frac = (uint32_t)pos;
	STORE_REL(&q->r, r);
	rd->played += n;

	/* Steer the fill toward the target. */
	fill = w - r;
	rd->avg_q8 += ((int64_t)fill * 256 - rd->avg_q8) / FILL_AVG_CALLS;

	int64_t err_q8 = rd->avg_q8 - (int64_t)target * 256;
	int64_t max_q16 = (int64_t)rd->cfg.max_ppm * 65536;
	int64_t p;

	rd->integ_q16 = clamp64(rd->integ_q16 + err_q8 * rd->ki_q16 / 256, max_q16 * 3 / 4);
	p = clamp64(err_q8 * rd->kp_q16 / 256 + rd->integ_q16, max_q16);
	rd->ppm_q16 = p;
	STORE_REL(&rd->ppm_pub, (int32_t)((p >= 0 ? p + 32768 : p - 32768) / 65536));
	return true;
}

int32_t abisa_pcm_reader_ppm(const struct abisa_pcm_reader *rd)
{
	return LOAD_ACQ(&rd->ppm_pub);
}

void abisa_pcm_gain_init(struct abisa_pcm_gain *g, bool on, uint32_t ramp_samples)
{
	g->g_q16 = on ? 65536u : 0u;
	g->step_q16 = 65536u / (ramp_samples ? ramp_samples : 1u);
	if (g->step_q16 == 0) {
		g->step_q16 = 1;
	}
}

void abisa_pcm_gated_stereo(struct abisa_pcm_gain *g, bool on, const int16_t *mono, int16_t *lr,
			   uint32_t n)
{
	uint32_t target = on ? 65536u : 0u;

	for (uint32_t i = 0; i < n; i++) {
		if (g->g_q16 < target) {
			g->g_q16 = (target - g->g_q16 > g->step_q16) ? g->g_q16 + g->step_q16 : target;
		} else if (g->g_q16 > target) {
			g->g_q16 = (g->g_q16 - target > g->step_q16) ? g->g_q16 - g->step_q16 : target;
		}
		lr[2 * i] = (int16_t)((int32_t)mono[i] * (int32_t)(g->g_q16 >> 1) / 32768);
		lr[2 * i + 1] = mono[i];
	}
}

void abisa_pcm_meter_add(struct abisa_pcm_meter *m, const int16_t *lr, uint32_t frames)
{
	for (uint32_t i = 0; i < frames; i++) {
		int32_t l = lr[2 * i];
		int32_t r = lr[2 * i + 1];
		uint32_t al = (uint32_t)(l < 0 ? -l : l);
		uint32_t ar = (uint32_t)(r < 0 ? -r : r);

		m->sum_l += (uint64_t)((int64_t)l * l);
		m->sum_r += (uint64_t)((int64_t)r * r);
		if (al > m->peak_l) {
			m->peak_l = al;
		}
		if (ar > m->peak_r) {
			m->peak_r = ar;
		}
	}
	m->frames += frames;
}

int32_t abisa_pcm_rms_cdb(uint64_t sum, uint32_t frames)
{
	float mean, db;

	if (frames == 0 || sum == 0) {
		return -9600;
	}
	mean = (float)sum / (float)frames;
	db = 10.0f * log10f(mean / (32768.0f * 32768.0f));
	if (db < -96.0f) {
		return -9600;
	}
	return (int32_t)(db * 100.0f + (db >= 0.0f ? 0.5f : -0.5f));
}

/* G.711 mu-law (ITU-T G.711): bias 0x84, clip 32635. */
#define ULAW_BIAS 0x84
#define ULAW_CLIP 32635

uint8_t abisa_pcm_ulaw_encode(int16_t s)
{
	int32_t x = s;
	uint8_t sign = 0;
	uint8_t exponent = 7;
	uint8_t mantissa;

	if (x < 0) {
		x = -x;
		sign = 0x80;
	}
	if (x > ULAW_CLIP) {
		x = ULAW_CLIP;
	}
	x += ULAW_BIAS;
	for (int32_t mask = 0x4000; (x & mask) == 0 && exponent > 0; mask >>= 1) {
		exponent--;
	}
	mantissa = (uint8_t)((x >> (exponent + 3)) & 0x0F);
	return (uint8_t)~(sign | (uint8_t)(exponent << 4) | mantissa);
}

int16_t abisa_pcm_ulaw_decode(uint8_t u)
{
	uint8_t v = (uint8_t)~u;
	int32_t exponent = (v >> 4) & 0x07;
	int32_t x = (((int32_t)(v & 0x0F) << 3) + ULAW_BIAS) << exponent;

	x -= ULAW_BIAS;
	return (int16_t)((v & 0x80) ? -x : x);
}
