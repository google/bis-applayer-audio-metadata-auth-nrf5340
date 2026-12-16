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
 * Deterministic test signals; see abisa_signal.h. Integer arithmetic only, so
 * the PCM is bit-identical on every platform.
 */
#include <stdio.h>
#include <string.h>

#include "abisa/abisa_signal.h"

#define RATE    ABISA_SIGNAL_RATE_HZ
#define FRAME   ABISA_SIGNAL_FRAME_SAMPLES
#define TONE_AMPLITUDE 10000 /* about -10 dBFS */

/* varied: 1 s phrases of 80-250ms notes, each phrase generated from its index */
#define PHRASE_SAMPLES 16000u
#define NOTE_MIN       1280u /* 80ms */
#define NOTE_SPAN      2721u /* up to 250ms */
#define MAX_NOTES      16u
#define NOISE_HALF     256   /* LFSR noise floor, about -42 dBFS */

/* pattern: a 200ms burst, then 300ms of silence */
#define PATTERN_CYCLE  8000u
#define PATTERN_BURST  3200u

/* sin(pi/2 * i/256) in Q15, i = 0..256 */
static const int16_t quarter_sine[257] = {
	0, 201, 402, 603, 804, 1005, 1206, 1407, 1608, 1809, 2009, 2210,
	2410, 2611, 2811, 3012, 3212, 3412, 3612, 3811, 4011, 4210, 4410, 4609,
	4808, 5007, 5205, 5404, 5602, 5800, 5998, 6195, 6393, 6590, 6786, 6983,
	7179, 7375, 7571, 7767, 7962, 8157, 8351, 8545, 8739, 8933, 9126, 9319,
	9512, 9704, 9896, 10087, 10278, 10469, 10659, 10849, 11039, 11228, 11417, 11605,
	11793, 11980, 12167, 12353, 12539, 12725, 12910, 13094, 13279, 13462, 13645, 13828,
	14010, 14191, 14372, 14553, 14732, 14912, 15090, 15269, 15446, 15623, 15800, 15976,
	16151, 16325, 16499, 16673, 16846, 17018, 17189, 17360, 17530, 17700, 17869, 18037,
	18204, 18371, 18537, 18703, 18868, 19032, 19195, 19357, 19519, 19680, 19841, 20000,
	20159, 20317, 20475, 20631, 20787, 20942, 21096, 21250, 21403, 21554, 21705, 21856,
	22005, 22154, 22301, 22448, 22594, 22739, 22884, 23027, 23170, 23311, 23452, 23592,
	23731, 23870, 24007, 24143, 24279, 24413, 24547, 24680, 24811, 24942, 25072, 25201,
	25329, 25456, 25582, 25708, 25832, 25955, 26077, 26198, 26319, 26438, 26556, 26674,
	26790, 26905, 27019, 27133, 27245, 27356, 27466, 27575, 27683, 27790, 27896, 28001,
	28105, 28208, 28310, 28411, 28510, 28609, 28706, 28803, 28898, 28992, 29085, 29177,
	29268, 29358, 29447, 29534, 29621, 29706, 29791, 29874, 29956, 30037, 30117, 30195,
	30273, 30349, 30424, 30498, 30571, 30643, 30714, 30783, 30852, 30919, 30985, 31050,
	31113, 31176, 31237, 31297, 31356, 31414, 31470, 31526, 31580, 31633, 31685, 31736,
	31785, 31833, 31880, 31926, 31971, 32014, 32057, 32098, 32137, 32176, 32213, 32250,
	32285, 32318, 32351, 32382, 32412, 32441, 32469, 32495, 32521, 32545, 32567, 32589,
	32609, 32628, 32646, 32663, 32678, 32692, 32705, 32717, 32728, 32737, 32745, 32752,
	32757, 32761, 32765, 32766, 32767,
};

/* C major pentatonic, C4 to A5, in Hz. None is a multiple of 100 Hz, so the
 * phase moves from frame to frame. */
static const uint16_t pentatonic[10] = {262, 294, 330, 392, 440, 523, 587, 659, 784, 880};

struct note {
	uint32_t start; /* sample offset in the phrase */
	uint32_t len;
	uint16_t hz;
	uint16_t amp;
	uint8_t env;    /* 0 pluck, 1 swell, 2 organ */
	uint8_t h2;     /* second harmonic level, quarters */
};

static int32_t table_at(uint32_t i)
{
	uint32_t j = i & 255u;

	switch ((i >> 8) & 3u) {
	case 0:
		return quarter_sine[j];
	case 1:
		return quarter_sine[256u - j];
	case 2:
		return -quarter_sine[j];
	default:
		return -quarter_sine[256u - j];
	}
}

/* sin(2 pi phase / 2^32) in Q15, linearly interpolated. */
static int32_t sine_q15(uint32_t phase)
{
	uint32_t i = phase >> 22;
	int32_t frac = (int32_t)((phase >> 6) & 0xFFFFu);
	int32_t a = table_at(i);
	int32_t b = table_at((i + 1u) & 1023u);

	return a + (((b - a) * frac) / 65536);
}

/* The exact phase of sample t of a sine at hz, as a fraction of 2^32. */
static uint32_t phase_at(uint64_t t, uint32_t hz)
{
	uint64_t p = (t * hz) % RATE;

	return (uint32_t)((p << 32) / RATE);
}

static uint32_t phase_inc(uint32_t hz)
{
	return (uint32_t)(((uint64_t)hz << 32) / RATE);
}

static uint32_t mix32(uint32_t x)
{
	x ^= x >> 16;
	x *= 0x7FEB352Du;
	x ^= x >> 15;
	x *= 0x846CA68Bu;
	x ^= x >> 16;
	return x;
}

static int16_t clip16(int32_t v)
{
	if (v > 32767) {
		return 32767;
	}
	if (v < -32768) {
		return -32768;
	}
	return (int16_t)v;
}

static unsigned int phrase_notes(uint32_t seed, uint32_t phrase, struct note *notes)
{
	uint32_t r = mix32(seed ^ mix32(phrase + 0x9E3779B9u));
	uint32_t pos = 0;
	unsigned int k = 0;

	while (pos < PHRASE_SAMPLES && k < MAX_NOTES) {
		uint32_t len;

		r = mix32(r + 0x632BE5ABu);
		len = NOTE_MIN + r % NOTE_SPAN;
		if (len > PHRASE_SAMPLES - pos) {
			len = PHRASE_SAMPLES - pos;
		}
		notes[k].start = pos;
		notes[k].len = len;
		notes[k].hz = pentatonic[(r >> 12) % 10u];
		notes[k].env = (uint8_t)((r >> 20) % 3u);
		notes[k].amp = (uint16_t)(6000u + ((r >> 23) % 8u) * 1000u);
		notes[k].h2 = (uint8_t)((r >> 27) % 4u);
		pos += len;
		k++;
	}
	return k;
}

/* Envelope of a note at offset u, Q15. */
static int32_t envelope(const struct note *n, uint32_t u)
{
	uint32_t len = n->len;

	switch (n->env) {
	case 0: { /* pluck: 5ms attack, quadratic decay */
		uint64_t rem = len - u;

		if (u < 80u) {
			return (int32_t)(u * 32767u / 80u);
		}
		return (int32_t)((32767u * rem * rem) / ((uint64_t)len * len));
	}
	case 1: { /* swell: up over the first half, down over the second */
		uint32_t half = len / 2u;

		if (half == 0u) {
			return 0;
		}
		if (u < half) {
			return (int32_t)((uint64_t)u * 32767u / half);
		}
		return (int32_t)((uint64_t)(len - u) * 32767u / (len - half));
	}
	default: /* organ: 10ms attack, sustain, 20ms release */
		if (u < 160u) {
			return (int32_t)(u * 32767u / 160u);
		}
		if (len - u < 320u) {
			return (int32_t)((len - u) * 32767u / 320u);
		}
		return 32767;
	}
}

static void gen_varied(const struct abisa_signal *s, uint32_t ordinal, int16_t *pcm)
{
	struct note notes[MAX_NOTES];
	uint64_t t0 = (uint64_t)ordinal * FRAME;
	uint32_t phrase = (uint32_t)(t0 / PHRASE_SAMPLES);
	uint32_t off = (uint32_t)(t0 % PHRASE_SAMPLES); /* frames never straddle phrases */
	unsigned int count = phrase_notes(s->seed, phrase, notes);
	unsigned int k = 0;
	uint32_t lfsr = mix32((s->seed * 0x9E3779B1u) ^ mix32(ordinal)) | 1u;
	uint32_t ph = 0, inc = 0;
	int have = 0;

	while (k + 1u < count && notes[k + 1u].start <= off) {
		k++;
	}
	for (uint32_t i = 0; i < FRAME; i++) {
		uint32_t pos = off + i;
		int32_t v = 0;

		while (k + 1u < count && notes[k + 1u].start <= pos) {
			k++;
			have = 0;
		}
		if (k < count && pos < notes[k].start + notes[k].len) {
			const struct note *n = &notes[k];
			int32_t osc;

			if (!have) {
				ph = phase_at(t0 + i, n->hz);
				inc = phase_inc(n->hz);
				have = 1;
			}
			osc = sine_q15(ph) + (sine_q15(ph * 2u) * n->h2) / 4;
			v = (int32_t)(((int64_t)osc * envelope(n, pos - n->start) / 32768) * n->amp /
				      32768);
			ph += inc;
		}
		lfsr = (lfsr >> 1) ^ ((0u - (lfsr & 1u)) & 0x80200003u);
		v += (int32_t)(lfsr & (2u * NOISE_HALF - 1u)) - NOISE_HALF;
		pcm[i] = clip16(v);
	}
}

static void gen_tone(uint32_t hz, uint32_t ordinal, int16_t *pcm)
{
	uint64_t t0 = (uint64_t)ordinal * FRAME;
	uint32_t ph = phase_at(t0, hz);
	uint32_t inc = phase_inc(hz);

	for (uint32_t i = 0; i < FRAME; i++) {
		pcm[i] = clip16(sine_q15(ph) * TONE_AMPLITUDE / 32768);
		ph += inc;
	}
}

static void gen_pattern(uint32_t hz, uint32_t ordinal, int16_t *pcm)
{
	uint64_t t0 = (uint64_t)ordinal * FRAME;
	uint32_t u0 = (uint32_t)(t0 % PATTERN_CYCLE); /* 50 frames per cycle */
	uint32_t ph = phase_at(u0, hz);
	uint32_t inc = phase_inc(hz);

	for (uint32_t i = 0; i < FRAME; i++) {
		uint32_t u = u0 + i;
		int32_t env;

		if (u >= PATTERN_BURST) {
			pcm[i] = 0;
			continue;
		}
		/* 10ms attack, then a linear decay over the burst */
		env = u < 160u ? (int32_t)(u * 32767u / 160u)
			       : (int32_t)((PATTERN_BURST - u) * 32767u / (PATTERN_BURST - 160u));
		pcm[i] = clip16((int32_t)((int64_t)sine_q15(ph) * env / 32768) * TONE_AMPLITUDE /
				32768);
		ph += inc;
	}
}

int abisa_signal_init(struct abisa_signal *s, enum abisa_signal_mode mode, uint32_t tone_hz)
{
	if ((unsigned int)mode >= ABISA_SIGNAL_MODE_COUNT || tone_hz > ABISA_SIGNAL_TONE_MAX) {
		return -1;
	}
	s->mode = mode;
	s->tone_hz = tone_hz != 0u ? tone_hz : ABISA_SIGNAL_TONE_DEFAULT;
	s->seed = 1u;
	return 0;
}

void abisa_signal_frame(const struct abisa_signal *s, uint32_t ordinal,
		       int16_t pcm[ABISA_SIGNAL_FRAME_SAMPLES])
{
	switch (s->mode) {
	case ABISA_SIGNAL_VARIED:
		gen_varied(s, ordinal, pcm);
		break;
	case ABISA_SIGNAL_TONE:
		gen_tone(s->tone_hz, ordinal, pcm);
		break;
	case ABISA_SIGNAL_PATTERN:
		gen_pattern(s->tone_hz, ordinal, pcm);
		break;
	default:
		memset(pcm, 0, FRAME * sizeof(pcm[0]));
		break;
	}
}

static const char *const mode_names[ABISA_SIGNAL_MODE_COUNT] = {
	[ABISA_SIGNAL_VARIED] = "varied",
	[ABISA_SIGNAL_TONE] = "tone",
	[ABISA_SIGNAL_SILENCE] = "silence",
	[ABISA_SIGNAL_PATTERN] = "pattern",
};

const char *abisa_signal_mode_name(enum abisa_signal_mode mode)
{
	return (unsigned int)mode < ABISA_SIGNAL_MODE_COUNT ? mode_names[mode] : "?";
}

int abisa_signal_mode_parse(const char *name, enum abisa_signal_mode *mode)
{
	for (unsigned int i = 0; i < ABISA_SIGNAL_MODE_COUNT; i++) {
		if (strcmp(name, mode_names[i]) == 0) {
			*mode = (enum abisa_signal_mode)i;
			return 0;
		}
	}
	return -1;
}

size_t abisa_signal_describe(const struct abisa_signal *s, char *buf, size_t size)
{
	int n;

	if (s->mode == ABISA_SIGNAL_TONE || s->mode == ABISA_SIGNAL_PATTERN) {
		n = snprintf(buf, size, "%s %u Hz", abisa_signal_mode_name(s->mode),
			     (unsigned int)s->tone_hz);
	} else {
		n = snprintf(buf, size, "%s", abisa_signal_mode_name(s->mode));
	}
	if (n < 0) {
		return 0;
	}
	return (size_t)n < size ? (size_t)n : (size ? size - 1 : 0);
}
