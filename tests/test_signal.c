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
 * Test signals through liblc3 (16 kHz, 10ms, 40-octet frames):
 * - 10 minutes of "varied" have no repeated 5-frame window within 10 s;
 * - "tone" and "silence" settle on identical frames after a few frames;
 * - "pattern" repeats every 50 frames;
 * - frames are a pure function of the ordinal.
 */
#include <stdlib.h>

#include "harness.h"
#include "lc3.h"
#include "abisa/abisa_signal.h"

#define SDU     40
#define MINUTES 10
#define FRAMES  (MINUTES * 60 * 100)
#define WIN     5
#define HORIZON 1000 /* 10 s of windows */

static uint8_t (*frames)[SDU];

static void encode_run(const struct abisa_signal *s, uint32_t first, uint32_t count)
{
	lc3_encoder_mem_16k_t mem;
	lc3_encoder_t enc = lc3_setup_encoder(10000, 16000, 0, &mem);
	int16_t pcm[ABISA_SIGNAL_FRAME_SAMPLES];

	CHECK(enc != NULL);
	for (uint32_t i = 0; i < count; i++) {
		abisa_signal_frame(s, first + i, pcm);
		CHECK_EQ(lc3_encode(enc, LC3_PCM_FORMAT_S16, pcm, 1, SDU, frames[i]), 0);
	}
}

static uint64_t window_hash(uint32_t i)
{
	uint64_t h = 1469598103934665603ull;

	for (uint32_t k = 0; k < WIN; k++) {
		for (uint32_t j = 0; j < SDU; j++) {
			h ^= frames[i + k][j];
			h *= 1099511628211ull;
		}
	}
	return h;
}

static void test_varied_no_repeats(void)
{
	struct abisa_signal s;
	uint64_t *hashes = malloc(sizeof(uint64_t) * FRAMES);
	uint32_t repeats = 0, identical_neighbours = 0;

	CHECK(hashes != NULL);
	if (hashes == NULL) {
		return;
	}
	CHECK_EQ(abisa_signal_init(&s, ABISA_SIGNAL_VARIED, 0), 0);
	encode_run(&s, 0, FRAMES);
	for (uint32_t i = 0; i + WIN <= FRAMES; i++) {
		hashes[i] = window_hash(i);
		for (uint32_t back = 1; back <= HORIZON && back <= i; back++) {
			if (hashes[i - back] == hashes[i] &&
			    memcmp(frames[i - back], frames[i], WIN * SDU) == 0) {
				if (repeats++ < 5) {
					fprintf(stderr, "window %u repeats window %u\n", i, i - back);
				}
			}
		}
		if (i > 0 && memcmp(frames[i], frames[i - 1], SDU) == 0) {
			identical_neighbours++;
		}
	}
	printf("varied: %u frames, %u repeated windows within 10 s, %u identical neighbours\n",
	       FRAMES, repeats, identical_neighbours);
	CHECK_EQ(repeats, 0);
	free(hashes);
}

/* Index after which every frame equals its predecessor, or -1. */
static int settles_at(uint32_t count, uint32_t period)
{
	int last_diff = -1;

	for (uint32_t i = period; i < count; i++) {
		if (memcmp(frames[i], frames[i - period], SDU) != 0) {
			last_diff = (int)i;
		}
	}
	return last_diff + 1;
}

static void test_tone_and_silence_repeat(void)
{
	struct abisa_signal s;
	int at;

	CHECK_EQ(abisa_signal_init(&s, ABISA_SIGNAL_TONE, 0), 0);
	CHECK_EQ(s.tone_hz, 1000);
	encode_run(&s, 777, 400);
	at = settles_at(400, 1);
	printf("tone 1000 Hz: identical frames from frame %d\n", at);
	CHECK(at <= 30);

	CHECK_EQ(abisa_signal_init(&s, ABISA_SIGNAL_TONE, 500), 0);
	encode_run(&s, 0, 400);
	at = settles_at(400, 1);
	printf("tone 500 Hz: identical frames from frame %d\n", at);
	CHECK(at <= 30);

	CHECK_EQ(abisa_signal_init(&s, ABISA_SIGNAL_SILENCE, 0), 0);
	encode_run(&s, 123456, 400);
	at = settles_at(400, 1);
	printf("silence: identical frames from frame %d\n", at);
	CHECK(at <= 30);
}

static void test_pattern_period(void)
{
	struct abisa_signal s;
	int at;
	uint32_t distinct = 0;

	CHECK_EQ(abisa_signal_init(&s, ABISA_SIGNAL_PATTERN, 0), 0);
	encode_run(&s, 0, 600);
	at = settles_at(600, 50);
	printf("pattern: repeats every 50 frames from frame %d\n", at);
	CHECK(at <= 100);
	/* Within one cycle, the burst frames differ from each other. */
	for (uint32_t i = 201; i < 220; i++) {
		if (memcmp(frames[i], frames[i - 1], SDU) != 0) {
			distinct++;
		}
	}
	CHECK(distinct >= 15);
}

static void test_pcm_properties(void)
{
	struct abisa_signal s;
	int16_t a[ABISA_SIGNAL_FRAME_SAMPLES], b[ABISA_SIGNAL_FRAME_SAMPLES];
	int64_t energy = 0;
	char d[32];

	/* Random access: a frame doesn't depend on what was generated before. */
	CHECK_EQ(abisa_signal_init(&s, ABISA_SIGNAL_VARIED, 0), 0);
	abisa_signal_frame(&s, 4242, a);
	for (uint32_t i = 0; i < 50; i++) {
		abisa_signal_frame(&s, i * 977u, b);
	}
	abisa_signal_frame(&s, 4242, b);
	CHECK_MEM(a, b, sizeof(a));
	for (uint32_t f = 0; f < 500; f++) {
		abisa_signal_frame(&s, f, a);
		for (uint32_t i = 0; i < ABISA_SIGNAL_FRAME_SAMPLES; i++) {
			energy += (int64_t)a[i] * a[i];
		}
	}
	CHECK(energy / (500 * ABISA_SIGNAL_FRAME_SAMPLES) > 1000 * 1000); /* RMS above 1000 */

	/* Tones at multiples of 100 Hz give identical PCM in every frame. */
	CHECK_EQ(abisa_signal_init(&s, ABISA_SIGNAL_TONE, 1200), 0);
	abisa_signal_frame(&s, 1, a);
	abisa_signal_frame(&s, 99991, b);
	CHECK_MEM(a, b, sizeof(a));
	abisa_signal_init(&s, ABISA_SIGNAL_SILENCE, 0);
	abisa_signal_frame(&s, 5, a);
	for (uint32_t i = 0; i < ABISA_SIGNAL_FRAME_SAMPLES; i++) {
		CHECK_EQ(a[i], 0);
	}

	/* Names. */
	enum abisa_signal_mode m;

	CHECK_EQ(abisa_signal_mode_parse("pattern", &m), 0);
	CHECK_EQ(m, ABISA_SIGNAL_PATTERN);
	CHECK_EQ(abisa_signal_mode_parse("noise", &m), -1);
	CHECK_EQ(abisa_signal_init(&s, ABISA_SIGNAL_TONE, 9000), -1);
	CHECK_EQ(abisa_signal_init(&s, ABISA_SIGNAL_TONE, 440), 0);
	abisa_signal_describe(&s, d, sizeof(d));
	CHECK(strcmp(d, "tone 440 Hz") == 0);
}

int main(void)
{
	frames = malloc(sizeof(*frames) * FRAMES);
	if (frames == NULL) {
		return 1;
	}
	RUN(test_pcm_properties);
	RUN(test_tone_and_silence_repeat);
	RUN(test_pattern_period);
	RUN(test_varied_no_repeats);
	free(frames);
	return harness_done();
}
