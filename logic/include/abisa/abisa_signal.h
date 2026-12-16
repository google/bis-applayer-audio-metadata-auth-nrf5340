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
 * Deterministic test signals for the broadcaster: 16 kHz mono PCM, 160
 * samples per 10ms frame. Every frame is a pure function of the mode, its
 * parameters and the frame ordinal, so frames can be generated in any order
 * (skipped frames cost nothing) and the firmware and the host simulator
 * produce identical PCM. Integer arithmetic only.
 *
 * Modes:
 * - varied:  a melody of 80-250ms notes from a pentatonic scale with
 *            varying envelopes, over a low-level LFSR noise floor. It never
 *            loops, so no 5-frame window repeats.
 * - tone:    a steady sine (default 1 kHz). With a frequency that is a
 *            multiple of 100 Hz every frame has the same PCM.
 * - silence: zeros.
 * - pattern: a 500ms cycle of a 200ms tone burst and 300ms of silence;
 *            frames repeat every 50.
 */
#ifndef ABISA_SIGNAL_H
#define ABISA_SIGNAL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ABISA_SIGNAL_RATE_HZ       16000u
#define ABISA_SIGNAL_FRAME_SAMPLES 160u
#define ABISA_SIGNAL_TONE_DEFAULT  1000u
#define ABISA_SIGNAL_TONE_MAX      7900u

enum abisa_signal_mode {
	ABISA_SIGNAL_VARIED = 0,
	ABISA_SIGNAL_TONE,
	ABISA_SIGNAL_SILENCE,
	ABISA_SIGNAL_PATTERN,
	ABISA_SIGNAL_MODE_COUNT
};

struct abisa_signal {
	enum abisa_signal_mode mode;
	uint32_t tone_hz; /* tone and pattern, 1..ABISA_SIGNAL_TONE_MAX */
	uint32_t seed;    /* varied: selects the melody */
};

/* Set a mode. tone_hz 0 selects the default. Returns 0, or -1 if invalid. */
int abisa_signal_init(struct abisa_signal *s, enum abisa_signal_mode mode, uint32_t tone_hz);

/* Generate the PCM of frame `ordinal` (ABISA_SIGNAL_FRAME_SAMPLES samples). */
void abisa_signal_frame(const struct abisa_signal *s, uint32_t ordinal,
		       int16_t pcm[ABISA_SIGNAL_FRAME_SAMPLES]);

/* "varied", "tone", "silence", "pattern". */
const char *abisa_signal_mode_name(enum abisa_signal_mode mode);

/* Parse a mode name. Returns 0, or -1 if unknown. */
int abisa_signal_mode_parse(const char *name, enum abisa_signal_mode *mode);

/* Describe the signal, for example "tone 1000 Hz". Returns the length written. */
size_t abisa_signal_describe(const struct abisa_signal *s, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_SIGNAL_H */
