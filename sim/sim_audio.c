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
 * LC3 frames of a test signal for the simulator: logic/src/abisa_signal.c PCM
 * encoded with liblc3 (16 kHz, 10ms), once per run, then served by frame
 * ordinal. The cache wraps after `frames` frames; a repeat that far apart is
 * far outside the receiver's history, so it can't affect verification.
 */
#include <stdlib.h>
#include <string.h>

#include "lc3.h"
#include "sim.h"

struct sim_audio {
	uint32_t frames;
	uint16_t sdu_len;
	uint8_t *data;
};

struct sim_audio *sim_audio_new(enum abisa_signal_mode mode, uint32_t tone_hz, uint16_t sdu_len,
				uint32_t frames)
{
	struct sim_audio *a = calloc(1, sizeof(*a));
	struct abisa_signal sig;
	void *mem = NULL;
	lc3_encoder_t enc;
	int16_t pcm[ABISA_SIGNAL_FRAME_SAMPLES];

	if (a == NULL || abisa_signal_init(&sig, mode, tone_hz) != 0) {
		free(a);
		return NULL;
	}
	a->frames = frames;
	a->sdu_len = sdu_len;
	a->data = malloc((size_t)frames * sdu_len);
	mem = malloc(lc3_encoder_size(10000, 16000));
	if (a->data == NULL || mem == NULL) {
		free(mem);
		sim_audio_free(a);
		return NULL;
	}
	enc = lc3_setup_encoder(10000, 16000, 0, mem);
	for (uint32_t f = 0; f < frames; f++) {
		abisa_signal_frame(&sig, f, pcm);
		if (enc == NULL || lc3_encode(enc, LC3_PCM_FORMAT_S16, pcm, 1, sdu_len,
					      a->data + (size_t)f * sdu_len) != 0) {
			free(mem);
			sim_audio_free(a);
			return NULL;
		}
	}
	free(mem);
	return a;
}

void sim_audio_free(struct sim_audio *a)
{
	if (a != NULL) {
		free(a->data);
		free(a);
	}
}

void sim_audio_frame(const struct sim_audio *a, uint32_t ordinal, uint8_t *out, uint16_t len)
{
	const uint8_t *src = a->data + (size_t)(ordinal % a->frames) * a->sdu_len;

	if (len <= a->sdu_len) {
		memcpy(out, src, len);
	} else {
		memcpy(out, src, a->sdu_len);
		memset(out + a->sdu_len, 0, (size_t)(len - a->sdu_len));
	}
}
