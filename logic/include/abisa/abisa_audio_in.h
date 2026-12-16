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
 * Input side of the receiver's USB audio, portable C99:
 * - abisa_codec_cfg: the LC3 codec configuration of a broadcast, from the
 *   codec-specific configuration (length-type-value entries, Bluetooth
 *   Assigned Numbers) of a BASE subgroup and of one of its BISes;
 * - abisa_seq: SDU sequence numbers, to conceal lost SDUs and to notice when
 *   a new timeline starts.
 */
#ifndef ABISA_AUDIO_IN_H
#define ABISA_AUDIO_IN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ABISA_CODING_FORMAT_LC3 0x06

struct abisa_codec_cfg {
	uint32_t sr_hz;   /* 0 when not given */
	uint32_t dt_us;   /* 0 when not given */
	uint16_t octets;  /* per codec frame; 0 when not given */
	uint8_t blocks;   /* codec frame blocks per SDU (default 1) */
	uint8_t channels; /* from the channel allocation (default 1; none set: mono) */
};

/* Defaults before any configuration is parsed: nothing known, 1 block, mono. */
void abisa_codec_cfg_init(struct abisa_codec_cfg *c);

/*
 * Apply codec-specific configuration entries: the ones present override what
 * c holds (call for the subgroup, then for the BIS). Returns 0, or -1 when an
 * entry runs past len or has a bad value (entries before it are applied).
 */
int abisa_codec_cfg_parse(struct abisa_codec_cfg *c, const uint8_t *ltv, size_t len);

enum abisa_codec_verdict {
	ABISA_CODEC_OK = 0,
	ABISA_CODEC_NOT_LC3,
	ABISA_CODEC_NO_FREQ,
	ABISA_CODEC_NO_DURATION,
	ABISA_CODEC_NO_OCTETS,
	ABISA_CODEC_RATE_ABOVE_OUTPUT, /* above the output rate, or not an LC3 rate (only upsampling) */
	ABISA_CODEC_MULTI_FRAME,       /* more than one block or channel per SDU */
};

/* Whether one LC3 frame per SDU can be decoded to out_rate_hz PCM. */
enum abisa_codec_verdict abisa_codec_cfg_check(const struct abisa_codec_cfg *c,
					     uint8_t coding_format, uint32_t out_rate_hz);

const char *abisa_codec_verdict_str(enum abisa_codec_verdict v);

struct abisa_seq {
	bool have;
	uint16_t last;
	uint32_t last_ms;
};

/*
 * The next SDU, sequence number seq, queued at t_ms (a 32-bit ms clock that
 * wraps). Returns the number of SDUs to conceal before it (0..max_fill), or
 * -1 when it repeats or is older than the last one (drop it). *reset is set,
 * with 0 returned, when it breaks the current timeline: it comes more than
 * new_timeline_ms after the last SDU, or after a gap of more than max_fill.
 * The decoder should then start over. The very first SDU is no reset.
 */
int abisa_seq_next(struct abisa_seq *s, uint16_t seq, uint32_t t_ms, uint32_t new_timeline_ms,
		  uint16_t max_fill, bool *reset);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_AUDIO_IN_H */
