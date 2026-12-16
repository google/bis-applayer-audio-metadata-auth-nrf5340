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
 * Codec configuration and SDU sequencing for the assistant's USB audio; see
 * abisa_audio_in.h.
 */
#include "abisa/abisa_audio_in.h"

/* Codec-specific configuration types (Bluetooth Assigned Numbers, Generic Audio). */
#define LTV_FREQ        0x01
#define LTV_DURATION    0x02
#define LTV_CHAN_ALLOC  0x03
#define LTV_FRAME_LEN   0x04
#define LTV_FRAME_BLKS  0x05

static uint32_t freq_hz(uint8_t v)
{
	static const uint32_t hz[] = {0,     8000,  11025, 16000,  22050,  24000, 32000,
				      44100, 48000, 88200, 96000, 176400, 192000, 384000};

	return v < sizeof(hz) / sizeof(hz[0]) ? hz[v] : 0;
}

static uint8_t popcount32(uint32_t v)
{
	uint8_t n = 0;

	while (v != 0) {
		v &= v - 1u;
		n++;
	}
	return n;
}

void abisa_codec_cfg_init(struct abisa_codec_cfg *c)
{
	c->sr_hz = 0;
	c->dt_us = 0;
	c->octets = 0;
	c->blocks = 1;
	c->channels = 1;
}

int abisa_codec_cfg_parse(struct abisa_codec_cfg *c, const uint8_t *ltv, size_t len)
{
	size_t i = 0;

	while (i < len) {
		uint8_t l = ltv[i];
		const uint8_t *v = &ltv[i + 1u];

		if (l == 0) {
			i++; /* an empty entry */
			continue;
		}
		if ((size_t)l > len - i - 1u) {
			return -1;
		}
		/* v[0] is the type, v[1..l-1] the value. */
		switch (v[0]) {
		case LTV_FREQ:
			if (l != 2 || freq_hz(v[1]) == 0) {
				return -1;
			}
			c->sr_hz = freq_hz(v[1]);
			break;
		case LTV_DURATION:
			if (l != 2 || v[1] > 1) {
				return -1;
			}
			c->dt_us = v[1] == 0 ? 7500 : 10000;
			break;
		case LTV_CHAN_ALLOC:
			if (l != 5) {
				return -1;
			}
			{
				uint32_t a = (uint32_t)v[1] | (uint32_t)v[2] << 8 |
					     (uint32_t)v[3] << 16 | (uint32_t)v[4] << 24;
				uint8_t n = popcount32(a);

				c->channels = n == 0 ? 1 : n;
			}
			break;
		case LTV_FRAME_LEN:
			if (l != 3) {
				return -1;
			}
			c->octets = (uint16_t)(v[1] | v[2] << 8);
			break;
		case LTV_FRAME_BLKS:
			if (l != 2 || v[1] == 0) {
				return -1;
			}
			c->blocks = v[1];
			break;
		default:
			break; /* others don't matter for decoding */
		}
		i += 1u + l;
	}
	return 0;
}

enum abisa_codec_verdict abisa_codec_cfg_check(const struct abisa_codec_cfg *c,
					     uint8_t coding_format, uint32_t out_rate_hz)
{
	if (coding_format != ABISA_CODING_FORMAT_LC3) {
		return ABISA_CODEC_NOT_LC3;
	}
	if (c->sr_hz == 0) {
		return ABISA_CODEC_NO_FREQ;
	}
	if (c->dt_us == 0) {
		return ABISA_CODEC_NO_DURATION;
	}
	if (c->octets == 0) {
		return ABISA_CODEC_NO_OCTETS;
	}
	if (c->sr_hz > out_rate_hz || c->sr_hz == 11025 || c->sr_hz == 22050 ||
	    c->sr_hz == 44100) {
		return ABISA_CODEC_RATE_ABOVE_OUTPUT;
	}
	if (c->blocks != 1 || c->channels != 1) {
		return ABISA_CODEC_MULTI_FRAME;
	}
	return ABISA_CODEC_OK;
}

const char *abisa_codec_verdict_str(enum abisa_codec_verdict v)
{
	switch (v) {
	case ABISA_CODEC_OK:
		return "ok";
	case ABISA_CODEC_NOT_LC3:
		return "not_lc3";
	case ABISA_CODEC_NO_FREQ:
		return "no_freq";
	case ABISA_CODEC_NO_DURATION:
		return "no_duration";
	case ABISA_CODEC_NO_OCTETS:
		return "no_octets";
	case ABISA_CODEC_RATE_ABOVE_OUTPUT:
		return "rate";
	case ABISA_CODEC_MULTI_FRAME:
		return "multi_frame";
	}
	return "?";
}

int abisa_seq_next(struct abisa_seq *s, uint16_t seq, uint32_t t_ms, uint32_t new_timeline_ms,
		  uint16_t max_fill, bool *reset)
{
	*reset = false;
	if (s->have && (uint32_t)(t_ms - s->last_ms) <= new_timeline_ms) {
		uint16_t d = (uint16_t)(seq - s->last);

		if (d == 0 || d >= 0x8000u) {
			return -1; /* a repeat, or older than the last one */
		}
		s->last = seq;
		s->last_ms = t_ms;
		if (d - 1u <= max_fill) {
			return (int)(d - 1u);
		}
		*reset = true;
		return 0;
	}
	*reset = s->have;
	s->have = true;
	s->last = seq;
	s->last_ms = t_ms;
	return 0;
}
