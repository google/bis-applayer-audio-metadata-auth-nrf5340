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
 */
#include <string.h>

#include "abisa/abisa_builder.h"

/* A version, B and N the builder can build: wire limits, and the version 2 buffer. */
static bool cfg_valid(uint8_t version, uint8_t num_bis, uint8_t hashes_per_bis)
{
	if (!abisa_version_supported(version) || num_bis == 0 || num_bis > ABISA_MAX_BIS ||
	    hashes_per_bis == 0 ||
	    (unsigned int)num_bis * hashes_per_bis > abisa_max_hashes(version)) {
		return false;
	}
	return version != ABISA_VERSION_2 || hashes_per_bis <= ABISA_V2_BUILD_WINDOWS;
}

/* Validate version and BIS/hash counts and initialize a payload builder at first_counter. */
int abisa_builder_init(struct abisa_builder *b, const struct abisa_builder_cfg *cfg,
		      const struct abisa_crypto *crypto, uint16_t first_counter)
{
	if (!cfg_valid(cfg->version, cfg->num_bis, cfg->hashes_per_bis)) {
		return -1;
	}
	memset(b, 0, sizeof(*b));
	b->cfg = *cfg;
	b->crypto = crypto;
	b->next_counter = first_counter;
	return 0;
}

/* Change the payload version and N in place, keeping the counter and stamp state. */
int abisa_builder_set_version(struct abisa_builder *b, uint8_t version, uint8_t hashes_per_bis)
{
	if (!cfg_valid(version, b->cfg.num_bis, hashes_per_bis)) {
		return -1;
	}
	abisa_builder_drop_partial(b);
	b->cfg.version = version;
	b->cfg.hashes_per_bis = hashes_per_bis;
	return 0;
}

void abisa_builder_set_clock(struct abisa_builder *b, uint32_t seconds)
{
	b->clock = seconds;
}

unsigned int abisa_builder_pos(const struct abisa_builder *b)
{
	return abisa_frames_per_window(b->cfg.version) * b->window + b->frame_in_window;
}

/*
 * The timestamp of the version 2 payload completing now with 8-bit counter
 * ctr, and how many payloads then share it. The clock never takes it back;
 * it moves on by 1 past the last stamp when the counter wrapped (0xFF to
 * 0x00), when ABISA_V2_SAME_TS_MAX payloads already share the last one, or
 * when the counter isn't 1..127 ahead of the last one (a receiver would read
 * that as a replay at an equal timestamp).
 */
static uint32_t v2_stamp(const struct abisa_builder *b, uint8_t ctr, uint8_t *same_ts)
{
	uint32_t ts = b->clock;

	*same_ts = 1;
	if (!b->stamped) {
		return ts;
	}
	if (ts < b->last_ts) {
		ts = b->last_ts;
	}
	if (ts == b->last_ts) {
		const uint8_t ahead = (uint8_t)(ctr - b->last_ctr);

		if ((b->same_ts >= ABISA_V2_SAME_TS_MAX || ctr <= b->last_ctr ||
		     ahead > ABISA_V2_SAME_TS_MAX) &&
		    ts != UINT32_MAX) {
			ts++;
		} else {
			*same_ts = (uint8_t)(b->same_ts < UINT8_MAX ? b->same_ts + 1u : UINT8_MAX);
		}
	}
	return ts;
}

/*
 * A version 2 payload is complete: fix its (Timestamp, Counter), then hash
 * every buffered window of every BIS with that payload's salt. Returns 0, or
 * -2 on a hash error (nothing is consumed then).
 */
static int v2_complete(struct abisa_builder *b)
{
	const uint8_t nb = b->cfg.num_bis;
	const uint8_t n = b->cfg.hashes_per_bis;
	const uint8_t ctr = (uint8_t)b->next_counter;
	uint8_t same_ts;
	const uint32_t ts = v2_stamp(b, ctr, &same_ts);

	for (uint8_t i = 0; i < nb; i++) {
		size_t off = 0;

		for (uint8_t w = 0; w < n; w++) {
			struct abisa_buf frames[ABISA_V2_FRAMES_PER_WINDOW];
			uint8_t salt[ABISA_V2_SALT_LEN];

			for (unsigned int k = 0; k < ABISA_V2_FRAMES_PER_WINDOW; k++) {
				const uint16_t len =
					b->v2_len[i][ABISA_V2_FRAMES_PER_WINDOW * w + k];

				frames[k].p = &b->v2_raw[i][off];
				frames[k].len = len;
				off += len;
			}
			abisa_v2_salt(salt, b->cfg.broadcast_id, ts, ctr, (uint8_t)(i + 1u), w);
			if (abisa_v2_window_hash(b->crypto, salt, frames,
						 &b->cur.hashes[ABISA_V2_HASH_LEN *
								((size_t)i * n + w)]) != 0) {
				return -2;
			}
		}
	}
	b->cur.timestamp = ts;
	b->stamped = true;
	b->last_ts = ts;
	b->last_ctr = ctr;
	b->same_ts = same_ts;
	return 0;
}

/*
 * Accumulate 1 frame slot across all BISes. Version 1 hashes each 5-frame
 * window as it completes; version 2 keeps the raw octets and hashes all
 * windows when the payload completes. Returns 1 when all N windows of a
 * payload are ready (0 in progress, < 0 error).
 */
int abisa_builder_push(struct abisa_builder *b, uint32_t frame_ordinal,
		      const struct abisa_buf *sdus)
{
	const uint8_t nb = b->cfg.num_bis;
	const uint8_t f = b->frame_in_window;
	const bool v2 = b->cfg.version == ABISA_VERSION_2;
	const unsigned int fpw = abisa_frames_per_window(b->cfg.version);

	for (uint8_t i = 0; i < nb; i++) {
		if (sdus[i].len > ABISA_MAX_SDU || (sdus[i].len > 0 && sdus[i].p == NULL)) {
			return -1;
		}
		if (v2 && b->v2_fill[i] + sdus[i].len > ABISA_V2_BUILD_OCTETS) {
			/* The payload doesn't fit the builder's buffer: start a new one. */
			abisa_builder_drop_partial(b);
			return -1;
		}
	}
	if (f == 0 && b->window == 0) {
		b->cur.first_frame = frame_ordinal;
	}
	for (uint8_t i = 0; i < nb; i++) {
		if (v2) {
			if (sdus[i].len > 0) {
				memcpy(&b->v2_raw[i][b->v2_fill[i]], sdus[i].p, sdus[i].len);
			}
			b->v2_len[i][fpw * b->window + f] = (uint16_t)sdus[i].len;
			b->v2_fill[i] = (uint16_t)(b->v2_fill[i] + sdus[i].len);
		} else {
			if (sdus[i].len > 0) {
				memcpy(b->sdu[i][f], sdus[i].p, sdus[i].len);
			}
			b->sdu_len[i][f] = (uint16_t)sdus[i].len;
		}
	}
	b->cur.newest_frame = frame_ordinal;
	if (f + 1u < fpw) {
		b->frame_in_window = (uint8_t)(f + 1);
		return 0;
	}

	/* A window is complete. Version 1 hashes it now, for every BIS. */
	for (uint8_t i = 0; !v2 && i < nb; i++) {
		struct abisa_buf parts[ABISA_V1_FRAMES_PER_WINDOW];

		for (unsigned int k = 0; k < ABISA_V1_FRAMES_PER_WINDOW; k++) {
			parts[k].p = b->sdu[i][k];
			parts[k].len = b->sdu_len[i][k];
		}
		if (b->crypto->cmac4(b->crypto->ctx, parts, ABISA_V1_FRAMES_PER_WINDOW,
				     &b->cur.hashes[ABISA_V1_HASH_LEN *
						    ((size_t)i * b->cfg.hashes_per_bis +
						     b->window)]) != 0) {
			abisa_builder_drop_partial(b);
			return -2;
		}
	}
	b->frame_in_window = 0;
	if (b->window + 1 < b->cfg.hashes_per_bis) {
		b->window++;
		return 0;
	}

	/* The payload is complete. Version 2 fixes its stamp and hashes it now. */
	if (v2 && v2_complete(b) != 0) {
		abisa_builder_drop_partial(b);
		return -2;
	}
	abisa_builder_drop_partial(b);
	b->cur.version = b->cfg.version;
	b->cur.hashes_per_bis = b->cfg.hashes_per_bis;
	b->cur.counter = b->next_counter++;
	b->out = b->cur;
	b->ready = true;
	return 1;
}

/* Discard any partially filled window/payload after an audio gap or hash toggle. */
void abisa_builder_drop_partial(struct abisa_builder *b)
{
	b->frame_in_window = 0;
	b->window = 0;
	memset(b->v2_fill, 0, sizeof(b->v2_fill));
}

/* Hand over the completed unsigned payload and clear the ready flag. */
int abisa_builder_take(struct abisa_builder *b, struct abisa_unsigned *out)
{
	if (!b->ready) {
		return -1;
	}
	*out = b->out;
	b->ready = false;
	return 0;
}

/* Encode fields + hashes into an over-the-air AD and sign it in place (0 on error). */
size_t abisa_builder_finalize(const struct abisa_builder *b, const struct abisa_unsigned *u,
			     uint32_t broadcast_id, uint32_t timestamp, uint16_t lag_field,
			     uint8_t *out, size_t out_size)
{
	/* A payload that names no version or N (one filled in by hand) is the builder's kind. */
	const uint8_t version = u->version != 0 ? u->version : b->cfg.version;
	struct abisa_fields f = {
		.version = version,
		.broadcast_id = broadcast_id,
		.timestamp = version == ABISA_VERSION_2 ? u->timestamp : timestamp,
		.counter = u->counter,
		.lag_field = lag_field,
		.num_bis = b->cfg.num_bis,
		.hashes_per_bis =
			u->hashes_per_bis != 0 ? u->hashes_per_bis : b->cfg.hashes_per_bis,
	};
	size_t size = abisa_wire_encode(&f, u->hashes, out, out_size);

	if (size == 0 || abisa_sign_ad(b->crypto, out, size) != 0) {
		return 0;
	}
	return size;
}
