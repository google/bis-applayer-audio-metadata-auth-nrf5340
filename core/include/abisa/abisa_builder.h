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
 * Broadcaster side of the ABISA core: hashes 5-frame windows of each BIS into
 * payloads, then encodes and signs a payload at PA write time.
 */
#ifndef ABISA_BUILDER_H
#define ABISA_BUILDER_H

#include <stdbool.h>
#include "abisa/abisa_crypto.h"
#include "abisa/abisa_wire.h"

#ifdef __cplusplus
extern "C" {
#endif

struct abisa_builder_cfg {
	uint32_t broadcast_id;  /* 24-bit BAP Broadcast_ID */
	uint8_t num_bis;        /* B, 1..ABISA_MAX_BIS */
	uint8_t hashes_per_bis; /* N, B x N <= ABISA_MAX_HASHES */
};

/* A completed payload, before it is stamped and signed. */
struct abisa_unsigned {
	uint16_t counter;       /* assigned when the payload completed */
	uint32_t first_frame;   /* ordinal of its oldest hashed frame */
	uint32_t newest_frame;  /* ordinal of its newest hashed frame */
	uint8_t hashes[ABISA_MAX_HASHES][ABISA_HASH_LEN]; /* AD order */
};

struct abisa_builder {
	struct abisa_builder_cfg cfg;
	const struct abisa_crypto *crypto;
	uint16_t next_counter;
	uint8_t frame_in_window; /* frames held for the current window, 0..4 */
	uint8_t window;          /* current window of the payload, 0..N-1 */
	bool ready;              /* out holds a completed payload not yet taken */
	struct abisa_unsigned cur;
	struct abisa_unsigned out;
	uint16_t sdu_len[ABISA_MAX_BIS][ABISA_FRAMES_PER_WINDOW];
	uint8_t sdu[ABISA_MAX_BIS][ABISA_FRAMES_PER_WINDOW][ABISA_MAX_SDU];
};

/* Returns 0, or -1 if the configuration is invalid. */
int abisa_builder_init(struct abisa_builder *b, const struct abisa_builder_cfg *cfg,
		      const struct abisa_crypto *crypto, uint16_t first_counter);

/*
 * Hash one frame: one SDU per BIS, in BIS order. frame_ordinal is the
 * caller's frame number (kept for lag stamping and logs). Returns 1 if this
 * frame completed a payload (it then uses the next counter value and waits
 * in the builder until abisa_builder_take()), 0 if not, negative on error.
 * A completed payload that is never taken is replaced by the next one; its
 * counter value stays used.
 */
int abisa_builder_push(struct abisa_builder *b, uint32_t frame_ordinal,
		      const struct abisa_buf *sdus);

/* Drop the payload being built (an audio gap). It uses no counter value. */
void abisa_builder_drop_partial(struct abisa_builder *b);

/* Copy out the completed payload. Returns 0, or -1 if none is waiting. */
int abisa_builder_take(struct abisa_builder *b, struct abisa_unsigned *out);

/*
 * Encode and sign a payload at write time. Returns the AD size, or 0 on
 * error. broadcast_id is normally cfg.broadcast_id (faults may change it).
 */
size_t abisa_builder_finalize(const struct abisa_builder *b, const struct abisa_unsigned *u,
			     uint32_t broadcast_id, uint32_t timestamp, uint16_t lag_field,
			     uint8_t *out, size_t out_size);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_BUILDER_H */
