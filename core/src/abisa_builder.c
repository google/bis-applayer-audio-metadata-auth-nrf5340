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

/* Validate BIS/hash counts and initialize a payload builder at first_counter. */
int abisa_builder_init(struct abisa_builder *b, const struct abisa_builder_cfg *cfg,
		      const struct abisa_crypto *crypto, uint16_t first_counter)
{
	if (cfg->num_bis == 0 || cfg->num_bis > ABISA_MAX_BIS || cfg->hashes_per_bis == 0 ||
	    (unsigned int)cfg->num_bis * cfg->hashes_per_bis > ABISA_MAX_HASHES) {
		return -1;
	}
	memset(b, 0, sizeof(*b));
	b->cfg = *cfg;
	b->crypto = crypto;
	b->next_counter = first_counter;
	return 0;
}

/*
 * Accumulate 1 frame slot across all BISes; hashes each 5-frame window and
 * returns 1 when all N windows of a payload are ready (0 in progress, < 0 error).
 */
int abisa_builder_push(struct abisa_builder *b, uint32_t frame_ordinal,
		      const struct abisa_buf *sdus)
{
	const uint8_t nb = b->cfg.num_bis;
	const uint8_t f = b->frame_in_window;

	for (uint8_t i = 0; i < nb; i++) {
		if (sdus[i].len > ABISA_MAX_SDU || (sdus[i].len > 0 && sdus[i].p == NULL)) {
			return -1;
		}
	}
	if (f == 0 && b->window == 0) {
		b->cur.first_frame = frame_ordinal;
	}
	for (uint8_t i = 0; i < nb; i++) {
		if (sdus[i].len > 0) {
			memcpy(b->sdu[i][f], sdus[i].p, sdus[i].len);
		}
		b->sdu_len[i][f] = (uint16_t)sdus[i].len;
	}
	b->cur.newest_frame = frame_ordinal;
	if (f + 1u < ABISA_FRAMES_PER_WINDOW) {
		b->frame_in_window = (uint8_t)(f + 1);
		return 0;
	}

	/* A window is complete: hash it for every BIS. */
	for (uint8_t i = 0; i < nb; i++) {
		struct abisa_buf parts[ABISA_FRAMES_PER_WINDOW];

		for (unsigned int k = 0; k < ABISA_FRAMES_PER_WINDOW; k++) {
			parts[k].p = b->sdu[i][k];
			parts[k].len = b->sdu_len[i][k];
		}
		if (b->crypto->cmac4(b->crypto->ctx, parts, ABISA_FRAMES_PER_WINDOW,
				     b->cur.hashes[i * b->cfg.hashes_per_bis + b->window]) != 0) {
			abisa_builder_drop_partial(b);
			return -2;
		}
	}
	b->frame_in_window = 0;
	if (b->window + 1 < b->cfg.hashes_per_bis) {
		b->window++;
		return 0;
	}

	/* The payload is complete. */
	b->window = 0;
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
	struct abisa_fields f = {
		.broadcast_id = broadcast_id,
		.timestamp = timestamp,
		.counter = u->counter,
		.lag_field = lag_field,
		.num_bis = b->cfg.num_bis,
		.hashes_per_bis = b->cfg.hashes_per_bis,
	};
	size_t size = abisa_wire_encode(&f, &u->hashes[0][0], out, out_size);

	if (size == 0 || abisa_sign_ad(b->crypto, out, size) != 0) {
		return 0;
	}
	return size;
}
