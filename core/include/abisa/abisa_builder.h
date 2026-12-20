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
 * Broadcaster side of the ABISA core: hashes windows of each BIS into
 * payloads, then encodes and signs a payload at PA write time.
 *
 * - Version 1 hashes each 5-frame window as it completes (AES-128-CMAC) and
 *   stamps the timestamp when the payload is written.
 * - Version 2 keeps the raw octets of the payload's 10-frame windows until
 *   the payload completes, fixes its (Timestamp, Counter) then, and hashes
 *   every window with that payload's salt (SHA-256).
 */
#ifndef ABISA_BUILDER_H
#define ABISA_BUILDER_H

#include <stdbool.h>
#include "abisa/abisa_crypto.h"
#include "abisa/abisa_wire.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Version 2: the most windows per BIS (N) the builder buffers; override if needed. */
#ifndef ABISA_V2_BUILD_WINDOWS
#define ABISA_V2_BUILD_WINDOWS 6u
#endif
/*
 * Version 2: raw octets per BIS that one payload may hold. The default takes
 * N = 2 with SDUs of up to 120 octets, or N = 6 with the 40 octets of LC3
 * 16_2_1.
 */
#ifndef ABISA_V2_BUILD_OCTETS
#define ABISA_V2_BUILD_OCTETS 2400u
#endif
#define ABISA_V2_BUILD_FRAMES (ABISA_V2_FRAMES_PER_WINDOW * ABISA_V2_BUILD_WINDOWS)

struct abisa_builder_cfg {
	uint8_t version;        /* ABISA_VERSION_1 or ABISA_VERSION_2 */
	uint32_t broadcast_id;  /* 24-bit BAP Broadcast_ID */
	uint8_t num_bis;        /* B, 1..ABISA_MAX_BIS */
	uint8_t hashes_per_bis; /* N; B x N <= 43 (version 1) or 21 (version 2) */
};

/* A completed payload, before it is stamped and signed. */
struct abisa_unsigned {
	uint8_t version;
	uint8_t hashes_per_bis; /* N of this payload */
	uint16_t counter;       /* assigned at completion; version 2 sends its low 8 bits */
	uint32_t timestamp;     /* version 2: fixed at completion (it salts the hashes) */
	uint32_t first_frame;   /* ordinal of its oldest hashed frame */
	uint32_t newest_frame;  /* ordinal of its newest hashed frame */
	uint8_t hashes[ABISA_MAX_HASH_OCTETS]; /* B x N hashes of 4 or 8 octets, AD order */
};

/* The i-th hash of a completed payload, in AD order. */
static inline const uint8_t *abisa_unsigned_hash(const struct abisa_unsigned *u, unsigned int i)
{
	return &u->hashes[(size_t)i * abisa_hash_len(u->version)];
}

struct abisa_builder {
	struct abisa_builder_cfg cfg;
	const struct abisa_crypto *crypto;
	uint16_t next_counter;
	uint8_t frame_in_window; /* frames held for the current window */
	uint8_t window;          /* current window of the payload, 0..N-1 */
	bool ready;              /* out holds a completed payload not yet taken */
	struct abisa_unsigned cur;
	struct abisa_unsigned out;
	/* Version 1: the window being hashed. */
	uint16_t sdu_len[ABISA_MAX_BIS][ABISA_V1_FRAMES_PER_WINDOW];
	uint8_t sdu[ABISA_MAX_BIS][ABISA_V1_FRAMES_PER_WINDOW][ABISA_MAX_SDU];
	/* Version 2: the clock, the last stamp, and the payload's raw octets. */
	uint32_t clock;          /* seconds, for the next completed payload */
	bool stamped;            /* last_ts and last_ctr hold the last version 2 stamp */
	uint32_t last_ts;
	uint8_t last_ctr;
	uint8_t same_ts;         /* payloads that share last_ts, 1..127 */
	uint16_t v2_fill[ABISA_MAX_BIS];
	uint16_t v2_len[ABISA_MAX_BIS][ABISA_V2_BUILD_FRAMES];
	uint8_t v2_raw[ABISA_MAX_BIS][ABISA_V2_BUILD_OCTETS];
};

/* Returns 0, or -1 if the configuration is invalid. */
int abisa_builder_init(struct abisa_builder *b, const struct abisa_builder_cfg *cfg,
		      const struct abisa_crypto *crypto, uint16_t first_counter);

/*
 * Switch to another payload version and N (the broadcaster's "abisa proto").
 * Drops the payload being built; the counter and the version 2 stamp state
 * carry on. Returns 0, or -1 if the new configuration is invalid (nothing
 * changes then).
 */
int abisa_builder_set_version(struct abisa_builder *b, uint8_t version, uint8_t hashes_per_bis);

/*
 * Version 2: the broadcaster's clock in seconds, for the timestamps of the
 * payloads completed from now on. The builder never lets a timestamp go
 * back, and moves it on by 1 when the 8-bit counter wraps from 0xFF to 0x00
 * or when ABISA_V2_SAME_TS_MAX payloads already share it.
 */
void abisa_builder_set_clock(struct abisa_builder *b, uint32_t seconds);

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

/*
 * Drop the payload being built (an audio gap). It uses no counter value and,
 * in version 2, no timestamp: its windows are discarded unhashed.
 */
void abisa_builder_drop_partial(struct abisa_builder *b);

/* Copy out the completed payload. Returns 0, or -1 if none is waiting. */
int abisa_builder_take(struct abisa_builder *b, struct abisa_unsigned *out);

/* Position of the next frame in the payload being built: 0 .. frames per payload - 1. */
unsigned int abisa_builder_pos(const struct abisa_builder *b);

/*
 * Encode and sign a payload at write time. Returns the AD size, or 0 on
 * error. broadcast_id is normally cfg.broadcast_id (faults may change it).
 * timestamp applies to version 1 only, which stamps it at write time; a
 * version 2 payload carries u->timestamp, fixed when it completed. A payload
 * with u->version or u->hashes_per_bis 0 takes the builder's.
 */
size_t abisa_builder_finalize(const struct abisa_builder *b, const struct abisa_unsigned *u,
			     uint32_t broadcast_id, uint32_t timestamp, uint16_t lag_field,
			     uint8_t *out, size_t out_size);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_BUILDER_H */
