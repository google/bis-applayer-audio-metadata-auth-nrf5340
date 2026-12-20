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
 * ABISA payload versions 1 and 2: constants and limits shared by the portable
 * core (docs/protocol.md).
 *
 * - Version 1 (9B): 4-octet hashes, the first octets of AES-128-CMAC with an
 *   all-zero key over 5 consecutive SDUs (50ms windows), and a 16-bit counter.
 * - Version 2 (9D): 8-octet hashes, the first octets of SHA-256 over a
 *   10-octet salt and 10 consecutive SDUs (100ms windows), an 8-bit counter
 *   and a reserved octet.
 *
 * Both share the 18-octet header offsets, the 64-octet Ed25519 signature and
 * the 98-octet AD of their default payload (B = 1; N = 4 in version 1, N = 2
 * in version 2).
 */
#ifndef ABISA_TYPES_H
#define ABISA_TYPES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* AD layout, octet offsets from the AD length octet (both versions). */
#define ABISA_OFF_LEN        0u   /* AD length: octets that follow */
#define ABISA_OFF_TYPE       1u   /* 0xFF, Manufacturer Specific Data */
#define ABISA_OFF_COMPANY    2u   /* company ID, little-endian; signed region starts here */
#define ABISA_OFF_VERSION    4u
#define ABISA_OFF_BCAST_ID   5u   /* 3 octets, little-endian */
#define ABISA_OFF_TIMESTAMP  8u   /* 4 octets, little-endian, broadcaster seconds */
#define ABISA_OFF_COUNTER    12u  /* version 1: 2 octets, little-endian; version 2: 1 octet */
#define ABISA_OFF_V2_RESERVED 13u /* version 2: 0x00 */
#define ABISA_OFF_LAG        14u  /* 2 octets, little-endian */
#define ABISA_OFF_NUM_BIS    16u  /* B */
#define ABISA_OFF_NUM_HASH   17u  /* N, hashes (windows) per BIS */
#define ABISA_OFF_HASHES     18u  /* B x N hashes, BIS order, oldest first */

#define ABISA_AD_TYPE_MSD        0xFFu
/*
 * Bluetooth SIG Company ID in the Manufacturer Specific Data AD. Defaults to
 * 0xFFFF (Bluetooth SIG reserved internal/interop test ID); set
 * CONFIG_ABISA_COMPANY_ID (Zephyr) or -DABISA_COMPANY_ID=0x.... (host) to
 * use a vendor-assigned Company ID.
 */
#ifndef ABISA_COMPANY_ID
#ifdef CONFIG_ABISA_COMPANY_ID
#define ABISA_COMPANY_ID         (CONFIG_ABISA_COMPANY_ID + 0u)
#else
#define ABISA_COMPANY_ID         0xFFFFu
#endif
#endif
#define ABISA_COMPANY_PLACEHOLDER 0xFFFFu

/* Payload versions a parser accepts; any other is "unsupported version". */
#define ABISA_VERSION_1          1u
#define ABISA_VERSION_2          2u

#define ABISA_SIG_LEN            64u
#define ABISA_KEY_LEN            32u
#define ABISA_LAG_PRESENT        0x8000u
#define ABISA_LAG_MASK           0x7FFFu

/* Version 1. An AD can't exceed 256 octets (one length octet), so B x N <= 43. */
#define ABISA_V1_HASH_LEN          4u
#define ABISA_V1_FRAMES_PER_WINDOW 5u
#define ABISA_V1_MAX_HASHES        43u

/*
 * Version 2. B x N <= 21 keeps the AD within 250 octets, which fits the 252
 * octets of periodic advertising data one HCI command can set.
 */
#define ABISA_V2_HASH_LEN          8u
#define ABISA_V2_FRAMES_PER_WINDOW 10u
#define ABISA_V2_MAX_HASHES        21u
#define ABISA_V2_SALT_LEN          10u
/* At most this many payloads share one timestamp (so 8-bit counters never alias). */
#define ABISA_V2_SAME_TS_MAX       127u

/* Total AD size, including its length octet. */
#define ABISA_V1_AD_SIZE(b, n)                                                              \
	(ABISA_OFF_HASHES + ABISA_V1_HASH_LEN * (size_t)(b) * (size_t)(n) + ABISA_SIG_LEN)
#define ABISA_V2_AD_SIZE(b, n)                                                              \
	(ABISA_OFF_HASHES + ABISA_V2_HASH_LEN * (size_t)(b) * (size_t)(n) + ABISA_SIG_LEN)
/* The signed region runs from the company ID through the last hash. */
#define ABISA_SIGNED_OFF    ABISA_OFF_COMPANY

/* Bounds that hold for both versions, for buffers. */
#define ABISA_MAX_HASHES            ABISA_V1_MAX_HASHES /* hashes in one payload */
#define ABISA_MAX_HASH_LEN          ABISA_V2_HASH_LEN
#define ABISA_MAX_HASH_OCTETS       (ABISA_V1_MAX_HASHES * ABISA_V1_HASH_LEN) /* 172 >= 21 x 8 */
#define ABISA_MAX_FRAMES_PER_WINDOW ABISA_V2_FRAMES_PER_WINDOW
#define ABISA_MAX_AD_SIZE           ABISA_V1_AD_SIZE(1, ABISA_V1_MAX_HASHES) /* 254 >= 250 */

/* Receiver and builder limits; override at compile time if needed. */
#ifndef ABISA_MAX_BIS
#define ABISA_MAX_BIS 2u
#endif
#ifndef ABISA_MAX_SDU
/* Covers every standard BAP LC3 preset (48_6_1 is 155 octets; matches AUD_MAX_SDU). */
#define ABISA_MAX_SDU 160u
#endif

/* A scatter-gather buffer. */
struct abisa_buf {
	const uint8_t *p;
	size_t len;
};

/* True for the payload versions this core builds and verifies. */
static inline int abisa_version_supported(unsigned int version)
{
	return version == ABISA_VERSION_1 || version == ABISA_VERSION_2;
}

/* Octets per hash: 4 in version 1, 8 in version 2. */
static inline unsigned int abisa_hash_len(unsigned int version)
{
	return version == ABISA_VERSION_2 ? ABISA_V2_HASH_LEN : ABISA_V1_HASH_LEN;
}

/* Frames (SDUs) one hash covers: 5 in version 1, 10 in version 2. */
static inline unsigned int abisa_frames_per_window(unsigned int version)
{
	return version == ABISA_VERSION_2 ? ABISA_V2_FRAMES_PER_WINDOW
					  : ABISA_V1_FRAMES_PER_WINDOW;
}

/* The largest B x N: 43 in version 1, 21 in version 2. */
static inline unsigned int abisa_max_hashes(unsigned int version)
{
	return version == ABISA_VERSION_2 ? ABISA_V2_MAX_HASHES : ABISA_V1_MAX_HASHES;
}

/* Total AD size of a B x N payload, including its length octet. */
static inline size_t abisa_ad_size(unsigned int version, unsigned int b, unsigned int n)
{
	return ABISA_OFF_HASHES + (size_t)abisa_hash_len(version) * b * n + ABISA_SIG_LEN;
}

static inline uint16_t abisa_get_le16(const uint8_t *p)
{
	return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t abisa_get_le24(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

static inline uint32_t abisa_get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static inline void abisa_put_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

static inline void abisa_put_le24(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
}

static inline void abisa_put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

#ifdef __cplusplus
}
#endif

#endif /* ABISA_TYPES_H */
