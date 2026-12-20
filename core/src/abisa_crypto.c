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
#include <stdbool.h>

#include "abisa/abisa_crypto.h"

/* Build the version 2 salt: every field little-endian, in transmission order. */
void abisa_v2_salt(uint8_t salt[ABISA_V2_SALT_LEN], uint32_t broadcast_id, uint32_t timestamp,
		  uint8_t counter, uint8_t bis_index, uint8_t window_index)
{
	abisa_put_le24(&salt[0], broadcast_id & 0xFFFFFFu);
	abisa_put_le32(&salt[3], timestamp);
	salt[7] = counter;
	salt[8] = bis_index;
	salt[9] = window_index;
}

/* Hash the salt followed by the window's 10 SDUs; keep the first 8 digest octets. */
int abisa_v2_window_hash(const struct abisa_crypto *c, const uint8_t salt[ABISA_V2_SALT_LEN],
			const struct abisa_buf *frames, uint8_t out[ABISA_V2_HASH_LEN])
{
	struct abisa_buf parts[1u + ABISA_V2_FRAMES_PER_WINDOW];

	if (c == NULL || c->sha256_8 == NULL) {
		return -1;
	}
	parts[0].p = salt;
	parts[0].len = ABISA_V2_SALT_LEN;
	for (unsigned int i = 0; i < ABISA_V2_FRAMES_PER_WINDOW; i++) {
		parts[1u + i] = frames[i];
	}
	return c->sha256_8(c->ctx, parts, 1u + ABISA_V2_FRAMES_PER_WINDOW, out);
}

/* Compute the signed byte count between ABISA_SIGNED_OFF and the trailing 64-octet signature. */
static int signed_span(size_t ad_len, size_t *len)
{
	if (ad_len < ABISA_OFF_HASHES + ABISA_SIG_LEN) {
		return -1;
	}
	*len = ad_len - ABISA_SIG_LEN - ABISA_SIGNED_OFF;
	return 0;
}

/* Sign an encoded ABISA AD in place into its final 64 octets. */
int abisa_sign_ad(const struct abisa_crypto *c, uint8_t *ad, size_t ad_len)
{
	size_t len;

	if (c->ed25519_sign == NULL || signed_span(ad_len, &len) != 0) {
		return -1;
	}
	return c->ed25519_sign(c->ctx, &ad[ABISA_SIGNED_OFF], len, &ad[ad_len - ABISA_SIG_LEN]);
}

/*
 * Verify an ABISA AD against all trusted keys. Returns the matching key index,
 * -1 if every key rejected it, or -2 if no key verified and at least 1 check
 * hit a backend error.
 */
int abisa_verify_ad(const struct abisa_crypto *c, const uint8_t (*keys)[ABISA_KEY_LEN],
		   size_t n_keys, const uint8_t *ad, size_t ad_len)
{
	size_t len;
	bool saw_err = false;

	if (signed_span(ad_len, &len) != 0) {
		return -1;
	}
	for (size_t i = 0; i < n_keys; i++) {
		int r = c->ed25519_verify(c->ctx, keys[i], &ad[ABISA_SIGNED_OFF], len,
					  &ad[ad_len - ABISA_SIG_LEN]);
		if (r == 0) {
			return (int)i;
		}
		if (r < 0) {
			saw_err = true;
		}
	}
	return saw_err ? -2 : -1;
}
