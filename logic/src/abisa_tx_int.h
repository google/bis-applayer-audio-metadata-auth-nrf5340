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
 * Internal helpers shared by abisa_tx.c and abisa_tx_faults.c (and the host
 * tests). Not part of the engine's API.
 */
#ifndef ABISA_TX_INT_H
#define ABISA_TX_INT_H

#include <errno.h>

#include "abisa/abisa_tx.h"

#ifndef EINVAL
#define EINVAL 22
#endif
#ifndef EBUSY
#define EBUSY 16
#endif
#ifndef EALREADY
#define EALREADY 114
#endif

#if defined(__GNUC__)
#define ABISA_TX_PRINTF(f, a) __attribute__((format(printf, f, a)))
#else
#define ABISA_TX_PRINTF(f, a)
#endif

#define ABISA_TX_MAX_SPACING_MS 10000u
#define ABISA_TX_MAX_DURATION_MS 600000u

/*
 * Apply defaults to a fault request and check its ranges against the payload
 * version being built and its N. Returns 0 or -EINVAL.
 */
int abisa_tx_fault_check(struct abisa_tx_fault_req *r, uint8_t version, uint8_t num_bis,
			 uint8_t hashes_per_bis);

/* The content of a frame that is hashed but never sent (skippay). */
void abisa_tx_synth_sdu(uint32_t ordinal, uint8_t bis, uint8_t *out, uint16_t len);

#endif /* ABISA_TX_INT_H */
