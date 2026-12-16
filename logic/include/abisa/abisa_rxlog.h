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
 * Receiver log lines (docs/log_format.md) for verifier events, shared by the
 * receiver firmware and the host simulator so that both write the same
 * format. Portable C99.
 */
#ifndef ABISA_RXLOG_H
#define ABISA_RXLOG_H

#include <stddef.h>

#include "abisa/abisa_verifier.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ABISA_RXLOG_MAX 168u
#define ABISA_RXLOG_HASHES_PER_LINE 6u

/*
 * Format one verifier event: returns its tag ("PAY", "ALR" or "INF") and
 * writes the fields that follow the tag into buf (no uptime, side or tag,
 * no newline). c gives the running totals for PAY lines.
 */
const char *abisa_rxlog_event(char *buf, size_t size, const struct abisa_event *ev,
			     const struct abisa_counts *c);

/*
 * Format up to ABISA_RXLOG_HASHES_PER_LINE PA and received-frame hashes starting
 * at index start (0-based, AD order) for a ABISA_EV_PAYLOAD event (the fields
 * after "A PAYH "). Returns the number of hashes formatted (0 when start is at
 * or past B x N, or ev->pa_hashes is NULL). Windows whose received frames were
 * not hashed format as "--------".
 */
int abisa_rxlog_hashes(char *buf, size_t size, const struct abisa_verifier *v,
		      const struct abisa_event *ev, int start);

/* The fields of a STAT line (after "A STAT "). */
void abisa_rxlog_stat(char *buf, size_t size, const struct abisa_counts *c);

/* Summary of one payload event: every hash verified, any hash tampered, any verified. */
void abisa_rxlog_payload_summary(const struct abisa_event *ev, bool *all_ok, bool *any_tamper,
				bool *any_ok);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_RXLOG_H */
