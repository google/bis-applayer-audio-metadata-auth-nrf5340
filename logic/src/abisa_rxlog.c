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
#include <stdio.h>
#include <string.h>

#include "abisa/abisa_rxlog.h"

/* A hash as hex digits: 8 for version 1, 16 for version 2; dashes if there is none. */
static size_t put_hash(char *out, const uint8_t *h, unsigned int len)
{
	for (unsigned int k = 0; k < len; k++) {
		if (h != NULL) {
			snprintf(&out[2u * k], 3, "%02x", h[k]);
		} else {
			out[2u * k] = '-';
			out[2u * k + 1u] = '-';
		}
	}
	return 2u * len;
}

int abisa_rxlog_hashes(char *buf, size_t size, const struct abisa_verifier *v,
		      const struct abisa_event *ev, int start)
{
	const bool v2 = ev != NULL && ev->version == ABISA_VERSION_2;
	const unsigned int hl = v2 ? ABISA_V2_HASH_LEN : ABISA_V1_HASH_LEN;
	const int per_line = v2 ? (int)ABISA_RXLOG_V2_HASHES_PER_LINE
				: (int)ABISA_RXLOG_HASHES_PER_LINE;
	int n = ev != NULL ? (int)ev->hashes_per_bis : 0;
	int nh = ev != NULL ? (int)ev->num_bis * n : 0;
	/* 6 hashes of 8 digits or 4 of 16, commas between, and the NUL (+1 spare for snprintf). */
	char pa_s[ABISA_RXLOG_V2_HASHES_PER_LINE * 17u + 2u];
	char rx_s[ABISA_RXLOG_V2_HASHES_PER_LINE * 17u + 2u];
	size_t pa_pos = 0, rx_pos = 0;
	int cnt = 0;

	if (buf == NULL || size == 0 || ev == NULL || ev->type != ABISA_EV_PAYLOAD ||
	    ev->pa_hashes == NULL || n <= 0 || start < 0) {
		if (buf != NULL && size > 0) {
			buf[0] = '\0';
		}
		return 0;
	}
	if (nh > (int)abisa_max_hashes(ev->version)) {
		nh = (int)abisa_max_hashes(ev->version);
	}
	if (start >= nh) {
		buf[0] = '\0';
		return 0;
	}
	for (int idx = start; idx < nh && cnt < per_line; idx++, cnt++) {
		const uint8_t *ph = &ev->pa_hashes[(size_t)idx * hl];
		const uint8_t *rp = NULL;
		uint8_t rh[ABISA_V1_HASH_LEN];
		int b = idx / n;
		int w = idx % n;

		if (cnt > 0) {
			pa_s[pa_pos++] = ',';
			rx_s[rx_pos++] = ',';
		}
		pa_pos += put_hash(&pa_s[pa_pos], ph, hl);
		if (ev->results[idx] == ABISA_H_OK) {
			rp = ph;
		} else if (v2) {
			/* The hash of the frames where the window was looked for, if any. */
			if (ev->rx_hashes != NULL && (ev->rx_mask & ((uint32_t)1 << idx)) != 0u) {
				rp = &ev->rx_hashes[(size_t)idx * hl];
			}
		} else if (v != NULL && ev->placed && w < (int)ABISA_MAX_HASHES) {
			int64_t slot = ev->start_slot + (int64_t)ABISA_V1_FRAMES_PER_WINDOW * w +
				       (int64_t)ev->win_shift[w];

			if (abisa_verifier_window_hash(v, (uint8_t)b, slot, rh)) {
				rp = rh;
			}
		}
		rx_pos += put_hash(&rx_s[rx_pos], rp, hl);
	}
	pa_s[pa_pos] = '\0';
	rx_s[rx_pos] = '\0';
	if (nh > per_line) {
		snprintf(buf, size, "c=%u i=%d pa=%s rx=%s", (unsigned int)ev->counter, start, pa_s,
			 rx_s);
	} else {
		snprintf(buf, size, "c=%u pa=%s rx=%s", (unsigned int)ev->counter, pa_s, rx_s);
	}
	return cnt;
}

void abisa_rxlog_payload_summary(const struct abisa_event *ev, bool *all_ok, bool *any_tamper,
				bool *any_ok)
{
	int nh = ev->num_bis * ev->hashes_per_bis;
	bool all = nh > 0, tam = false, ok = false;

	for (int i = 0; i < nh && i < (int)ABISA_MAX_HASHES; i++) {
		all = all && ev->results[i] == ABISA_H_OK;
		tam = tam || ev->results[i] == ABISA_H_TAMPER;
		ok = ok || ev->results[i] == ABISA_H_OK;
	}
	*all_ok = all;
	*any_tamper = tam;
	*any_ok = ok;
}

const char *abisa_rxlog_event(char *buf, size_t size, const struct abisa_event *ev,
			     const struct abisa_counts *c)
{
	switch (ev->type) {
	case ABISA_EV_PAYLOAD: {
		char res[ABISA_MAX_HASHES + 1];
		int nh = ev->num_bis * ev->hashes_per_bis;
		char s0[24];

		if (nh > (int)ABISA_MAX_HASHES) {
			nh = (int)ABISA_MAX_HASHES;
		}
		for (int i = 0; i < nh; i++) {
			res[i] = abisa_hash_result_char((enum abisa_hash_result)ev->results[i]);
		}
		res[nh] = '\0';
		if (ev->placed) {
			snprintf(s0, sizeof(s0), "%lld", (long long)ev->start_slot);
		} else {
			snprintf(s0, sizeof(s0), "-");
		}
		int len = snprintf(buf, size,
				   "c=%u ts=%lu lag=%04x s0=%s d=%d res=%s ok=%lu tam=%lu cv=%lu",
				   (unsigned int)ev->counter, (unsigned long)ev->timestamp,
				   (unsigned int)ev->lag_field, s0, ev->placed ? (int)ev->shift : 0,
				   res, (unsigned long)c->hashes_ok,
				   (unsigned long)c->hashes_tamper, (unsigned long)c->hashes_cant);

		/* Version 2: its 8-bit counter, and the coverage credit after this payload. */
		if (ev->version == ABISA_VERSION_2 && len > 0 && (size_t)len < size) {
			snprintf(buf + len, size - (size_t)len, " v=2 cr=%u",
				 (unsigned int)ev->credit);
		}
		return "PAY";
	}
	case ABISA_EV_ALERT:
		snprintf(buf, size, "kind=%s c=%u w=%u n=%ld%s", abisa_alert_str(ev->alert),
			 (unsigned int)ev->counter, (unsigned int)ev->window, (long)ev->frames,
			 ev->version == ABISA_VERSION_2 ? " v=2" : "");
		return "ALR";
	case ABISA_EV_INFO:
	default:
		snprintf(buf, size, "kind=%s v=%ld", abisa_info_str(ev->info), (long)ev->value);
		return "INF";
	}
}

void abisa_rxlog_stat(char *buf, size_t size, const struct abisa_counts *c)
{
	unsigned long alerts = 0;

	for (int i = 1; i < ABISA_ALERT_COUNT; i++) {
		alerts += c->alerts[i];
	}
	snprintf(buf, size,
		 "ok=%lu tam=%lu cv=%lu loss=%lu slip=%lu gap=%lu nof=%lu amb=%lu unr=%lu unp=%lu "
		 "alr=%lu slips=%lu gaps=%lu pay=%lu rep=%lu first_ok_ms=%lld cr=%u crmin=%u "
		 "crout=%lu",
		 (unsigned long)c->hashes_ok, (unsigned long)c->hashes_tamper,
		 (unsigned long)c->hashes_cant, (unsigned long)c->by_result[ABISA_H_LOSS],
		 (unsigned long)c->by_result[ABISA_H_SLIP], (unsigned long)c->by_result[ABISA_H_GAP],
		 (unsigned long)c->by_result[ABISA_H_NOFRAMES],
		 (unsigned long)c->by_result[ABISA_H_AMBIGUOUS],
		 (unsigned long)c->by_result[ABISA_H_UNRESOLVED],
		 (unsigned long)c->by_result[ABISA_H_UNPLACED], alerts, (unsigned long)c->slips,
		 (unsigned long)c->gaps, (unsigned long)c->payloads, (unsigned long)c->repeats,
		 (long long)(c->first_ok_us < 0 ? -1 : c->first_ok_us / 1000),
		 (unsigned int)c->credit, (unsigned int)c->credit_min,
		 (unsigned long)c->credit_out);
}
