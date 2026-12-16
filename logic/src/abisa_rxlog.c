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

static void fmt_hash4(char out[9], const uint8_t h[ABISA_HASH_LEN])
{
	snprintf(out, 9, "%02x%02x%02x%02x", h[0], h[1], h[2], h[3]);
}

int abisa_rxlog_hashes(char *buf, size_t size, const struct abisa_verifier *v,
		      const struct abisa_event *ev, int start)
{
	int n = ev != NULL ? (int)ev->hashes_per_bis : 0;
	int nh = ev != NULL ? (int)ev->num_bis * n : 0;
	char pa_s[ABISA_RXLOG_HASHES_PER_LINE * 9u];
	char rx_s[ABISA_RXLOG_HASHES_PER_LINE * 9u];
	size_t pa_pos = 0, rx_pos = 0;
	int cnt = 0;

	if (buf == NULL || size == 0 || ev == NULL || ev->type != ABISA_EV_PAYLOAD ||
	    ev->pa_hashes == NULL || n <= 0 || start < 0) {
		if (buf != NULL && size > 0) {
			buf[0] = '\0';
		}
		return 0;
	}
	if (nh > (int)ABISA_MAX_HASHES) {
		nh = (int)ABISA_MAX_HASHES;
	}
	if (start >= nh) {
		buf[0] = '\0';
		return 0;
	}
	for (int idx = start; idx < nh && cnt < (int)ABISA_RXLOG_HASHES_PER_LINE; idx++, cnt++) {
		const uint8_t *ph = &ev->pa_hashes[(size_t)idx * ABISA_HASH_LEN];
		uint8_t rh[ABISA_HASH_LEN];
		char one[9];
		bool have_rx = false;
		int b = idx / n;
		int w = idx % n;

		if (cnt > 0) {
			pa_s[pa_pos++] = ',';
			rx_s[rx_pos++] = ',';
		}
		fmt_hash4(one, ph);
		for (int k = 0; k < 8; k++) {
			pa_s[pa_pos++] = one[k];
		}
		if (ev->results[idx] == ABISA_H_OK) {
			memcpy(rh, ph, ABISA_HASH_LEN);
			have_rx = true;
		} else if (v != NULL && ev->placed && w < (int)ABISA_MAX_HASHES) {
			int64_t slot = ev->start_slot + (int64_t)ABISA_FRAMES_PER_WINDOW * w +
				       (int64_t)ev->win_shift[w];

			have_rx = abisa_verifier_window_hash(v, (uint8_t)b, slot, rh);
		}
		if (have_rx) {
			fmt_hash4(one, rh);
		} else {
			snprintf(one, sizeof(one), "--------");
		}
		for (int k = 0; k < 8; k++) {
			rx_s[rx_pos++] = one[k];
		}
	}
	pa_s[pa_pos] = '\0';
	rx_s[rx_pos] = '\0';
	if (nh > (int)ABISA_RXLOG_HASHES_PER_LINE) {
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
		snprintf(buf, size, "c=%u ts=%lu lag=%04x s0=%s d=%d res=%s ok=%lu tam=%lu cv=%lu",
			 (unsigned int)ev->counter, (unsigned long)ev->timestamp,
			 (unsigned int)ev->lag_field, s0, ev->placed ? (int)ev->shift : 0, res,
			 (unsigned long)c->hashes_ok, (unsigned long)c->hashes_tamper,
			 (unsigned long)c->hashes_cant);
		return "PAY";
	}
	case ABISA_EV_ALERT:
		snprintf(buf, size, "kind=%s c=%u w=%u n=%ld", abisa_alert_str(ev->alert),
			 (unsigned int)ev->counter, (unsigned int)ev->window, (long)ev->frames);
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
		 "alr=%lu slips=%lu gaps=%lu pay=%lu rep=%lu first_ok_ms=%lld",
		 (unsigned long)c->hashes_ok, (unsigned long)c->hashes_tamper,
		 (unsigned long)c->hashes_cant, (unsigned long)c->by_result[ABISA_H_LOSS],
		 (unsigned long)c->by_result[ABISA_H_SLIP], (unsigned long)c->by_result[ABISA_H_GAP],
		 (unsigned long)c->by_result[ABISA_H_NOFRAMES],
		 (unsigned long)c->by_result[ABISA_H_AMBIGUOUS],
		 (unsigned long)c->by_result[ABISA_H_UNRESOLVED],
		 (unsigned long)c->by_result[ABISA_H_UNPLACED], alerts, (unsigned long)c->slips,
		 (unsigned long)c->gaps, (unsigned long)c->payloads, (unsigned long)c->repeats,
		 (long long)(c->first_ok_us < 0 ? -1 : c->first_ok_us / 1000));
}
