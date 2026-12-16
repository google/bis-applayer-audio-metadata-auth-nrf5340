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
 * Earbud reaction model; see abisa_earbud.h.
 */
#include "abisa/abisa_earbud.h"

#include <string.h>

static bool change(struct abisa_earbud *e, enum abisa_earbud_state to, enum abisa_earbud_why why,
		   int64_t at_ms, int64_t req_ms, struct abisa_earbud_event *ev)
{
	enum abisa_earbud_state from = e->state;

	if (from == to) {
		return false;
	}
	e->state = to;
	if (from == ABISA_EAR_LISTENING && to == ABISA_EAR_STOPPING) {
		e->stops++;
	}
	if (to == ABISA_EAR_LISTENING) {
		e->starts++;
	}
	if (ev != NULL) {
		ev->from = from;
		ev->to = to;
		ev->why = why;
		ev->at_ms = at_ms;
		ev->req_ms = req_ms;
	}
	return true;
}

/* Enter JOINING at at_ms, because of something that happened at req_ms. */
static bool start_join(struct abisa_earbud *e, enum abisa_earbud_why why, int64_t at_ms,
		       int64_t req_ms, struct abisa_earbud_event *ev)
{
	e->req_ms = req_ms;
	e->no_biginfo = false;
	if (e->cfg.start_ms >= 0) {
		e->wait_biginfo = false;
		e->deadline_ms = at_ms + e->cfg.start_ms;
	} else {
		e->wait_biginfo = true;
		e->wait_since_ms = at_ms;
		e->deadline_ms = 0;
	}
	return change(e, ABISA_EAR_JOINING, why, at_ms, req_ms, ev);
}

/* A write reaches the earbud at at_ms. */
static bool apply(struct abisa_earbud *e, bool bis_on, int64_t at_ms, int64_t req_ms,
		  struct abisa_earbud_event *ev)
{
	e->want_bis = bis_on;
	if (!e->have_stream) {
		return false;
	}
	if (bis_on) {
		if (e->state == ABISA_EAR_PA_ONLY || e->state == ABISA_EAR_STOPPING) {
			/*
			 * From STOPPING the earbud has already left the BIG; it
			 * rejoins at once, and its buffer is dropped.
			 */
			return start_join(e, ABISA_EAR_WHY_BIS_ON, at_ms, req_ms, ev);
		}
		return false;
	}
	switch (e->state) {
	case ABISA_EAR_LISTENING: {
		int64_t drain = e->cfg.stop_ms >= 0 ? e->cfg.stop_ms : (int64_t)e->cfg.pd_ms;

		e->req_ms = req_ms;
		if (drain <= 0) {
			return change(e, ABISA_EAR_PA_ONLY, ABISA_EAR_WHY_BIS_OFF, at_ms, req_ms, ev);
		}
		e->deadline_ms = at_ms + drain;
		return change(e, ABISA_EAR_STOPPING, ABISA_EAR_WHY_BIS_OFF, at_ms, req_ms, ev);
	}
	case ABISA_EAR_JOINING:
		e->wait_biginfo = false;
		return change(e, ABISA_EAR_PA_ONLY, ABISA_EAR_WHY_BIS_OFF, at_ms, req_ms, ev);
	default:
		return false;
	}
}

void abisa_earbud_init(struct abisa_earbud *e, const struct abisa_earbud_cfg *cfg)
{
	memset(e, 0, sizeof(*e));
	e->cfg = *cfg;
	e->state = ABISA_EAR_NO_STREAM;
	e->want_bis = true; /* reactive by design: authenticated until told otherwise */
}

void abisa_earbud_set_cfg(struct abisa_earbud *e, const struct abisa_earbud_cfg *cfg)
{
	e->cfg = *cfg;
}

bool abisa_earbud_write(struct abisa_earbud *e, bool bis_on, bool local, int64_t now_ms,
		       struct abisa_earbud_event *ev)
{
	if (!local) {
		return apply(e, bis_on, now_ms, now_ms, ev);
	}
	if (e->flight.valid) {
		/* One write in flight: the newest desired state follows it. */
		e->latched = (struct abisa_earbud_write){true, bis_on, now_ms, 0};
		return false;
	}
	if (e->cfg.link_ms == 0) {
		return apply(e, bis_on, now_ms, now_ms, ev);
	}
	e->flight = (struct abisa_earbud_write){true, bis_on, now_ms,
					       now_ms + (int64_t)e->cfg.link_ms};
	return false;
}

bool abisa_earbud_stream(struct abisa_earbud *e, bool have, int64_t now_ms,
			struct abisa_earbud_event *ev)
{
	if (have == e->have_stream) {
		return false;
	}
	e->have_stream = have;
	if (!have) {
		e->wait_biginfo = false;
		return change(e, ABISA_EAR_NO_STREAM, ABISA_EAR_WHY_STREAM_LOST, now_ms, now_ms, ev);
	}
	if (e->want_bis) {
		return start_join(e, ABISA_EAR_WHY_STREAM_BACK, now_ms, now_ms, ev);
	}
	return change(e, ABISA_EAR_PA_ONLY, ABISA_EAR_WHY_STREAM_BACK, now_ms, now_ms, ev);
}

void abisa_earbud_biginfo(struct abisa_earbud *e, int64_t at_ms)
{
	if (e->state != ABISA_EAR_JOINING || !e->wait_biginfo || at_ms < e->wait_since_ms) {
		return;
	}
	e->wait_biginfo = false;
	e->deadline_ms = at_ms + (int64_t)e->cfg.join_ms + (int64_t)e->cfg.pd_ms;
}

bool abisa_earbud_poll(struct abisa_earbud *e, int64_t now_ms, struct abisa_earbud_event *ev)
{
	if (e->flight.valid && now_ms >= e->flight.at_ms) {
		struct abisa_earbud_write w = e->flight;

		e->flight.valid = false;
		if (e->latched.valid) {
			/*
			 * The assistant sends the next one when this one completes,
			 * and not before it decided to.
			 */
			int64_t sent = w.at_ms > e->latched.req_ms ? w.at_ms : e->latched.req_ms;

			e->flight = e->latched;
			e->flight.at_ms = sent + (int64_t)e->cfg.link_ms;
			e->latched.valid = false;
		}
		if (apply(e, w.bis_on, w.at_ms, w.req_ms, ev)) {
			return true;
		}
	}
	if (e->state == ABISA_EAR_STOPPING && now_ms >= e->deadline_ms) {
		return change(e, ABISA_EAR_PA_ONLY, ABISA_EAR_WHY_DRAINED, e->deadline_ms, e->req_ms,
			      ev);
	}
	if (e->state != ABISA_EAR_JOINING) {
		return false;
	}
	if (e->wait_biginfo) {
		if (now_ms - e->wait_since_ms < (int64_t)e->cfg.biginfo_timeout_ms) {
			return false;
		}
		/* No BIGInfo report: join as if one had come at the timeout. */
		e->wait_biginfo = false;
		e->no_biginfo = true;
		e->deadline_ms = e->wait_since_ms + (int64_t)e->cfg.biginfo_timeout_ms +
				 (int64_t)e->cfg.join_ms + (int64_t)e->cfg.pd_ms;
	}
	if (now_ms >= e->deadline_ms) {
		return change(e, ABISA_EAR_LISTENING,
			      e->no_biginfo ? ABISA_EAR_WHY_JOINED_NO_BIGINFO : ABISA_EAR_WHY_JOINED,
			      e->deadline_ms, e->req_ms, ev);
	}
	return false;
}

bool abisa_earbud_playing(const struct abisa_earbud *e)
{
	return e->state == ABISA_EAR_LISTENING || e->state == ABISA_EAR_STOPPING;
}

bool abisa_earbud_bis_synced(const struct abisa_earbud *e)
{
	return e->state == ABISA_EAR_LISTENING;
}

const char *abisa_earbud_state_str(enum abisa_earbud_state s)
{
	switch (s) {
	case ABISA_EAR_NO_STREAM:
		return "no_stream";
	case ABISA_EAR_PA_ONLY:
		return "pa_only";
	case ABISA_EAR_JOINING:
		return "joining";
	case ABISA_EAR_LISTENING:
		return "listening";
	case ABISA_EAR_STOPPING:
		return "stopping";
	}
	return "?";
}

const char *abisa_earbud_why_str(enum abisa_earbud_why w)
{
	switch (w) {
	case ABISA_EAR_WHY_BIS_OFF:
		return "bis_off";
	case ABISA_EAR_WHY_BIS_ON:
		return "bis_on";
	case ABISA_EAR_WHY_STREAM_LOST:
		return "stream_lost";
	case ABISA_EAR_WHY_STREAM_BACK:
		return "stream_back";
	case ABISA_EAR_WHY_DRAINED:
		return "drained";
	case ABISA_EAR_WHY_JOINED:
		return "joined";
	case ABISA_EAR_WHY_JOINED_NO_BIGINFO:
		return "joined_no_biginfo";
	}
	return "?";
}
