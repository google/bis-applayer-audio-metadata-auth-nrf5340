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
 * A model of how an LE Audio earbud reacts when its Broadcast Assistant turns
 * BIS sync off or on through BASS (Modify Source): when its audio stops and
 * when it comes back. The receiver's USB audio plays the stream twice, one
 * channel through this model ("as a gated earbud would play it") and one
 * straight.
 *
 * Timing:
 * - A write made locally (the receiver's own gate) reaches the earbud link_ms
 *   later. One write is in flight at a time; a newer desired state waits for
 *   it and follows link_ms after it, as the gate sends them.
 * - BIS sync off: the earbud stops receiving at once, and the audio already in
 *   its buffer still plays for stop_ms, or for the presentation delay
 *   (ABISA_EAR_DRAIN).
 * - BIS sync on: the earbud waits for the next BIGInfo report in the periodic
 *   advertising, syncs to the BIG in join_ms, and plays its first frame a
 *   presentation delay later (ABISA_EAR_LIVE); or it plays after a fixed
 *   start_ms. With no BIGInfo report within biginfo_timeout_ms it joins as if
 *   one had come then.
 * - While the receiver itself has no BIG, neither does the earbud.
 *
 * Portable C99, no allocation; the caller supplies the time in ms.
 */
#ifndef ABISA_EARBUD_H
#define ABISA_EARBUD_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum abisa_earbud_state {
	ABISA_EAR_NO_STREAM = 0, /* no BIG to listen to: silent */
	ABISA_EAR_PA_ONLY,       /* BIS sync off: silent */
	ABISA_EAR_JOINING,       /* BIS sync on, joining the BIG: silent */
	ABISA_EAR_LISTENING,     /* playing */
	ABISA_EAR_STOPPING,      /* BIS sync off, its buffer still playing */
};

enum abisa_earbud_why {
	ABISA_EAR_WHY_BIS_OFF = 0,
	ABISA_EAR_WHY_BIS_ON,
	ABISA_EAR_WHY_STREAM_LOST,
	ABISA_EAR_WHY_STREAM_BACK,
	ABISA_EAR_WHY_DRAINED,
	ABISA_EAR_WHY_JOINED,
	ABISA_EAR_WHY_JOINED_NO_BIGINFO,
};

#define ABISA_EAR_DRAIN (-1) /* stop_ms: the presentation delay */
#define ABISA_EAR_LIVE  (-1) /* start_ms: next BIGInfo + join_ms + pd_ms */

struct abisa_earbud_cfg {
	uint32_t link_ms;            /* local write to the earbud */
	int32_t stop_ms;             /* or ABISA_EAR_DRAIN */
	int32_t start_ms;            /* or ABISA_EAR_LIVE */
	uint32_t join_ms;            /* BIG sync after a BIGInfo report */
	uint32_t pd_ms;              /* presentation delay */
	uint32_t biginfo_timeout_ms; /* a live join without a BIGInfo report */
};

struct abisa_earbud_event {
	enum abisa_earbud_state from;
	enum abisa_earbud_state to;
	enum abisa_earbud_why why;
	int64_t at_ms;  /* when the state changed */
	int64_t req_ms; /* when the write or stream change behind it happened */
};

struct abisa_earbud_write {
	bool valid;
	bool bis_on;
	int64_t req_ms; /* when the assistant decided */
	int64_t at_ms;  /* when it reaches the earbud (in flight only) */
};

struct abisa_earbud {
	struct abisa_earbud_cfg cfg;
	enum abisa_earbud_state state;
	bool want_bis;    /* the BIS sync the earbud was last told */
	bool have_stream; /* the receiver has the BIG */
	struct abisa_earbud_write flight;  /* local write on its way */
	struct abisa_earbud_write latched; /* the next one, sent when it lands */
	bool wait_biginfo;
	bool no_biginfo; /* the join in progress gave up waiting for a BIGInfo */
	int64_t wait_since_ms;
	int64_t deadline_ms;
	int64_t req_ms; /* the cause of the transition in progress */
	uint32_t stops;  /* LISTENING -> STOPPING */
	uint32_t starts; /* JOINING -> LISTENING */
};

void abisa_earbud_init(struct abisa_earbud *e, const struct abisa_earbud_cfg *cfg);

/* New timing; takes effect from the next transition. */
void abisa_earbud_set_cfg(struct abisa_earbud *e, const struct abisa_earbud_cfg *cfg);

/*
 * The assistant writes BIS sync on or off: locally (through cfg.link_ms), or
 * over the air (it has just arrived). Returns true and fills *ev (may be NULL)
 * when the state changed now.
 */
bool abisa_earbud_write(struct abisa_earbud *e, bool bis_on, bool local, int64_t now_ms,
		       struct abisa_earbud_event *ev);

/* The receiver got (true) or lost (false) the BIG. */
bool abisa_earbud_stream(struct abisa_earbud *e, bool have, int64_t now_ms,
			struct abisa_earbud_event *ev);

/* A BIGInfo report arrived at at_ms. It never changes the state by itself. */
void abisa_earbud_biginfo(struct abisa_earbud *e, int64_t at_ms);

/*
 * Advance to now_ms: deliver a local write that has arrived, end a drain or a
 * join. At most one change per call; call again while it returns true.
 */
bool abisa_earbud_poll(struct abisa_earbud *e, int64_t now_ms, struct abisa_earbud_event *ev);

/* True while the earbud plays audio: listening, or draining after BIS sync off. */
bool abisa_earbud_playing(const struct abisa_earbud *e);

/* The BIS sync state the earbud would report in its BASS receive state. */
bool abisa_earbud_bis_synced(const struct abisa_earbud *e);

const char *abisa_earbud_state_str(enum abisa_earbud_state s);
const char *abisa_earbud_why_str(enum abisa_earbud_why w);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_EARBUD_H */
