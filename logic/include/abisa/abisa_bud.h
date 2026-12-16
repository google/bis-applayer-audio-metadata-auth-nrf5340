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
 * The earbud's controller (apps/earbud): an LE Audio Broadcast Sink that a
 * Broadcast Assistant drives through BASS, the way the receiver's gate
 * (abisa/abisa_gate.h) drives earbuds. Portable: no Zephyr, no heap, time
 * passed in. The app binds the ops to the BAP Scan Delegator (the BASS
 * server), PAST, periodic advertising (PA) sync and the BAP Broadcast Sink,
 * and feeds their events in. The earbud knows nothing about ABISA: it does
 * what its receive state asks.
 *
 * It follows one receive state at a time, "the source":
 * - PA sync requested: with PAST available and an assistant connected, it
 *   asks for SyncInfo (PA_Sync_State 1) and waits past_ms for PAST; then, or
 *   without PAST, it scans for the train itself for scan_ms. If that fails it
 *   reports Failed (3) and starts over after retry_ms. A train lost while
 *   still requested is acquired again the same way.
 * - BIS sync requested: once the PA is synced, the BASE parsed and a BIGInfo
 *   seen, it syncs to the requested BISes it can decode (abisa_bud_pick()).
 *   BIS sync 0 leaves the BIG at once; another mask rejoins with it. A BIG
 *   sync that fails, hangs for big_ms or is lost while still wanted is tried
 *   again after big_retry_ms.
 * - PA sync no longer requested, or the source removed: it leaves the BIG
 *   and the PA.
 * - A PA sync request for another receive state switches to it: the earbud
 *   leaves the old source and drops its receive state, so that an assistant
 *   can always add one more.
 * The stack reports PA_Sync_State 0 and 2 and the BIS_Sync_State itself (the
 * BAP Broadcast Sink updates the receive state when the BIG syncs or stops).
 */
#ifndef ABISA_BUD_H
#define ABISA_BUD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* BIS_Sync request "no preference" (BASS). */
#define ABISA_BUD_BIS_NO_PREF 0xFFFFFFFFu

/* BASS PA_Sync_State values that the earbud reports itself. */
enum abisa_bud_pa_state {
	ABISA_BUD_PAS_INFO_REQ = 1, /* SyncInfo request: waiting for PAST */
	ABISA_BUD_PAS_FAILED = 3,   /* failed to synchronize to the PA */
	ABISA_BUD_PAS_NO_PAST = 4,  /* no PAST: scanning instead */
};

/* Where the PA acquisition is. */
enum abisa_bud_pa {
	ABISA_BUD_PA_IDLE = 0, /* not requested */
	ABISA_BUD_PA_PAST,     /* waiting for PAST */
	ABISA_BUD_PA_SCAN,     /* scanning and syncing itself */
	ABISA_BUD_PA_SYNCED,
	ABISA_BUD_PA_WAIT,     /* failed; starts over at the deadline */
};

enum abisa_bud_big {
	ABISA_BUD_BIG_IDLE = 0,
	ABISA_BUD_BIG_SYNCING,
	ABISA_BUD_BIG_SYNCED,
};

struct abisa_bud_ops {
	void *ctx;
	/* Accept PAST from the assistant for the source. 0 = waiting. */
	int (*past_wait)(void *ctx);
	/* Scan for the source's PA and sync to it. 0 = started. */
	int (*pa_scan)(void *ctx);
	/* Stop waiting for PAST, scanning, and the PA sync with the sink on it. */
	void (*pa_stop)(void *ctx);
	/* Report the source's PA_Sync_State (enum abisa_bud_pa_state). */
	int (*pa_state)(void *ctx, uint8_t src_id, uint8_t state);
	/* Sync to these BISes of the BIG (bit 0 = BIS 1). 0 = started. */
	int (*big_sync)(void *ctx, uint32_t bis_mask);
	/* Leave the BIG, or abandon the sync in progress. */
	void (*big_stop)(void *ctx);
	/* Remove a receive state that the earbud no longer follows. */
	void (*drop_src)(void *ctx, uint8_t src_id);
	/* One log line without newline: the fields after "E BUD " (docs/log_format.md). */
	void (*log)(void *ctx, const char *line);
};

struct abisa_bud_cfg {
	uint16_t past_ms;      /* 0 selects 3000: wait for PAST, then scan */
	uint16_t scan_ms;      /* 0 selects 10000: scan for the PA, then fail */
	uint16_t retry_ms;     /* 0 selects 2000: after a failed PA sync */
	uint16_t big_retry_ms; /* 0 selects 500: after a failed or lost BIG */
	uint16_t big_ms;       /* 0 selects 5000: a BIG sync that neither syncs nor fails */
	uint8_t max_bis;       /* 0 selects 1: BISes to sync at most */
};

/* Internal state; read it through the functions below. */
struct abisa_bud {
	struct abisa_bud_cfg cfg;
	struct abisa_bud_ops ops;
	/* The source, as its receive state asks. */
	bool have_src;
	uint8_t src_id;
	uint32_t broadcast_id;
	bool pa_req;          /* PA sync requested */
	bool past_avail;      /* the request allowed PAST */
	uint32_t bis_req;     /* OR of the subgroups' BIS_Sync requests */
	uint8_t assistants;   /* connected assistants (PAST can come) */
	/* PA */
	uint8_t pa;           /* enum abisa_bud_pa */
	int64_t pa_deadline_us;
	/* From the PA */
	bool have_base;
	uint32_t base_mask;   /* BIS indexes it can decode */
	uint32_t pref_mask;   /* of those, the ones for its audio location */
	bool syncable;        /* a BIGInfo was seen since the PA synced */
	bool encrypted;
	bool have_code;
	/* BIG */
	uint8_t big;          /* enum abisa_bud_big */
	uint32_t big_mask;
	int64_t big_since_us;
	int64_t big_retry_at_us; /* 0: none */
	bool no_bis_noted;       /* logged that no requested BIS can be decoded */
	bool code_noted;         /* logged that the BIG needs a Broadcast_Code */
	/* Counts */
	uint32_t n_past;
	uint32_t n_scan;
	uint32_t n_pa_synced;
	uint32_t n_pa_lost;
	uint32_t n_pa_fail;
	uint32_t n_big_sync;
	uint32_t n_big_synced;
	uint32_t n_big_stop;
	uint32_t n_big_fail;
};

void abisa_bud_init(struct abisa_bud *b, const struct abisa_bud_cfg *cfg,
		   const struct abisa_bud_ops *ops);

/* An assistant connected (true) or disconnected (false). */
void abisa_bud_assistant(struct abisa_bud *b, bool connected, int64_t now_us);

/*
 * PA sync requested (sync) or no longer requested (!sync) for receive state
 * src_id, which holds broadcast_id. past_avail: the request allows PAST
 * (PA_Sync 1, and both sides support it).
 */
void abisa_bud_pa_request(struct abisa_bud *b, uint8_t src_id, uint32_t broadcast_id, bool sync,
			 bool past_avail, int64_t now_us);

/* BIS sync requested for src_id: the OR of its subgroups (ABISA_BUD_BIS_NO_PREF: any). */
void abisa_bud_bis_request(struct abisa_bud *b, uint8_t src_id, uint32_t bis_req, int64_t now_us);

/* Receive state src_id was removed. */
void abisa_bud_removed(struct abisa_bud *b, uint8_t src_id, int64_t now_us);

/* The source's PA is synced, through PAST or the earbud's own scan. */
void abisa_bud_pa_synced(struct abisa_bud *b, bool via_past, int64_t now_us);

/* The source's PA sync was lost, or its creation failed. */
void abisa_bud_pa_lost(struct abisa_bud *b, int64_t now_us);

/*
 * The BASE: base_mask the BIS indexes the earbud can decode (bit 0 = BIS 1),
 * pref_mask those of them for its audio location.
 */
void abisa_bud_base(struct abisa_bud *b, uint32_t base_mask, uint32_t pref_mask, int64_t now_us);

/* A BIGInfo report. */
void abisa_bud_biginfo(struct abisa_bud *b, bool encrypted, int64_t now_us);

/* A Broadcast_Code arrived for the source. */
void abisa_bud_code(struct abisa_bud *b, int64_t now_us);

/* The BIG sync in progress succeeded: all its BISes stream. */
void abisa_bud_big_synced(struct abisa_bud *b, int64_t now_us);

/* The BIG sync failed, or the BIG was lost (not through big_stop). */
void abisa_bud_big_lost(struct abisa_bud *b, int64_t now_us);

/* Deadlines and retries; call every 100ms or so. */
void abisa_bud_tick(struct abisa_bud *b, int64_t now_us);

/*
 * The BISes to sync for a request: the requested ones it can decode (all it
 * can decode for ABISA_BUD_BIS_NO_PREF), those for its audio location if any
 * of them are, then the lowest max_bis of them. 0: none.
 */
uint32_t abisa_bud_pick(uint32_t bis_req, uint32_t base_mask, uint32_t pref_mask, uint8_t max_bis);

/* The BISes it wants to be synced to now (0: none). */
uint32_t abisa_bud_want(const struct abisa_bud *b);

/* True while the BIG is synced (the earbud plays). */
bool abisa_bud_playing(const struct abisa_bud *b);

/* True while the PA is synced and the assistant asks for no BIS (gated off). */
bool abisa_bud_gated(const struct abisa_bud *b);

const char *abisa_bud_pa_str(uint8_t pa);
const char *abisa_bud_big_str(uint8_t big);

/* One status line (no newline) into buf. */
void abisa_bud_status(const struct abisa_bud *b, char *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_BUD_H */
