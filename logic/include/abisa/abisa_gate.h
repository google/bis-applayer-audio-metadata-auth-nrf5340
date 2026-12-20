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
 * BASS Broadcast Assistant earbud gate, ABISA's deauthenticate model. Portable:
 * no Zephyr, no heap, time passed in. The assistant app binds the ops to the BAP
 * Broadcast Assistant (BASS client) and feeds verifier events, BASS receive
 * states and operation completions in.
 *
 * Reactive by design: the buds start authenticated (BIS sync on). Any tamper
 * alert deauthenticates them (Modify Source: PA sync on, BIS sync 0). They
 * re-authenticate after `reauth_payloads` consecutive fully verified
 * payloads; any payload that isn't fully verified resets the streak.
 * "Can't verify" never deauthenticates by itself. With version 2 payloads
 * the verifier's coverage credit bounds it: when 1 s of audio has played
 * without a verified hash (credit 0), the buds are deauthenticated too.
 */
#ifndef ABISA_GATE_H
#define ABISA_GATE_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ABISA_GATE_MAX_BUDS 2

enum abisa_gate_op {
	ABISA_GATE_OP_NONE = 0,
	ABISA_GATE_OP_ADD,     /* Add Source */
	ABISA_GATE_OP_MOD,     /* Modify Source */
	ABISA_GATE_OP_PAST,    /* PA sync transfer */
};

/* BASS PA_Sync_State values (BASS spec), as reported in a receive state. */
enum abisa_gate_pa_state {
	ABISA_GATE_PA_NOT_SYNCED = 0,
	ABISA_GATE_PA_INFO_REQ = 1,
	ABISA_GATE_PA_SYNCED = 2,
	ABISA_GATE_PA_FAILED = 3,
	ABISA_GATE_PA_NO_PAST = 4,
};

struct abisa_gate_ops {
	void *ctx;
	/* Add our broadcast to a bud with PA sync on and BIS sync = bis_mask. 0 = started. */
	int (*add_src)(void *ctx, uint8_t bud, uint32_t bis_mask);
	/* Modify our source on a bud: PA sync on, BIS sync = bis_mask (0 = off). */
	int (*mod_src)(void *ctx, uint8_t bud, uint8_t src_id, uint32_t bis_mask);
	/* Transfer our PA sync to a bud for source src_id (PAST). */
	int (*past)(void *ctx, uint8_t bud, uint8_t src_id);
	/* One log line without newline: the fields after "A GATE " (docs/log_format.md). */
	void (*log)(void *ctx, const char *line);
};

struct abisa_gate_cfg {
	uint8_t reauth_payloads;  /* 0 selects 3 */
	uint16_t op_timeout_ms;   /* 0 selects 3000: an operation without completion */
	uint16_t retry_ms;        /* 0 selects 1000: retry after an error */
	uint8_t max_contest;      /* 0 selects 3: re-assert when another client undoes us */
};

/* Internal state per bud; don't use the fields. */
struct abisa_gate_bud {
	bool linked;          /* connected, bonded, BASS discovered */
	bool have_src;        /* a receive state for our broadcast exists */
	uint8_t src_id;
	uint8_t pa_state;
	uint32_t bis_reported;   /* BIS sync state from the last receive state */
	uint8_t inflight;        /* enum abisa_gate_op */
	int64_t inflight_since_us;
	uint32_t inflight_mask;
	uint32_t prev_mask;      /* inflight_mask before the current MOD (restored on fail) */
	uint32_t inflight_bid;   /* broadcast_id when the inflight op was issued */
	int64_t retry_at_us;     /* 0: none */
	uint8_t contest;         /* re-assertions after another client changed BIS sync */
	bool past_sent;
};

struct abisa_gate {
	struct abisa_gate_cfg cfg;
	struct abisa_gate_ops ops;
	bool enabled;
	bool have_source;        /* we're synced to an ABISA broadcast */
	uint32_t broadcast_id;
	uint32_t bis_mask;       /* BISes to enable on the buds when authenticated */
	bool authenticated;      /* desired state */
	bool credit_out;         /* the version 2 coverage credit is at 0 */
	uint8_t streak;          /* consecutive fully verified payloads while deauthenticated */
	struct abisa_gate_bud bud[ABISA_GATE_MAX_BUDS];
	uint32_t deauths;
	uint32_t reauths;
};

void abisa_gate_init(struct abisa_gate *g, const struct abisa_gate_cfg *cfg,
		    const struct abisa_gate_ops *ops);

/* Turn gating on or off. Off: no operations are issued (state is still tracked). */
void abisa_gate_enable(struct abisa_gate *g, bool on, int64_t now_us);

/*
 * The receiver synced to (have = true) or lost (have = false) the ABISA
 * broadcast. bis_mask is the BIS sync bitfield to request (bit 0 = BIS 1).
 * A new source starts authenticated.
 */
void abisa_gate_source(struct abisa_gate *g, bool have, uint32_t broadcast_id, uint32_t bis_mask,
		      int64_t now_us);

/*
 * A verifier result for one payload: fully_verified when every hash is OK,
 * tampered when any hash is a tamper verdict.
 */
void abisa_gate_payload(struct abisa_gate *g, bool fully_verified, bool tampered, int64_t now_us);

/* A tamper alert of any kind (frame-level or payload-level). */
void abisa_gate_alert(struct abisa_gate *g, int64_t now_us);

/*
 * The verifier's version 2 coverage credit (abisa_verifier_credit()), 0..10:
 * call it when the credit changes (ABISA_INFO_CREDIT) and before
 * abisa_gate_payload() for a version 2 payload. At 0 the buds are
 * deauthenticated ("why=credit"), and they stay so while it is 0.
 */
void abisa_gate_credit(struct abisa_gate *g, uint8_t credit, int64_t now_us);

/* A bud is linked (connected, secure, BASS discovered) or gone. */
void abisa_gate_bud_link(struct abisa_gate *g, uint8_t bud, bool linked, int64_t now_us);

/*
 * A BASS receive state from a bud. broadcast_id identifies the source; bis_sync is
 * the OR of the BIS_Sync_State of its subgroups.
 */
void abisa_gate_recv_state(struct abisa_gate *g, uint8_t bud, uint8_t src_id, uint32_t broadcast_id,
			  uint8_t pa_state, uint32_t bis_sync, int64_t now_us);

/* A receive state was removed (Remove Source by anyone). */
void abisa_gate_recv_state_removed(struct abisa_gate *g, uint8_t bud, uint8_t src_id,
				  int64_t now_us);

/* Completion of the operation in flight on a bud (err 0 = success). */
void abisa_gate_op_done(struct abisa_gate *g, uint8_t bud, enum abisa_gate_op op, int err,
		       int64_t now_us);

/* Timeouts and retries; call every 100ms or so. */
void abisa_gate_tick(struct abisa_gate *g, int64_t now_us);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_GATE_H */
