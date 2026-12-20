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
 * BASS Broadcast Assistant earbud gate (abisa/abisa_gate.h).
 *
 * The gate keeps one desired state (authenticated or not) and, per bud, drives
 * the bud's BASS receive state for our broadcast towards it, one operation in
 * flight at a time. Every event ends in reconcile(), which issues at most one
 * operation for a bud that is idle, linked and not waiting to retry:
 *   1. no receive state for our broadcast yet: Add Source with the desired mask;
 *   2. our last request differs from the desired mask: Modify Source;
 *   3. deauthenticated, yet the bud reports BIS sync on: contention, Modify
 *      Source with BIS sync 0 again, at most max_contest times per episode;
 *   4. the bud asks for SyncInfo: PAST, once per request.
 * Because only the latest desired state is compared when an operation ends,
 * rapid changes while one is in flight coalesce into the final state.
 *
 * Per-bud bookkeeping (struct abisa_gate_bud):
 * - inflight_mask: the BIS sync of the operation in flight; once it is done,
 *   the BIS sync the bud accepted from us. After an adoption it is what the
 *   bud reported (its own state is the baseline); after a failed Modify
 *   Source it is the state the bud is presumed to have kept.
 * - inflight_since_us: start of the operation in flight, for op_timeout_ms.
 *   While idle, when our last request was accepted (0: none). Without a
 *   receive state, that bounds the wait for the one our Add Source creates;
 *   with one, it is the settle window in which a receive state that still
 *   shows BIS sync on is just late, not contention.
 * - contest: re-assertions in this deauthentication episode; max_contest + 1
 *   once the gate has yielded.
 *
 * Receive states are matched to our broadcast by Broadcast ID, so they count
 * only once abisa_gate_source() has named it (they may arrive before the bud
 * is linked: BASS discovery reads them). A second receive state with our
 * Broadcast ID on the same bud is ignored; the gate tracks the first.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "abisa/abisa_gate.h"

/* BIS_Sync_State value: failed to synchronize to the BIG (BASS). */
#define BIS_SYNC_FAILED 0xFFFFFFFFu
/* Broadcast IDs are 24-bit, so this marks "no broadcast known yet". */
#define NO_BROADCAST 0xFFFFFFFFu
#define BROADCAST_ID_MASK 0x00FFFFFFu

#if defined(__GNUC__)
#define PRINTF_LIKE(f, a) __attribute__((format(printf, f, a)))
#else
#define PRINTF_LIKE(f, a)
#endif

static int64_t ms_to_us(uint16_t ms)
{
	return (int64_t)ms * 1000;
}

/* A time stamp for fields where 0 means "none". */
static int64_t stamp(int64_t now_us)
{
	return now_us != 0 ? now_us : 1;
}

/* A bud plays some BIS of the broadcast. */
static bool bis_synced(uint32_t bis)
{
	return bis != 0 && bis != BIS_SYNC_FAILED;
}

static uint32_t desired_mask(const struct abisa_gate *g)
{
	return g->authenticated ? g->bis_mask : 0;
}

static const char *op_name(uint8_t op)
{
	switch (op) {
	case ABISA_GATE_OP_ADD:
		return "add";
	case ABISA_GATE_OP_MOD:
		return "mod";
	case ABISA_GATE_OP_PAST:
		return "past";
	default:
		return "none";
	}
}

PRINTF_LIKE(2, 3)
static void log_gate(struct abisa_gate *g, const char *fmt, ...)
{
	char line[160];
	va_list ap;

	if (g->ops.log == NULL) {
		return;
	}
	va_start(ap, fmt);
	vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	g->ops.log(g->ops.ctx, line);
}

/* "act=<act> bud=<i> src=<id or -> <fields>" */
PRINTF_LIKE(4, 5)
static void log_bud(struct abisa_gate *g, uint8_t i, const char *act, const char *fmt, ...)
{
	const struct abisa_gate_bud *b = &g->bud[i];
	char line[160];
	char src[8] = "-";
	va_list ap;
	int n;

	if (g->ops.log == NULL) {
		return;
	}
	if (b->have_src) {
		snprintf(src, sizeof(src), "%u", (unsigned int)b->src_id);
	}
	n = snprintf(line, sizeof(line), "act=%s bud=%u src=%s ", act, (unsigned int)i, src);
	if (n > 0 && (size_t)n < sizeof(line)) {
		va_start(ap, fmt);
		vsnprintf(&line[n], sizeof(line) - (size_t)n, fmt, ap);
		va_end(ap);
	}
	g->ops.log(g->ops.ctx, line);
}

static void forget_src(struct abisa_gate_bud *b)
{
	b->have_src = false;
	b->src_id = 0;
	b->pa_state = ABISA_GATE_PA_NOT_SYNCED;
	b->bis_reported = 0;
	b->past_sent = false;
	if (b->inflight == ABISA_GATE_OP_NONE) {
		b->inflight_since_us = 0;
	}
}

/* The operation in flight (or the Add Source awaiting its receive state) failed. */
static void fail(struct abisa_gate *g, uint8_t i, uint8_t op, int err, int64_t now_us)
{
	struct abisa_gate_bud *b = &g->bud[i];

	b->inflight = ABISA_GATE_OP_NONE;
	b->inflight_since_us = 0;
	b->retry_at_us = stamp(now_us + ms_to_us(g->cfg.retry_ms));
	switch (op) {
	case ABISA_GATE_OP_PAST:
		b->past_sent = false;
		break;
	case ABISA_GATE_OP_MOD:
		/* Restore the mask held before this failed Modify Source. */
		b->inflight_mask = b->prev_mask;
		break;
	default:
		/* A receive state for our broadcast came anyway: not ours, adopt it. */
		if (b->have_src) {
			b->inflight_mask = bis_synced(b->bis_reported) ? b->bis_reported : 0;
		}
		break;
	}
	log_bud(g, i, "retry", "op=%s err=%d in=%u", op_name(op), err,
		(unsigned int)g->cfg.retry_ms);
}

static void succeed(struct abisa_gate *g, uint8_t i, int64_t now_us)
{
	struct abisa_gate_bud *b = &g->bud[i];
	uint8_t op = b->inflight;

	b->inflight = ABISA_GATE_OP_NONE;
	if (!b->have_src && (op != ABISA_GATE_OP_ADD || b->inflight_bid != g->broadcast_id)) {
		/* Our source went away or switched broadcasts while this was in flight. */
		b->inflight_since_us = 0;
		return;
	}
	b->inflight_since_us = stamp(now_us);
}

/* Start an operation; act names its log line (NULL: already logged). */
static void issue(struct abisa_gate *g, uint8_t i, uint8_t op, uint32_t mask, const char *act,
		  int64_t now_us)
{
	struct abisa_gate_bud *b = &g->bud[i];
	int rc;

	if (act != NULL) {
		if (op == ABISA_GATE_OP_PAST) {
			log_bud(g, i, act, "pa=%u", (unsigned int)b->pa_state);
		} else {
			log_bud(g, i, act, "bis=%lx", (unsigned long)mask);
		}
	}
	/* State first: the binding may complete the operation from inside the call. */
	b->inflight = op;
	b->inflight_since_us = now_us;
	b->inflight_bid = g->broadcast_id;
	if (op == ABISA_GATE_OP_PAST) {
		b->past_sent = true;
	} else {
		b->prev_mask = b->inflight_mask;
		b->inflight_mask = mask;
	}
	switch (op) {
	case ABISA_GATE_OP_ADD:
		rc = g->ops.add_src != NULL ? g->ops.add_src(g->ops.ctx, i, mask) : -ENOSYS;
		break;
	case ABISA_GATE_OP_MOD:
		rc = g->ops.mod_src != NULL ? g->ops.mod_src(g->ops.ctx, i, b->src_id, mask)
					    : -ENOSYS;
		break;
	default:
		rc = g->ops.past != NULL ? g->ops.past(g->ops.ctx, i, b->src_id) : -ENOSYS;
		break;
	}
	if (rc != 0 && b->inflight == op) {
		fail(g, i, op, rc, now_us);
	}
}

static void reconcile(struct abisa_gate *g, uint8_t i, int64_t now_us, bool rearmed)
{
	struct abisa_gate_bud *b = &g->bud[i];
	uint32_t want = desired_mask(g);
	int64_t timeout_us = ms_to_us(g->cfg.op_timeout_ms);

	if (!g->enabled || !b->linked || b->inflight != ABISA_GATE_OP_NONE) {
		return;
	}
	if (b->retry_at_us != 0) {
		if (now_us < b->retry_at_us) {
			return;
		}
		b->retry_at_us = 0;
	}

	if (!b->have_src) {
		if (!g->have_source) {
			return; /* nothing to add without our PA sync */
		}
		if (b->inflight_since_us != 0) {
			/* Our Add Source was accepted; wait for its receive state. */
			if (now_us - b->inflight_since_us < timeout_us) {
				return;
			}
			fail(g, i, ABISA_GATE_OP_ADD, -ETIMEDOUT, now_us);
			return;
		}
		issue(g, i, ABISA_GATE_OP_ADD, want, "add", now_us);
		return;
	}

	if (b->inflight_mask != want) {
		issue(g, i, ABISA_GATE_OP_MOD, want, want == 0 ? "deauth" : "reauth", now_us);
		return;
	}

	/*
	 * Deauthenticated and the bud accepted BIS sync 0, yet it reports BIS sync
	 * on: someone else turned it back on. Count it when the bud had reported
	 * it off before (rearmed), or once the settle window is over.
	 */
	if (want == 0 && bis_synced(b->bis_reported) &&
	    (rearmed || b->inflight_since_us == 0 || now_us - b->inflight_since_us >= timeout_us)) {
		if (b->contest < g->cfg.max_contest) {
			b->contest++;
			log_bud(g, i, "contested", "bis=%lx n=%u", (unsigned long)b->bis_reported,
				(unsigned int)b->contest);
			issue(g, i, ABISA_GATE_OP_MOD, 0, NULL, now_us);
			return;
		}
		if (b->contest == g->cfg.max_contest) {
			b->contest++;
			log_bud(g, i, "yield", "bis=%lx n=%u", (unsigned long)b->bis_reported,
				(unsigned int)g->cfg.max_contest);
		}
	}

	if (b->pa_state == ABISA_GATE_PA_INFO_REQ && !b->past_sent && g->have_source) {
		issue(g, i, ABISA_GATE_OP_PAST, 0, "past", now_us);
	}
}

static void reconcile_all(struct abisa_gate *g, int64_t now_us)
{
	for (uint8_t i = 0; i < ABISA_GATE_MAX_BUDS; i++) {
		reconcile(g, i, now_us, false);
	}
}

static void deauthenticate(struct abisa_gate *g, const char *why, int64_t now_us)
{
	g->streak = 0;
	if (g->authenticated) {
		g->authenticated = false;
		g->deauths++;
		for (uint8_t i = 0; i < ABISA_GATE_MAX_BUDS; i++) {
			g->bud[i].contest = 0;
		}
		log_gate(g, "act=deauth bud=- why=%s n=%lu en=%u", why, (unsigned long)g->deauths,
			 g->enabled ? 1u : 0u);
	}
	reconcile_all(g, now_us);
}

void abisa_gate_init(struct abisa_gate *g, const struct abisa_gate_cfg *cfg,
		    const struct abisa_gate_ops *ops)
{
	memset(g, 0, sizeof(*g));
	if (cfg != NULL) {
		g->cfg = *cfg;
	}
	if (g->cfg.reauth_payloads == 0) {
		g->cfg.reauth_payloads = 3;
	}
	if (g->cfg.op_timeout_ms == 0) {
		g->cfg.op_timeout_ms = 3000;
	}
	if (g->cfg.retry_ms == 0) {
		g->cfg.retry_ms = 1000;
	}
	if (g->cfg.max_contest == 0) {
		g->cfg.max_contest = 3;
	}
	if (g->cfg.max_contest == UINT8_MAX) {
		g->cfg.max_contest = UINT8_MAX - 1; /* contest needs one value past it */
	}
	if (ops != NULL) {
		g->ops = *ops;
	}
	g->enabled = true;
	g->authenticated = true;
	g->broadcast_id = NO_BROADCAST;
}

void abisa_gate_enable(struct abisa_gate *g, bool on, int64_t now_us)
{
	if (g->enabled != on) {
		g->enabled = on;
		log_gate(g, "act=%s bud=- auth=%u", on ? "enable" : "disable",
			 g->authenticated ? 1u : 0u);
	}
	if (on) {
		reconcile_all(g, now_us);
	}
}

void abisa_gate_source(struct abisa_gate *g, bool have, uint32_t broadcast_id, uint32_t bis_mask,
		      int64_t now_us)
{
	if (!have) {
		/* Payloads stop: the streak can't stay consecutive. The desired state stays. */
		g->have_source = false;
		g->streak = 0;
		return;
	}
	broadcast_id &= BROADCAST_ID_MASK;
	if (broadcast_id != g->broadcast_id) {
		/* A new broadcast starts authenticated; the same one regained doesn't. */
		bool was_deauth = !g->authenticated;

		g->broadcast_id = broadcast_id;
		g->authenticated = true;
		g->credit_out = false;
		g->streak = 0;
		for (uint8_t i = 0; i < ABISA_GATE_MAX_BUDS; i++) {
			forget_src(&g->bud[i]);
			g->bud[i].contest = 0;
		}
		if (was_deauth) {
			log_gate(g, "act=reauth bud=- why=source n=%lu en=%u",
				 (unsigned long)g->reauths, g->enabled ? 1u : 0u);
		}
	}
	g->have_source = true;
	g->bis_mask = bis_mask;
	reconcile_all(g, now_us);
}

void abisa_gate_payload(struct abisa_gate *g, bool fully_verified, bool tampered, int64_t now_us)
{
	if (tampered) {
		deauthenticate(g, "tamper", now_us);
		return;
	}
	if (g->authenticated) {
		return; /* verified or can't verify: nothing changes */
	}
	if (!fully_verified) {
		g->streak = 0;
		return;
	}
	if (g->streak < UINT8_MAX) {
		g->streak++;
	}
	if (g->streak >= g->cfg.reauth_payloads && !g->credit_out) {
		g->authenticated = true;
		g->streak = 0;
		g->reauths++;
		log_gate(g, "act=reauth bud=- why=verified n=%lu en=%u",
			 (unsigned long)g->reauths, g->enabled ? 1u : 0u);
		reconcile_all(g, now_us);
	}
}

void abisa_gate_alert(struct abisa_gate *g, int64_t now_us)
{
	deauthenticate(g, "alert", now_us);
}

void abisa_gate_credit(struct abisa_gate *g, uint8_t credit, int64_t now_us)
{
	const bool out = credit == 0;

	if (out && !g->credit_out) {
		/* 1 s of audio played without a verified hash: no longer vouched for. */
		g->credit_out = true;
		deauthenticate(g, "credit", now_us);
	} else {
		g->credit_out = out;
	}
}

void abisa_gate_bud_link(struct abisa_gate *g, uint8_t bud, bool linked, int64_t now_us)
{
	if (bud >= ABISA_GATE_MAX_BUDS) {
		return;
	}
	if (!linked) {
		memset(&g->bud[bud], 0, sizeof(g->bud[bud]));
		return;
	}
	/* Receive states read during discovery may already be here; keep them. */
	g->bud[bud].linked = true;
	reconcile(g, bud, now_us, false);
}

void abisa_gate_recv_state(struct abisa_gate *g, uint8_t bud, uint8_t src_id, uint32_t broadcast_id,
			  uint8_t pa_state, uint32_t bis_sync, int64_t now_us)
{
	struct abisa_gate_bud *b;
	uint32_t prev;
	bool fresh;

	if (bud >= ABISA_GATE_MAX_BUDS) {
		return;
	}
	b = &g->bud[bud];
	broadcast_id &= BROADCAST_ID_MASK;
	if (g->broadcast_id == NO_BROADCAST || broadcast_id != g->broadcast_id) {
		if (b->have_src && b->src_id == src_id) {
			/* Our receive state now holds another broadcast. */
			log_bud(g, bud, "removed", "bid=%lx", (unsigned long)broadcast_id);
			forget_src(b);
			reconcile(g, bud, now_us, false);
		}
		return;
	}
	if (b->have_src && b->src_id != src_id) {
		return; /* a second receive state for our broadcast: track the first */
	}

	fresh = !b->have_src;
	prev = b->bis_reported;
	b->pa_state = pa_state;
	b->bis_reported = bis_sync;
	if (pa_state != ABISA_GATE_PA_INFO_REQ) {
		b->past_sent = false;
	}
	if (fresh) {
		bool same_bid = b->inflight_bid == g->broadcast_id;
		bool from_our_add = same_bid &&
				    (b->inflight == ABISA_GATE_OP_ADD ||
				     (b->inflight == ABISA_GATE_OP_NONE &&
				      b->inflight_since_us != 0));

		b->have_src = true;
		b->src_id = src_id;
		if (!from_our_add) {
			/* Adopt it: what the bud reports is the baseline. */
			b->inflight_mask = bis_synced(bis_sync) ? bis_sync : 0;
			if (b->inflight == ABISA_GATE_OP_NONE) {
				b->inflight_since_us = 0;
				b->retry_at_us = 0;
			}
			log_bud(g, bud, "adopt", "bis=%lx pa=%u", (unsigned long)bis_sync,
				(unsigned int)pa_state);
		}
	}
	reconcile(g, bud, now_us, !fresh && !bis_synced(prev) && bis_synced(bis_sync));
}

void abisa_gate_recv_state_removed(struct abisa_gate *g, uint8_t bud, uint8_t src_id,
				  int64_t now_us)
{
	struct abisa_gate_bud *b;

	if (bud >= ABISA_GATE_MAX_BUDS) {
		return;
	}
	b = &g->bud[bud];
	if (!b->have_src || b->src_id != src_id) {
		return;
	}
	log_bud(g, bud, "removed", "bis=%lx", (unsigned long)b->bis_reported);
	forget_src(b);
	reconcile(g, bud, now_us, false);
}

void abisa_gate_op_done(struct abisa_gate *g, uint8_t bud, enum abisa_gate_op op, int err,
		       int64_t now_us)
{
	struct abisa_gate_bud *b;

	if (bud >= ABISA_GATE_MAX_BUDS) {
		return;
	}
	b = &g->bud[bud];
	if (b->inflight == ABISA_GATE_OP_NONE || b->inflight != (uint8_t)op) {
		return; /* late (timed out already) or not ours */
	}
	if (err != 0) {
		fail(g, bud, b->inflight, err, now_us);
		return;
	}
	succeed(g, bud, now_us);
	reconcile(g, bud, now_us, false);
}

void abisa_gate_tick(struct abisa_gate *g, int64_t now_us)
{
	int64_t timeout_us = ms_to_us(g->cfg.op_timeout_ms);

	for (uint8_t i = 0; i < ABISA_GATE_MAX_BUDS; i++) {
		struct abisa_gate_bud *b = &g->bud[i];

		if (b->inflight != ABISA_GATE_OP_NONE && now_us - b->inflight_since_us >= timeout_us) {
			fail(g, i, b->inflight, -ETIMEDOUT, now_us);
		}
		reconcile(g, i, now_us, false);
	}
}
