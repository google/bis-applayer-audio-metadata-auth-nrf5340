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
 * The earbud's controller (abisa/abisa_bud.h).
 *
 * Two parts, each driven toward what the receive state asks:
 * - the PA acquisition (b->pa): IDLE until PA sync is requested, then PAST
 *   (waiting for the assistant's transfer) or SCAN (syncing by itself), then
 *   SYNCED; WAIT after a failure, until the retry deadline. Requests and
 *   deadlines move it; nothing else starts an acquisition.
 * - the BIG (b->big): reconcile_big() runs after every event and compares
 *   the BISes wanted now (abisa_bud_want()) with the BIG: it leaves a BIG that
 *   is no longer wanted or has another mask, and joins when it is idle, the
 *   PA synced, a BIGInfo seen and no retry pending.
 * State changes before each operation, so a binding that reports back from
 * inside an operation finds the state it expects.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "abisa/abisa_bud.h"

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

/* "act=<act> src=<id or -> <fields>" */
PRINTF_LIKE(3, 4)
static void log_bud(struct abisa_bud *b, const char *act, const char *fmt, ...)
{
	char line[160];
	char fields[128];
	char src[8] = "-";
	va_list ap;

	if (b->ops.log == NULL) {
		return;
	}
	if (b->have_src) {
		snprintf(src, sizeof(src), "%u", (unsigned int)b->src_id);
	}
	va_start(ap, fmt);
	vsnprintf(fields, sizeof(fields), fmt, ap);
	va_end(ap);
	snprintf(line, sizeof(line), "act=%s src=%s%s%s", act, src, fields[0] != '\0' ? " " : "",
		 fields);
	b->ops.log(b->ops.ctx, line);
}

const char *abisa_bud_pa_str(uint8_t pa)
{
	switch (pa) {
	case ABISA_BUD_PA_IDLE:
		return "idle";
	case ABISA_BUD_PA_PAST:
		return "past";
	case ABISA_BUD_PA_SCAN:
		return "scan";
	case ABISA_BUD_PA_SYNCED:
		return "synced";
	case ABISA_BUD_PA_WAIT:
		return "wait";
	default:
		return "?";
	}
}

const char *abisa_bud_big_str(uint8_t big)
{
	switch (big) {
	case ABISA_BUD_BIG_IDLE:
		return "idle";
	case ABISA_BUD_BIG_SYNCING:
		return "syncing";
	case ABISA_BUD_BIG_SYNCED:
		return "synced";
	default:
		return "?";
	}
}

uint32_t abisa_bud_pick(uint32_t bis_req, uint32_t base_mask, uint32_t pref_mask, uint8_t max_bis)
{
	uint32_t cand = bis_req == ABISA_BUD_BIS_NO_PREF ? base_mask : (bis_req & base_mask);
	uint32_t pref = cand & pref_mask;
	uint32_t out = 0;

	if (pref != 0) {
		cand = pref;
	}
	for (unsigned int i = 0; i < 32 && max_bis > 0; i++) {
		if ((cand & (1u << i)) != 0) {
			out |= 1u << i;
			max_bis--;
		}
	}
	return out;
}

uint32_t abisa_bud_want(const struct abisa_bud *b)
{
	if (!b->have_src || !b->pa_req || b->pa != ABISA_BUD_PA_SYNCED || !b->have_base ||
	    b->bis_req == 0) {
		return 0;
	}
	return abisa_bud_pick(b->bis_req, b->base_mask, b->pref_mask, b->cfg.max_bis);
}

bool abisa_bud_playing(const struct abisa_bud *b)
{
	return b->big == ABISA_BUD_BIG_SYNCED;
}

bool abisa_bud_gated(const struct abisa_bud *b)
{
	return b->have_src && b->pa_req && b->pa == ABISA_BUD_PA_SYNCED && b->bis_req == 0;
}

/* Why a BIG that is no longer wanted is left. */
static const char *leave_why(const struct abisa_bud *b)
{
	if (!b->have_src) {
		return "removed";
	}
	if (!b->pa_req) {
		return "pa_off";
	}
	if (b->pa != ABISA_BUD_PA_SYNCED) {
		return "pa_lost";
	}
	if (b->bis_req == 0) {
		return "bis0";
	}
	return "no_bis";
}

static void big_leave(struct abisa_bud *b, const char *why)
{
	if (b->big == ABISA_BUD_BIG_IDLE) {
		return;
	}
	log_bud(b, "big_stop", "bis=%lx why=%s", (unsigned long)b->big_mask, why);
	b->big = ABISA_BUD_BIG_IDLE;
	b->big_mask = 0;
	b->n_big_stop++;
	if (b->ops.big_stop != NULL) {
		b->ops.big_stop(b->ops.ctx);
	}
}

static void big_retry_later(struct abisa_bud *b, int64_t now_us)
{
	b->big = ABISA_BUD_BIG_IDLE;
	b->big_mask = 0;
	b->n_big_fail++;
	b->big_retry_at_us = stamp(now_us + ms_to_us(b->cfg.big_retry_ms));
}

static void reconcile_big(struct abisa_bud *b, int64_t now_us)
{
	uint32_t want = abisa_bud_want(b);
	int rc;

	if (b->big != ABISA_BUD_BIG_IDLE) {
		if (want == 0) {
			big_leave(b, leave_why(b));
			return;
		}
		if (want != b->big_mask) {
			big_leave(b, "mask");
			/* and join with the new mask below */
		} else if (b->big == ABISA_BUD_BIG_SYNCING &&
			   now_us - b->big_since_us >= ms_to_us(b->cfg.big_ms)) {
			log_bud(b, "big_fail", "bis=%lx why=timeout in=%u", (unsigned long)b->big_mask,
				(unsigned int)b->cfg.big_retry_ms);
			big_retry_later(b, now_us);
			if (b->ops.big_stop != NULL) {
				b->ops.big_stop(b->ops.ctx);
			}
			return;
		} else {
			return;
		}
	}

	if (want == 0) {
		if (b->have_src && b->pa_req && b->pa == ABISA_BUD_PA_SYNCED && b->have_base &&
		    b->bis_req != 0 && !b->no_bis_noted) {
			b->no_bis_noted = true;
			log_bud(b, "no_bis", "req=%lx base=%lx", (unsigned long)b->bis_req,
				(unsigned long)b->base_mask);
		}
		return;
	}
	if (!b->syncable) {
		return;
	}
	if (b->encrypted && !b->have_code) {
		if (!b->code_noted) {
			b->code_noted = true;
			log_bud(b, "need_code", "bis=%lx", (unsigned long)want);
		}
		return;
	}
	if (b->big_retry_at_us != 0) {
		if (now_us < b->big_retry_at_us) {
			return;
		}
		b->big_retry_at_us = 0;
	}
	b->big = ABISA_BUD_BIG_SYNCING;
	b->big_mask = want;
	b->big_since_us = now_us;
	b->n_big_sync++;
	log_bud(b, "big_sync", "bis=%lx", (unsigned long)want);
	rc = b->ops.big_sync != NULL ? b->ops.big_sync(b->ops.ctx, want) : -ENOSYS;
	if (rc != 0 && b->big == ABISA_BUD_BIG_SYNCING && b->big_mask == want) {
		log_bud(b, "big_fail", "bis=%lx err=%d in=%u", (unsigned long)want, rc,
			(unsigned int)b->cfg.big_retry_ms);
		big_retry_later(b, now_us);
	}
}

static int report_pa(struct abisa_bud *b, uint8_t state)
{
	if (b->ops.pa_state == NULL || !b->have_src) {
		return -ENOSYS;
	}
	return b->ops.pa_state(b->ops.ctx, b->src_id, state);
}

static void pa_stop(struct abisa_bud *b)
{
	if (b->ops.pa_stop != NULL) {
		b->ops.pa_stop(b->ops.ctx);
	}
}

static void pa_fail(struct abisa_bud *b, const char *what, int err, int64_t now_us)
{
	log_bud(b, "pa_fail", "what=%s err=%d in=%u", what, err, (unsigned int)b->cfg.retry_ms);
	b->n_pa_fail++;
	b->pa = ABISA_BUD_PA_WAIT;
	b->pa_deadline_us = now_us + ms_to_us(b->cfg.retry_ms);
	pa_stop(b);
	(void)report_pa(b, ABISA_BUD_PAS_FAILED);
}

static void pa_scan(struct abisa_bud *b, int64_t now_us)
{
	int rc;

	b->pa = ABISA_BUD_PA_SCAN;
	b->pa_deadline_us = now_us + ms_to_us(b->cfg.scan_ms);
	b->n_scan++;
	log_bud(b, "scan", "bid=%lx", (unsigned long)b->broadcast_id);
	rc = b->ops.pa_scan != NULL ? b->ops.pa_scan(b->ops.ctx) : -ENOSYS;
	if (rc != 0 && b->pa == ABISA_BUD_PA_SCAN) {
		pa_fail(b, "scan", rc, now_us);
	}
}

/* Start acquiring the source's PA: PAST when it can come, else the earbud's own scan. */
static void pa_acquire(struct abisa_bud *b, int64_t now_us)
{
	if (b->past_avail && b->assistants > 0 && b->ops.past_wait != NULL) {
		int rc;

		b->pa = ABISA_BUD_PA_PAST;
		b->pa_deadline_us = now_us + ms_to_us(b->cfg.past_ms);
		b->n_past++;
		log_bud(b, "past", "bid=%lx", (unsigned long)b->broadcast_id);
		rc = b->ops.past_wait(b->ops.ctx);
		if (rc == 0 && b->pa == ABISA_BUD_PA_PAST) {
			rc = report_pa(b, ABISA_BUD_PAS_INFO_REQ);
		}
		if (rc == 0 || b->pa != ABISA_BUD_PA_PAST) {
			return;
		}
		log_bud(b, "no_past", "err=%d", rc);
		pa_stop(b);
		(void)report_pa(b, ABISA_BUD_PAS_NO_PAST);
	}
	pa_scan(b, now_us);
}

/* Leave the BIG and the PA (state first: reconcile_big() sees why). */
static void leave_pa(struct abisa_bud *b, int64_t now_us)
{
	uint8_t was = b->pa;

	b->pa = ABISA_BUD_PA_IDLE;
	reconcile_big(b, now_us);
	b->have_base = false;
	b->syncable = false;
	b->encrypted = false;
	b->big_retry_at_us = 0;
	if (was != ABISA_BUD_PA_IDLE) {
		pa_stop(b);
	}
}

void abisa_bud_init(struct abisa_bud *b, const struct abisa_bud_cfg *cfg,
		   const struct abisa_bud_ops *ops)
{
	memset(b, 0, sizeof(*b));
	if (cfg != NULL) {
		b->cfg = *cfg;
	}
	if (b->cfg.past_ms == 0) {
		b->cfg.past_ms = 3000;
	}
	if (b->cfg.scan_ms == 0) {
		b->cfg.scan_ms = 10000;
	}
	if (b->cfg.retry_ms == 0) {
		b->cfg.retry_ms = 2000;
	}
	if (b->cfg.big_retry_ms == 0) {
		b->cfg.big_retry_ms = 500;
	}
	if (b->cfg.big_ms == 0) {
		b->cfg.big_ms = 5000;
	}
	if (b->cfg.max_bis == 0) {
		b->cfg.max_bis = 1;
	}
	if (ops != NULL) {
		b->ops = *ops;
	}
}

void abisa_bud_assistant(struct abisa_bud *b, bool connected, int64_t now_us)
{
	if (connected) {
		if (b->assistants < UINT8_MAX) {
			b->assistants++;
		}
		return;
	}
	if (b->assistants > 0) {
		b->assistants--;
	}
	if (b->assistants == 0 && b->pa == ABISA_BUD_PA_PAST) {
		/* No PAST can come now. */
		log_bud(b, "no_past", "why=disconnected");
		pa_stop(b);
		(void)report_pa(b, ABISA_BUD_PAS_NO_PAST);
		pa_scan(b, now_us);
	}
}

void abisa_bud_pa_request(struct abisa_bud *b, uint8_t src_id, uint32_t broadcast_id, bool sync,
			 bool past_avail, int64_t now_us)
{
	broadcast_id &= BROADCAST_ID_MASK;
	if (!sync) {
		if (!b->have_src || src_id != b->src_id) {
			return;
		}
		log_bud(b, "pa_off", "%s", "");
		b->pa_req = false;
		leave_pa(b, now_us);
		return;
	}
	if (b->have_src && src_id != b->src_id) {
		uint8_t old = b->src_id;

		log_bud(b, "switch", "to=%u bid=%lx", (unsigned int)src_id,
			(unsigned long)broadcast_id);
		b->have_src = false;
		b->pa_req = false;
		leave_pa(b, now_us);
		if (b->ops.drop_src != NULL) {
			b->ops.drop_src(b->ops.ctx, old);
		}
	}
	if (!b->have_src) {
		/* A new source: its BIS request comes after this one. */
		b->bis_req = 0;
		b->have_code = false;
		b->code_noted = false;
		b->no_bis_noted = false;
	}
	b->have_src = true;
	b->src_id = src_id;
	b->broadcast_id = broadcast_id;
	b->pa_req = true;
	b->past_avail = past_avail;
	log_bud(b, "pa_req", "bid=%lx past=%d pa=%s", (unsigned long)broadcast_id, past_avail ? 1 : 0,
		abisa_bud_pa_str(b->pa));
	if (b->pa == ABISA_BUD_PA_IDLE || b->pa == ABISA_BUD_PA_WAIT) {
		/* A fresh request overrides the retry delay. */
		pa_acquire(b, now_us);
	}
	reconcile_big(b, now_us);
}

void abisa_bud_bis_request(struct abisa_bud *b, uint8_t src_id, uint32_t bis_req, int64_t now_us)
{
	if (!b->have_src || src_id != b->src_id) {
		return;
	}
	if (bis_req != b->bis_req) {
		if (bis_req == ABISA_BUD_BIS_NO_PREF) {
			log_bud(b, "bis_req", "bis=any");
		} else {
			log_bud(b, "bis_req", "bis=%lx", (unsigned long)bis_req);
		}
		b->bis_req = bis_req;
		b->no_bis_noted = false;
	}
	reconcile_big(b, now_us);
}

void abisa_bud_removed(struct abisa_bud *b, uint8_t src_id, int64_t now_us)
{
	if (!b->have_src || src_id != b->src_id) {
		return;
	}
	log_bud(b, "removed", "%s", "");
	b->have_src = false;
	b->pa_req = false;
	b->bis_req = 0;
	leave_pa(b, now_us);
}

void abisa_bud_pa_synced(struct abisa_bud *b, bool via_past, int64_t now_us)
{
	if (!b->have_src || !b->pa_req || b->pa == ABISA_BUD_PA_IDLE) {
		/* Nothing asks for it (any more). */
		log_bud(b, "pa_unwanted", "via=%s", via_past ? "past" : "scan");
		pa_stop(b);
		return;
	}
	if (b->pa == ABISA_BUD_PA_SYNCED) {
		return;
	}
	b->pa = ABISA_BUD_PA_SYNCED;
	b->n_pa_synced++;
	b->have_base = false;
	b->syncable = false;
	b->encrypted = false;
	b->big_retry_at_us = 0;
	log_bud(b, "pa_synced", "via=%s", via_past ? "past" : "scan");
	reconcile_big(b, now_us);
}

void abisa_bud_pa_lost(struct abisa_bud *b, int64_t now_us)
{
	int rc;

	switch (b->pa) {
	case ABISA_BUD_PA_SYNCED:
		b->n_pa_lost++;
		log_bud(b, "pa_lost", "%s", "");
		leave_pa(b, now_us);
		if (b->have_src && b->pa_req) {
			pa_acquire(b, now_us);
		}
		break;
	case ABISA_BUD_PA_SCAN:
		/* The sync could not be created: try again until the deadline. */
		log_bud(b, "pa_retry", "%s", "");
		pa_stop(b);
		rc = b->ops.pa_scan != NULL ? b->ops.pa_scan(b->ops.ctx) : -ENOSYS;
		if (rc != 0 && b->pa == ABISA_BUD_PA_SCAN) {
			pa_fail(b, "scan", rc, now_us);
		}
		break;
	default:
		break; /* nothing in flight that this can be */
	}
}

void abisa_bud_base(struct abisa_bud *b, uint32_t base_mask, uint32_t pref_mask, int64_t now_us)
{
	if (b->pa != ABISA_BUD_PA_SYNCED) {
		return;
	}
	pref_mask &= base_mask;
	if (!b->have_base || base_mask != b->base_mask || pref_mask != b->pref_mask) {
		log_bud(b, "base", "bis=%lx pref=%lx", (unsigned long)base_mask,
			(unsigned long)pref_mask);
		b->have_base = true;
		b->base_mask = base_mask;
		b->pref_mask = pref_mask;
		b->no_bis_noted = false;
	}
	reconcile_big(b, now_us);
}

void abisa_bud_biginfo(struct abisa_bud *b, bool encrypted, int64_t now_us)
{
	if (b->pa != ABISA_BUD_PA_SYNCED) {
		return;
	}
	if (!b->syncable || encrypted != b->encrypted) {
		log_bud(b, "biginfo", "enc=%d", encrypted ? 1 : 0);
	}
	b->syncable = true;
	b->encrypted = encrypted;
	reconcile_big(b, now_us);
}

void abisa_bud_code(struct abisa_bud *b, int64_t now_us)
{
	if (!b->have_src) {
		return;
	}
	log_bud(b, "code", "%s", "");
	b->have_code = true;
	b->code_noted = false;
	reconcile_big(b, now_us);
}

void abisa_bud_big_synced(struct abisa_bud *b, int64_t now_us)
{
	if (b->big != ABISA_BUD_BIG_SYNCING) {
		return;
	}
	b->big = ABISA_BUD_BIG_SYNCED;
	b->n_big_synced++;
	log_bud(b, "big_synced", "bis=%lx ms=%lld", (unsigned long)b->big_mask,
		(long long)((now_us - b->big_since_us) / 1000));
	reconcile_big(b, now_us);
}

void abisa_bud_big_lost(struct abisa_bud *b, int64_t now_us)
{
	if (b->big == ABISA_BUD_BIG_IDLE) {
		return; /* ours: big_stop, or a sync abandoned */
	}
	log_bud(b, b->big == ABISA_BUD_BIG_SYNCING ? "big_fail" : "big_lost", "bis=%lx in=%u",
		(unsigned long)b->big_mask, (unsigned int)b->cfg.big_retry_ms);
	big_retry_later(b, now_us);
	reconcile_big(b, now_us);
}

void abisa_bud_tick(struct abisa_bud *b, int64_t now_us)
{
	switch (b->pa) {
	case ABISA_BUD_PA_PAST:
		if (now_us >= b->pa_deadline_us) {
			log_bud(b, "no_past", "why=timeout");
			pa_stop(b);
			(void)report_pa(b, ABISA_BUD_PAS_NO_PAST);
			pa_scan(b, now_us);
		}
		break;
	case ABISA_BUD_PA_SCAN:
		if (now_us >= b->pa_deadline_us) {
			pa_fail(b, "timeout", -ETIMEDOUT, now_us);
		}
		break;
	case ABISA_BUD_PA_WAIT:
		if (now_us >= b->pa_deadline_us) {
			pa_acquire(b, now_us);
		}
		break;
	default:
		break;
	}
	reconcile_big(b, now_us);
}

void abisa_bud_status(const struct abisa_bud *b, char *buf, size_t len)
{
	char src[8] = "-";
	char req[12];

	if (len == 0) {
		return;
	}
	if (b->have_src) {
		snprintf(src, sizeof(src), "%u", (unsigned int)b->src_id);
	}
	if (b->bis_req == ABISA_BUD_BIS_NO_PREF) {
		snprintf(req, sizeof(req), "any");
	} else {
		snprintf(req, sizeof(req), "%lx", (unsigned long)b->bis_req);
	}
	snprintf(buf, len,
		 "src=%s bid=%lx pa_req=%d bis_req=%s pa=%s base=%lx pref=%lx big=%s bis=%lx "
		 "assist=%u past=%lu scan=%lu pa_lost=%lu pa_fail=%lu big_sync=%lu stop=%lu "
		 "fail=%lu",
		 src, (unsigned long)(b->have_src ? b->broadcast_id : 0), b->pa_req ? 1 : 0, req,
		 abisa_bud_pa_str(b->pa), (unsigned long)(b->have_base ? b->base_mask : 0),
		 (unsigned long)(b->have_base ? b->pref_mask : 0), abisa_bud_big_str(b->big),
		 (unsigned long)b->big_mask, (unsigned int)b->assistants, (unsigned long)b->n_past,
		 (unsigned long)b->n_scan, (unsigned long)b->n_pa_lost, (unsigned long)b->n_pa_fail,
		 (unsigned long)b->n_big_synced, (unsigned long)b->n_big_stop,
		 (unsigned long)b->n_big_fail);
}
