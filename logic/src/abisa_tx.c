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
 * The broadcaster engine; see abisa_tx.h and docs/broadcaster.md.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "abisa/abisa_tx.h"
#include "abisa/abisa_wire.h"
#include "abisa_tx_int.h"

#define FPP(tx)       ((uint32_t)(tx)->fpp) /* frames per payload, TX side */
#define FPW(tx)       ((uint32_t)abisa_frames_per_window((tx)->proto))
#define INTERVAL(tx)  ((int64_t)(tx)->cfg.sdu_interval_us)
#define STAT_US       10000000
#define FRAME_RESERVE 4u /* ring entries kept free for markers */
#define ALTER_FRAME   2u /* frame of the window that "alter" changes */

static int64_t min64(int64_t a, int64_t b)
{
	return a < b ? a : b;
}

static void lock(struct abisa_tx *tx)
{
	if (tx->cfg.port->lock != NULL) {
		tx->cfg.port->lock(tx->cfg.user);
	}
}

static void unlock(struct abisa_tx *tx)
{
	if (tx->cfg.port->unlock != NULL) {
		tx->cfg.port->unlock(tx->cfg.user);
	}
}

static void vlog_line(struct abisa_tx *tx, char *buf, int64_t now, const char *fmt, va_list ap)
{
	vsnprintf(buf, ABISA_TX_LOG_MAX, fmt, ap);
	tx->cfg.port->log(tx->cfg.user, now, buf);
}

/* Log with the lock held (TX side, control, writer inside its locked steps). */
static void ABISA_TX_PRINTF(3, 4) log_l(struct abisa_tx *tx, int64_t now, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlog_line(tx, tx->lbuf, now, fmt, ap);
	va_end(ap);
}

/* Log from the writer without the lock. */
static void ABISA_TX_PRINTF(3, 4) log_w(struct abisa_tx *tx, int64_t now, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vlog_line(tx, tx->wbuf, now, fmt, ap);
	va_end(ap);
}

static unsigned long ul(uint32_t v)
{
	return (unsigned long)v;
}

/* A counter as sent: all 16 bits in version 1, the low 8 in version 2. */
static uint16_t air(uint8_t version, uint16_t counter)
{
	return version == ABISA_VERSION_2 ? (uint16_t)(counter & 0xFFu) : counter;
}

/* A TX-side counter as the payloads being built will send it. */
static unsigned int cair(const struct abisa_tx *tx, uint16_t counter)
{
	return air(tx->proto, counter);
}

/* "12" or "12-15" */
static const char *range(char *buf, size_t size, uint32_t a, uint32_t z)
{
	if (a == z) {
		snprintf(buf, size, "%lu", ul(a));
	} else {
		snprintf(buf, size, "%lu-%lu", ul(a), ul(z));
	}
	return buf;
}

uint32_t abisa_tx_crc32(const uint8_t *p, size_t len)
{
	static const uint32_t t[16] = {
		0x00000000u, 0x1DB71064u, 0x3B6E20C8u, 0x26D930ACu, 0x76DC4190u, 0x6B6B51F4u,
		0x4DB26158u, 0x5005713Cu, 0xEDB88320u, 0xF00F9344u, 0xD6D6A3E8u, 0xCB61B38Cu,
		0x9B64C2B0u, 0x86D3D2D4u, 0xA00AE278u, 0xBDBDF21Cu,
	};
	uint32_t c = 0xFFFFFFFFu;

	for (size_t i = 0; i < len; i++) {
		c ^= p[i];
		c = (c >> 4) ^ t[c & 15u];
		c = (c >> 4) ^ t[c & 15u];
	}
	return ~c;
}

void abisa_tx_synth_sdu(uint32_t ordinal, uint8_t bis, uint8_t *out, uint16_t len)
{
	uint32_t x = (ordinal * 0x9E3779B1u) ^ ((uint32_t)(bis + 1u) * 0x85EBCA6Bu);

	x ^= x >> 15;
	x *= 0x2C1B3C6Du;
	x ^= x >> 12;
	x |= 1u;
	for (uint16_t i = 0; i < len; i++) {
		x ^= x << 13;
		x ^= x >> 17;
		x ^= x << 5;
		out[i] = (uint8_t)(x >> 24);
	}
}

/* ------------------------------------------------------------------------ */
/* TX side                                                                  */
/* ------------------------------------------------------------------------ */

static uint32_t in_flight(const struct abisa_tx *tx)
{
	return tx->queued - tx->completed;
}

/*
 * Late slips hold the refills until the queue has drained: until only the
 * completions that the controller keeps back while it has nothing to send
 * (cfg.sent_lag) are outstanding.
 */
static bool drained(const struct abisa_tx *tx)
{
	return in_flight(tx) <= tx->cfg.sent_lag;
}

/*
 * From the completion that drained the queue: the controller's own pipeline
 * (cfg.ctlr_depth SDUs) still goes out, then n empty events, then resume
 * between 2 events (cfg.slip_phase_us).
 */
static void start_hold_timer(struct abisa_tx *tx, int64_t now)
{
	tx->hold_until_us = now + (int64_t)(tx->cfg.ctlr_depth + tx->hold_n) * INTERVAL(tx) +
			    tx->cfg.slip_phase_us;
}

static void wake(struct abisa_tx *tx)
{
	if (tx->cfg.port->wake_writer != NULL) {
		tx->cfg.port->wake_writer(tx->cfg.user);
	}
}

static struct abisa_tx_frame *ring_reserve(struct abisa_tx *tx, uint32_t reserve)
{
	if (tx->ring_head - tx->ring_tail + reserve >= ABISA_TX_RING) {
		return NULL;
	}
	return &tx->ring[tx->ring_head & (ABISA_TX_RING - 1u)];
}

static void ring_commit(struct abisa_tx *tx)
{
	tx->ring_head++;
	wake(tx);
}

/* An audio gap or a hash change: the payload being built is dropped. */
static void tx_gap(struct abisa_tx *tx)
{
	tx->pos = 0;
	tx->gap_pending = true;
}

static void push_marker(struct abisa_tx *tx, int64_t now, uint8_t kind)
{
	struct abisa_tx_frame *e = ring_reserve(tx, 0);

	if (e == NULL) {
		tx->st_overflow++;
		log_l(tx, now, "T ERR what=ring_marker kind=%u", (unsigned int)kind);
		return;
	}
	memset(e, 0, offsetof(struct abisa_tx_frame, sdu));
	e->kind = kind;
	ring_commit(tx);
}

static void advance_pos(struct abisa_tx *tx, uint32_t frames)
{
	uint32_t p = tx->pos + frames;

	tx->pay_ctr = (uint16_t)(tx->pay_ctr + p / FPP(tx));
	tx->pos = (uint16_t)(p % FPP(tx));
}

static void encode_frame(struct abisa_tx *tx, int64_t now, uint32_t ordinal,
			 uint8_t (*out)[ABISA_TX_MAX_SDU])
{
	for (uint8_t b = 0; b < tx->cfg.num_bis; b++) {
		if (tx->cfg.port->encode(tx->cfg.user, ordinal, b, out[b], tx->cfg.sdu_len) != 0) {
			memset(out[b], 0, tx->cfg.sdu_len);
			tx->st_errors++;
			log_l(tx, now, "T ERR what=encode f=%lu b=%u", ul(ordinal), (unsigned int)b);
		}
	}
}

/* Record a frame for the writer to hash. Returns false on overflow (a gap). */
static bool record(struct abisa_tx *tx, int64_t now, uint32_t ordinal, uint32_t sdu_after,
		   uint8_t (*sdu)[ABISA_TX_MAX_SDU])
{
	struct abisa_tx_frame *e = ring_reserve(tx, FRAME_RESERVE);

	if (e == NULL) {
		tx->st_overflow++;
		log_l(tx, now, "T ERR what=ring f=%lu", ul(ordinal));
		tx_gap(tx);
		return false;
	}
	e->kind = ABISA_TXR_FRAME;
	e->flags = tx->gap_pending ? ABISA_TXR_F_GAP : 0u;
	e->ordinal = ordinal;
	e->sdu_after = sdu_after;
	e->count = 1;
	e->ctr = tx->pay_ctr;
	e->pos = (uint8_t)tx->pos;
	for (uint8_t b = 0; b < tx->cfg.num_bis; b++) {
		memcpy(e->sdu[b], sdu[b], tx->cfg.sdu_len);
	}
	ring_commit(tx);
	tx->gap_pending = false;
	tx->st_hashed++;
	advance_pos(tx, 1);
	return true;
}

static int send_slot(struct abisa_tx *tx, int64_t now, uint32_t ordinal,
		     uint8_t (*air)[ABISA_TX_MAX_SDU], char type)
{
	struct abisa_buf bufs[ABISA_MAX_BIS];
	int err;

	for (uint8_t b = 0; b < tx->cfg.num_bis; b++) {
		bufs[b].p = air[b];
		bufs[b].len = tx->cfg.sdu_len;
	}
	err = tx->cfg.port->send(tx->cfg.user, bufs, tx->cfg.num_bis);
	if (err != 0) {
		tx->st_errors++;
		log_l(tx, now, "T ERR what=send err=%d f=%lu", err, ul(ordinal));
		return err;
	}
	tx->sent_ord[tx->queued & 15u] = ordinal;
	tx->queued++;
	tx->st_frames++;
	if (tx->log_frames) {
		char d[ABISA_MAX_BIS * 9u];
		int n = snprintf(d, sizeof(d), "%08lx", ul(abisa_tx_crc32(air[0], tx->cfg.sdu_len)));

		for (uint8_t b = 1; b < tx->cfg.num_bis && n > 0 && (size_t)n < sizeof(d); b++) {
			n += snprintf(d + n, sizeof(d) - (size_t)n, ",%08lx",
				      ul(abisa_tx_crc32(air[b], tx->cfg.sdu_len)));
		}
		log_l(tx, now, "T FRM f=%lu d=%s t=%c", ul(ordinal), d, type);
	}
	return 0;
}

static void txf_done(struct abisa_tx *tx)
{
	memset(&tx->txf, 0, sizeof(tx->txf));
}

static bool txf_needs_payloads(enum abisa_tx_fault_kind k)
{
	return k == ABISA_TXF_ALTER || k == ABISA_TXF_ALTER45 || k == ABISA_TXF_EXTRA ||
	       k == ABISA_TXF_SKIP || k == ABISA_TXF_SKIPPAY;
}

static uint32_t mid_pos(const struct abisa_tx *tx)
{
	return FPW(tx) * (uint32_t)(tx->n / 2u);
}

/* Hash k frames without sending them (skip, early slips). */
static void skip_frames(struct abisa_tx *tx, int64_t now, uint32_t k, uint32_t *f0, uint32_t *f1)
{
	uint8_t orig[ABISA_MAX_BIS][ABISA_TX_MAX_SDU];

	*f0 = tx->next_ordinal;
	for (uint32_t i = 0; i < k; i++) {
		uint32_t ord = tx->next_ordinal++;

		encode_frame(tx, now, ord, orig);
		if (tx->hash_on) {
			record(tx, now, ord, tx->queued, orig);
		}
		tx->st_skipped++;
		if (tx->log_frames) {
			log_l(tx, now, "T FRM f=%lu d=%08lx t=s", ul(ord),
			      ul(abisa_tx_crc32(orig[0], tx->cfg.sdu_len)));
		}
	}
	*f1 = k > 0u ? tx->next_ordinal - 1u : *f0;
}

static bool slip_due(const struct abisa_tx *tx, int64_t now)
{
	const struct abisa_tx_txfault *f = &tx->txf;

	if (f->pairs_left == 1u && f->n_done == 1u) {
		return now >= f->t_next; /* second slip of a pair */
	}
	if (f->req.pos < 0 || !tx->hash_on) {
		return true;
	}
	return tx->pos == (uint32_t)f->req.pos;
}

/* After an injected slip: done, or wait for the second of a pair. */
static void slip_finished(struct abisa_tx *tx, int64_t now)
{
	struct abisa_tx_txfault *f = &tx->txf;

	f->n_done++;
	if (f->kind == ABISA_TXF_SLIP_PAIR && f->n_done == 1u) {
		f->pairs_left = 1;
		f->t_next = now + (int64_t)f->req.ms * 1000;
		f->active = true;
		return;
	}
	txf_done(tx);
}

enum { SLOT_USED = 0, SLOT_EMPTY = 1, SLOT_GO_ON = 2 };

/* Frame faults that act before the slot's normal frame. */
static int txf_before(struct abisa_tx *tx, int64_t now)
{
	struct abisa_tx_txfault *f = &tx->txf;
	uint32_t fpp = FPP(tx);
	char cr[24], fr[24];

	switch (f->kind) {
	case ABISA_TXF_ALTER:
		if (tx->hash_on && tx->pos == 0 && f->target < 0 && f->left > 0) {
			uint32_t w = f->req.window >= 0 ? (uint32_t)f->req.window : f->rot % tx->n;

			f->active = true;
			f->target = (int32_t)(FPW(tx) * w + ALTER_FRAME);
			f->c0 = tx->pay_ctr;
		}
		return SLOT_GO_ON;

	case ABISA_TXF_ALTER45:
		if (!tx->hash_on || tx->pos != 0) {
			return SLOT_GO_ON;
		}
		if (!f->active) {
			f->active = true;
			f->c0 = tx->pay_ctr;
			f->f0 = tx->next_ordinal;
			f->f1 = tx->next_ordinal;
			log_l(tx, now, "T FLT kind=alter45 ev=apply c=%u f=%lu np=%lu exp=alr:altered",
			      cair(tx, f->c0), ul(f->f0), ul(f->left));
		} else if ((uint16_t)(tx->pay_ctr - f->c0) >= f->left) {
			log_l(tx, now, "T FLT kind=alter45 ev=end c=%s f=%s exp=alr:altered",
			      range(cr, sizeof(cr), cair(tx, f->c0),
				    cair(tx, (uint16_t)(f->c0 + f->left - 1u))),
			      range(fr, sizeof(fr), f->f0, f->f1));
			txf_done(tx);
		}
		return SLOT_GO_ON;

	case ABISA_TXF_EXTRA: {
		uint8_t air[ABISA_MAX_BIS][ABISA_TX_MAX_SDU];
		uint32_t ord;

		if (!f->active) {
			if (!tx->hash_on || tx->pos != (f->req.mid ? mid_pos(tx) : 0u)) {
				return SLOT_GO_ON;
			}
			f->active = true;
			f->left = f->req.n;
			f->c0 = tx->pay_ctr;
			f->f0 = tx->next_ordinal;
		}
		ord = tx->next_ordinal++;
		encode_frame(tx, now, ord, air);
		if (send_slot(tx, now, ord, air, 'x') != 0) {
			return -1;
		}
		tx->st_extra++;
		f->f1 = ord;
		if (--f->left == 0u) {
			log_l(tx, now, "T FLT kind=extra ev=apply c=%u f=%s n=%lu at=%s exp=alr:extra_frames",
			      cair(tx, f->c0), range(fr, sizeof(fr), f->f0, f->f1), ul(f->req.n),
			      f->req.mid ? "mid" : "start");
			txf_done(tx);
		}
		return SLOT_USED;
	}

	case ABISA_TXF_SKIP: {
		uint16_t c0 = tx->pay_ctr;
		uint32_t f0, f1;
		uint16_t c1;

		if (!tx->hash_on || tx->pos != 0) {
			return SLOT_GO_ON;
		}
		c1 = (uint16_t)(c0 + (f->req.n - 1u) / fpp);
		skip_frames(tx, now, f->req.n, &f0, &f1);
		log_l(tx, now, "T FLT kind=skip ev=apply c=%s f=%s n=%lu exp=alr:missing_frames",
		      range(cr, sizeof(cr), cair(tx, c0), cair(tx, c1)),
		      range(fr, sizeof(fr), f0, f1), ul(f->req.n));
		txf_done(tx);
		return SLOT_GO_ON;
	}

	case ABISA_TXF_SKIPPAY: {
		struct abisa_tx_frame *e;
		uint32_t count = f->req.n * fpp;
		uint16_t c0 = tx->pay_ctr;
		uint32_t f0 = tx->next_ordinal;

		if (!tx->hash_on || tx->pos != 0) {
			return SLOT_GO_ON;
		}
		e = ring_reserve(tx, FRAME_RESERVE);
		if (e == NULL) {
			return SLOT_GO_ON; /* try again at the next payload start */
		}
		memset(e, 0, offsetof(struct abisa_tx_frame, sdu));
		e->kind = ABISA_TXR_SYNTH;
		e->flags = (uint8_t)(ABISA_TXR_F_NO_WRITE | (tx->gap_pending ? ABISA_TXR_F_GAP : 0u));
		e->ordinal = f0;
		e->count = (uint16_t)count;
		e->sdu_after = tx->queued;
		e->ctr = c0;
		e->pos = 0;
		ring_commit(tx);
		tx->gap_pending = false;
		tx->next_ordinal += count;
		tx->st_skipped += count;
		tx->st_hashed += count;
		advance_pos(tx, count);
		log_l(tx, now, "T FLT kind=skippay ev=apply c=%s f=%s n=%lu exp=alr:missing_frames",
		      range(cr, sizeof(cr), cair(tx, c0), cair(tx, (uint16_t)(c0 + f->req.n - 1u))),
		      range(fr, sizeof(fr), f0, f0 + count - 1u), ul(count));
		txf_done(tx);
		return SLOT_GO_ON;
	}

	case ABISA_TXF_SUSPEND: {
		uint32_t at = f->req.pos >= 0 ? (uint32_t)f->req.pos
					      : (mid_pos(tx) + ALTER_FRAME) % fpp;
		uint32_t dropped = tx->pos;

		if (tx->hash_on && tx->pos != at) {
			return SLOT_GO_ON;
		}
		push_marker(tx, now, ABISA_TXR_GAP);
		tx_gap(tx);
		tx->suspended = true;
		/* The controller's pipeline still goes out first: without it a short
		 * suspend leaves no gap on air, and the dropped partial payload reads
		 * as extra frames. */
		tx->resume_us = now + (int64_t)f->req.ms * 1000 +
				(int64_t)tx->cfg.ctlr_depth * INTERVAL(tx);
		tx->mon_have = false;
		f->active = true;
		f->f0 = tx->next_ordinal;
		log_l(tx, now,
		      "T FLT kind=suspend ev=apply f=%lu ms=%lu drop=%lu c=%u exp=cv:gap",
		      ul(tx->next_ordinal > 0u ? tx->next_ordinal - 1u : 0u), ul(f->req.ms),
		      ul(dropped), cair(tx, tx->pay_ctr));
		return SLOT_EMPTY;
	}

	case ABISA_TXF_SLIP_LATE:
	case ABISA_TXF_SLIP_EARLY:
	case ABISA_TXF_SLIP_PAIR: {
		bool early = f->kind == ABISA_TXF_SLIP_EARLY ||
			     (f->kind == ABISA_TXF_SLIP_PAIR && f->req.early);
		uint16_t c0 = tx->pay_ctr, c1;
		uint32_t f0, f1;

		if (tx->holding || !slip_due(tx, now)) {
			return SLOT_GO_ON;
		}
		if (!early) {
			tx->holding = true;
			tx->hold_n = (uint8_t)f->req.n;
			tx->hold_until_us = 0;
			tx->hold_since_us = now;
			if (drained(tx)) {
				start_hold_timer(tx, now);
			}
			f->active = true;
			return SLOT_EMPTY;
		}
		skip_frames(tx, now, f->req.n, &f0, &f1);
		/* The payload that holds the last of them: the one before, if it just completed. */
		c1 = tx->pos == 0 && tx->hash_on ? (uint16_t)(tx->pay_ctr - 1u) : tx->pay_ctr;
		tx->st_slips_inj++;
		log_l(tx, now, "T SLIP kind=early n=%lu f=%lu src=inj", ul(f->req.n), ul(f0));
		/*
		 * Frames hashed but never sent: a version 1 receiver excuses 1 or 2
		 * of them as a controller slip; to a version 2 receiver they are
		 * audio taken out.
		 */
		log_l(tx, now, "T FLT kind=%s ev=apply f=%s n=%lu c=%s exp=%s",
		      abisa_tx_fault_name(f->kind), range(fr, sizeof(fr), f0, f1), ul(f->req.n),
		      range(cr, sizeof(cr), cair(tx, c0), cair(tx, c1)),
		      tx->proto == ABISA_VERSION_2 ? "alr:missing_frames" : "cv:slip");
		slip_finished(tx, now);
		return SLOT_GO_ON;
	}

	default:
		return SLOT_GO_ON;
	}
}

static bool alter_this(const struct abisa_tx *tx)
{
	const struct abisa_tx_txfault *f = &tx->txf;

	if (!tx->hash_on || !f->active) {
		return false;
	}
	if (f->kind == ABISA_TXF_ALTER) {
		return f->target >= 0 && tx->pos == (uint32_t)f->target;
	}
	if (f->kind == ABISA_TXF_ALTER45) {
		return (tx->pos % FPW(tx)) != 0u;
	}
	return false;
}

/* Fill one frame slot. */
static int produce_one(struct abisa_tx *tx, int64_t now)
{
	uint8_t orig[ABISA_MAX_BIS][ABISA_TX_MAX_SDU] = {{0}};
	uint8_t air[ABISA_MAX_BIS][ABISA_TX_MAX_SDU];
	uint32_t ord, sdu_after;
	bool alt;
	int r;

	if (tx->txf.kind != ABISA_TXF_NONE) {
		r = txf_before(tx, now);
		if (r != SLOT_GO_ON) {
			return r;
		}
	}
	ord = tx->next_ordinal++;
	encode_frame(tx, now, ord, orig);
	memcpy(air, orig, sizeof(air));
	alt = alter_this(tx);
	if (alt) {
		air[0][tx->cfg.sdu_len / 2u] ^= 0xFFu; /* flip one octet, after hashing */
		tx->st_altered++;
	}
	sdu_after = tx->queued + 1u;
	if (send_slot(tx, now, ord, air, alt ? 'a' : (tx->hash_on ? 'h' : 'u')) != 0) {
		return -1;
	}
	if (alt && tx->txf.kind == ABISA_TXF_ALTER) {
		struct abisa_tx_txfault *f = &tx->txf;

		log_l(tx, now, "T FLT kind=alter ev=apply c=%u f=%lu w=%lu exp=alr:altered",
		      cair(tx, tx->pay_ctr), ul(ord), ul((uint32_t)f->target / FPW(tx)));
		f->target = -1;
		f->rot++;
		if (--f->left == 0u) {
			txf_done(tx);
		}
	} else if (alt) {
		tx->txf.f1 = ord;
	}
	if (tx->hash_on) {
		record(tx, now, ord, sdu_after, orig);
	}
	return SLOT_USED;
}

static void fill(struct abisa_tx *tx, int64_t now)
{
	if (!tx->started || tx->suspended) {
		return;
	}
	if (tx->holding) {
		if (tx->hold_until_us == 0) {
			if (!drained(tx)) {
				/* A completion that never comes must not stop the
				 * stream: once the queue has had time to drain, go on. */
				if (now - tx->hold_since_us <
				    (int64_t)(tx->depth + 1u) * INTERVAL(tx)) {
					return;
				}
				log_l(tx, now, "T ERR what=slip_drain q=%lu", ul(in_flight(tx)));
			}
			start_hold_timer(tx, now);
			return;
		}
		if (now < tx->hold_until_us) {
			return;
		}
		tx->holding = false;
		tx->hold_until_us = 0;
		tx->st_slips_inj++;
		log_l(tx, now, "T SLIP kind=late n=%u f=%lu src=inj", (unsigned int)tx->hold_n,
		      ul(tx->next_ordinal));
		/*
		 * Events without a frame: a version 1 window that spans them can't
		 * verify; a version 2 window passes over them and verifies.
		 */
		log_l(tx, now, "T FLT kind=%s ev=apply f=%lu n=%u exp=%s",
		      abisa_tx_fault_name(tx->txf.kind), ul(tx->next_ordinal),
		      (unsigned int)tx->hold_n, tx->proto == ABISA_VERSION_2 ? "ok" : "cv:slip");
		slip_finished(tx, now);
	}
	for (int guard = 0; guard < 2 * (int)ABISA_TX_MAX_DEPTH && in_flight(tx) < tx->depth;
	     guard++) {
		if (produce_one(tx, now) != SLOT_USED) {
			break;
		}
	}
}

int abisa_tx_start(struct abisa_tx *tx, int64_t now_us)
{
	if (tx == NULL || !tx->ok) {
		return -EINVAL;
	}
	lock(tx);
	if (tx->started) {
		unlock(tx);
		return -EALREADY;
	}
	tx->started = true;
	tx->next_stat_us = now_us + STAT_US;
	log_l(tx, now_us,
	      "T INF kind=start bid=%06lx b=%u n=%u sdu=%u q=%u sp=%lu hash=%u lag=%u v=%u",
	      ul(tx->cfg.broadcast_id & 0xFFFFFFu), (unsigned int)tx->cfg.num_bis,
	      (unsigned int)tx->n, (unsigned int)tx->cfg.sdu_len, (unsigned int)tx->depth,
	      ul(tx->spacing_us / 1000u), (unsigned int)tx->hash_on, (unsigned int)tx->lag_on,
	      (unsigned int)tx->proto);
	fill(tx, now_us);
	unlock(tx);
	return 0;
}

void abisa_tx_on_sent(struct abisa_tx *tx, int64_t now_us)
{
	if (tx == NULL || !tx->ok) {
		return;
	}
	lock(tx);
	if (tx->started && tx->completed != tx->queued) {
		tx->completed++;
		if (tx->holding && tx->hold_until_us == 0 && drained(tx)) {
			start_hold_timer(tx, now_us);
		}
		fill(tx, now_us);
	}
	unlock(tx);
}

static void resume(struct abisa_tx *tx, int64_t now)
{
	tx->suspended = false;
	tx_gap(tx);
	tx->mon_have = false;
	log_l(tx, now, "T FLT kind=suspend ev=end f=%lu exp=cv:gap", ul(tx->next_ordinal));
	txf_done(tx);
}

int64_t abisa_tx_tick(struct abisa_tx *tx, int64_t now_us)
{
	if (tx == NULL || !tx->ok) {
		return ABISA_TX_NO_DEADLINE;
	}
	int64_t next = now_us + INTERVAL(tx);

	lock(tx);
	if (tx->started) {
		if (tx->suspended && now_us >= tx->resume_us) {
			resume(tx, now_us);
		}
		fill(tx, now_us);
		if (tx->suspended) {
			next = min64(next, tx->resume_us);
		}
		/* Only deadlines still ahead: one already past (a pair's second slip
		 * waiting for a refill slot) would have the caller spin. */
		if (tx->holding && tx->hold_until_us > now_us) {
			next = min64(next, tx->hold_until_us);
		}
		if (tx->txf.kind != ABISA_TXF_NONE && tx->txf.pairs_left == 1u &&
		    tx->txf.t_next > now_us) {
			next = min64(next, tx->txf.t_next);
		}
		if (now_us >= tx->next_stat_us) {
			int cpu = tx->cfg.port->cpu_percent != NULL
					  ? tx->cfg.port->cpu_percent(tx->cfg.user)
					  : -1;

			log_l(tx, now_us,
			      "T STAT frames=%lu null=%ld q=%lu pa=%lu cpu=%d nowr=%lu ext=%lu skip=%lu alt=%lu ovf=%lu err=%lu",
			      ul(tx->st_frames), (long)tx->mon_reported, ul(in_flight(tx)),
			      ul(tx->st_writes), cpu, ul(tx->st_nowrite), ul(tx->st_extra),
			      ul(tx->st_skipped), ul(tx->st_altered), ul(tx->st_overflow),
			      ul(tx->st_errors));
			tx->next_stat_us += STAT_US;
			if (tx->next_stat_us <= now_us) {
				tx->next_stat_us = now_us + STAT_US;
			}
		}
		next = min64(next, tx->next_stat_us);
	}
	unlock(tx);
	return next;
}

void abisa_tx_tx_sync(struct abisa_tx *tx, int64_t now_us, uint32_t anchor_us)
{
	uint32_t idx, step;
	int32_t events, sdus;

	if (tx == NULL || !tx->ok) {
		return;
	}

	lock(tx);
	if (!tx->started || tx->completed == 0u || tx->suspended) {
		unlock(tx);
		return;
	}
	idx = tx->completed - 1u;
	if (!tx->mon_have) {
		tx->mon_have = true;
		tx->mon_anchor = anchor_us;
		tx->mon_idx = idx;
		tx->mon_prev = tx->mon_off;
		tx->mon_reported = tx->mon_off;
		unlock(tx);
		return;
	}
	step = anchor_us - tx->mon_anchor;
	events = (int32_t)((step + tx->cfg.sdu_interval_us / 2u) / tx->cfg.sdu_interval_us);
	sdus = (int32_t)(idx - tx->mon_idx);
	tx->mon_anchor = anchor_us;
	tx->mon_idx = idx;
	if (events < sdus - 2 || events > sdus + 100) {
		/* Not a plausible BIG anchor step (bad data from the controller?):
		 * take the next read as a new baseline. */
		tx->mon_have = false;
		if (tx->mon_bad++ % 1000u == 0u) {
			log_l(tx, now_us, "T ERR what=tx_sync step=%lu sdus=%ld n=%lu", ul(step),
			      (long)sdus, ul(tx->mon_bad));
		}
		unlock(tx);
		return;
	}
	tx->mon_off += events - sdus;
	/* A read can catch one more SDU than counted; act only on changes that hold. */
	if (tx->mon_off != tx->mon_reported && tx->mon_off == tx->mon_prev) {
		int32_t d = tx->mon_off - tx->mon_reported;

		log_l(tx, now_us, "T SLIP kind=%s n=%ld f=%lu src=mon", d > 0 ? "late" : "early",
		      (long)(d > 0 ? d : -d), ul(tx->sent_ord[idx & 15u]));
		tx->mon_reported = tx->mon_off;
	}
	tx->mon_prev = tx->mon_off;
	unlock(tx);
}

/* ------------------------------------------------------------------------ */
/* Writer side                                                              */
/* ------------------------------------------------------------------------ */

static void nowrite(struct abisa_tx *tx, int64_t now, const struct abisa_unsigned *u,
		    const char *why)
{
	char fr[24];

	const uint16_t c = air(u->version, u->counter);

	lock(tx);
	tx->st_nowrite++;
	if (tx->paf.kind == ABISA_TXF_FREEZE && tx->paf.active && strcmp(why, "frozen") == 0) {
		if (!tx->paf.any) {
			tx->paf.c0 = c;
			tx->paf.any = true;
		}
		tx->paf.c1 = c;
	}
	unlock(tx);
	log_w(tx, now, "T NOWR c=%u f=%s why=%s", (unsigned int)c,
	      range(fr, sizeof(fr), u->first_frame, u->newest_frame), why);
}

static void completed_payload(struct abisa_tx *tx, int64_t now, const struct abisa_unsigned *u,
			      uint32_t sdu_after, uint8_t flags)
{
	bool frozen, replaying;

	if (flags & ABISA_TXR_F_NO_WRITE) {
		nowrite(tx, now, u, "skippay");
		return;
	}
	lock(tx);
	frozen = tx->paf.kind == ABISA_TXF_FREEZE && tx->paf.active;
	/* A replay burst holds the genuine writes back until it ends. */
	replaying = tx->paf.kind == ABISA_TXF_REPLAY && tx->paf.active && tx->paf.req.count > 1u;
	unlock(tx);
	if (tx->have_pend) {
		nowrite(tx, now, &tx->pend, frozen ? "frozen" : (replaying ? "replay" : "coalesced"));
	}
	tx->pend = *u;
	tx->pend_sdu_after = sdu_after;
	tx->have_pend = true;
}

static void feed(struct abisa_tx *tx, int64_t now, uint32_t ordinal,
		 uint8_t (*sdu)[ABISA_TX_MAX_SDU], uint32_t sdu_after, uint8_t flags, uint32_t pos,
		 uint16_t ctr)
{
	struct abisa_builder *b = &tx->builder;
	struct abisa_buf bufs[ABISA_MAX_BIS];
	uint32_t bpos = abisa_builder_pos(b);
	int r;

	if (bpos != pos) {
		/* Out of step with the TX side (a hash error): resync at a payload start. */
		log_w(tx, now, "T ERR what=builder_sync f=%lu pos=%lu bpos=%lu", ul(ordinal), ul(pos),
		      ul(bpos));
		abisa_builder_drop_partial(b);
		if (pos != 0u) {
			return;
		}
	}
	if (pos == 0u && b->next_counter != ctr) {
		log_w(tx, now, "T ERR what=builder_ctr c=%u exp=%u", (unsigned int)b->next_counter,
		      (unsigned int)ctr);
		b->next_counter = ctr;
	}
	for (uint8_t i = 0; i < tx->cfg.num_bis; i++) {
		bufs[i].p = sdu[i];
		bufs[i].len = tx->cfg.sdu_len;
	}
	/* A version 2 payload takes its timestamp when its last frame is pushed. */
	abisa_builder_set_clock(b, (uint32_t)(now / 1000000) + tx->cfg.ts_base);
	r = abisa_builder_push(b, ordinal, bufs);
	if (r < 0) {
		log_w(tx, now, "T ERR what=hash err=%d f=%lu", r, ul(ordinal));
		return;
	}
	if (r == 1) {
		struct abisa_unsigned u;

		abisa_builder_take(b, &u);
		completed_payload(tx, now, &u, sdu_after, flags);
	}
}

static void handle_entry(struct abisa_tx *tx, int64_t now, struct abisa_tx_frame *e)
{
	/* Frames per payload of the version the writer builds (the TX side may be ahead). */
	uint32_t fpp = abisa_frames_per_window(tx->w_proto) * (uint32_t)tx->w_n;

	switch (e->kind) {
	case ABISA_TXR_GAP:
		abisa_builder_drop_partial(&tx->builder);
		break;
	case ABISA_TXR_HASH_OFF:
		abisa_builder_drop_partial(&tx->builder);
		tx->w_hash_on = false;
		if (tx->have_pend) {
			nowrite(tx, now, &tx->pend, "hash_off");
			tx->have_pend = false;
		}
		tx->placeholder_due = true;
		break;
	case ABISA_TXR_HASH_ON:
		abisa_builder_drop_partial(&tx->builder);
		tx->w_hash_on = true;
		tx->placeholder_due = false;
		break;
	case ABISA_TXR_PROTO:
		/* The frames from here on build payloads of another version. */
		if (abisa_builder_set_version(&tx->builder, (uint8_t)e->count, e->pos) != 0) {
			log_w(tx, now, "T ERR what=proto v=%u n=%u", (unsigned int)e->count,
			      (unsigned int)e->pos);
			break;
		}
		tx->w_proto = (uint8_t)e->count;
		tx->w_n = e->pos;
		if (tx->have_pend) {
			nowrite(tx, now, &tx->pend, "proto");
			tx->have_pend = false;
		}
		/* With hashing off, the placeholder takes the new version's size. */
		tx->placeholder_due = !tx->w_hash_on;
		break;
	case ABISA_TXR_FRAME:
		if (e->flags & ABISA_TXR_F_GAP) {
			abisa_builder_drop_partial(&tx->builder);
		}
		feed(tx, now, e->ordinal, e->sdu, e->sdu_after, e->flags, e->pos, e->ctr);
		break;
	case ABISA_TXR_SYNTH:
		if (e->flags & ABISA_TXR_F_GAP) {
			abisa_builder_drop_partial(&tx->builder);
		}
		for (uint32_t i = 0; i < e->count; i++) {
			uint32_t p = e->pos + i;

			for (uint8_t b = 0; b < tx->cfg.num_bis; b++) {
				abisa_tx_synth_sdu(e->ordinal + i, b, e->sdu[b], tx->cfg.sdu_len);
			}
			feed(tx, now, e->ordinal + i, e->sdu, e->sdu_after, e->flags, p % fpp,
			     (uint16_t)(e->ctr + p / fpp));
		}
		break;
	default:
		break;
	}
}

/* Hashes from..to-1 as hex, comma-separated: 8 digits each (version 1) or 16 (version 2). */
static void put_hashes(char *buf, size_t size, const struct abisa_unsigned *u, unsigned int from,
		       unsigned int to)
{
	const unsigned int hl = abisa_hash_len(u->version);
	size_t n = 0;

	buf[0] = '\0';
	for (unsigned int i = from; i < to && n + 2u * hl + 2u < size; i++) {
		const uint8_t *h = abisa_unsigned_hash(u, i);

		if (i > from) {
			buf[n++] = ',';
		}
		for (unsigned int k = 0; k < hl; k++) {
			snprintf(buf + n, size - n, "%02x", h[k]);
			n += 2u;
		}
	}
}

/* Hashes on a T PAY line and on each T PAYH line: version 1, and half as many in version 2. */
#define PAY_LINE_HASHES  8u
#define PAYH_LINE_HASHES 14u

static void log_pay(struct abisa_tx *tx, int64_t now, const struct abisa_unsigned *u, uint32_t ts,
		    uint16_t lag, uint32_t bid, const char *flt)
{
	const bool v2 = u->version == ABISA_VERSION_2;
	const unsigned int per_pay = v2 ? PAY_LINE_HASHES / 2u : PAY_LINE_HASHES;
	const unsigned int per_payh = v2 ? PAYH_LINE_HASHES / 2u : PAYH_LINE_HASHES;
	const unsigned int c = air(u->version, u->counter);
	unsigned int nh = (unsigned int)tx->cfg.num_bis * u->hashes_per_bis;
	unsigned int first = nh < per_pay ? nh : per_pay;
	char h[PAYH_LINE_HASHES * 9 + 1];

	put_hashes(h, sizeof(h), u, 0, first);
	log_w(tx, now, "T PAY c=%u ts=%lu lag=%04x f=%lu h=%s bid=%06lx%s%s%s", c, ul(ts),
	      (unsigned int)lag, ul(u->first_frame), h, ul(bid & 0xFFFFFFu),
	      flt != NULL ? " flt=" : "", flt != NULL ? flt : "", v2 ? " v=2" : "");
	for (unsigned int i = first; i < nh; i += per_payh) {
		unsigned int to = i + per_payh < nh ? i + per_payh : nh;

		put_hashes(h, sizeof(h), u, i, to);
		log_w(tx, now, "T PAYH c=%u i=%u h=%s", c, i, h);
	}
}

enum wr_action { WR_NONE, WR_WAIT, WR_PLACEHOLDER, WR_REPLAY, WR_PAYLOAD };

/* One writer action. Returns true if it wrote (another may follow). */
static bool write_step(struct abisa_tx *tx, int64_t now, int64_t *deadline)
{
	enum wr_action act = WR_NONE;
	struct abisa_tx_pafault *pf = &tx->paf;
	enum abisa_tx_fault_kind fk = ABISA_TXF_NONE;
	struct abisa_tx_fault_req fr = {0};
	struct abisa_unsigned u;
	uint32_t completed = 0, bit = 0, paf_seq = 0;
	uint16_t lag = 0;
	bool lag_on, frozen, slot_ok;
	int64_t slot_at;
	size_t len = 0;
	uint32_t bid = tx->cfg.broadcast_id & 0xFFFFFFu;
	uint32_t ts = (uint32_t)(now / 1000000) + tx->cfg.ts_base;
	char cr[24];
	int err;

	lock(tx);
	paf_seq = tx->paf_seq;
	slot_at = tx->wrote_any ? tx->last_write_us + (int64_t)tx->spacing_us : now;
	slot_ok = now >= slot_at;
	lag_on = tx->lag_on;
	if (pf->kind == ABISA_TXF_FREEZE && pf->active && now >= pf->until_us) {
		if (pf->any) {
			log_l(tx, now, "T FLT kind=freeze ev=end c=%s exp=alr:frozen_pa",
			      range(cr, sizeof(cr), pf->c0, pf->c1));
		} else {
			log_l(tx, now, "T FLT kind=freeze ev=end exp=alr:frozen_pa");
		}
		memset(pf, 0, sizeof(*pf));
		tx->paf_seq++;
		paf_seq = tx->paf_seq;
	}
	frozen = pf->kind == ABISA_TXF_FREEZE && pf->active;
	if (!tx->w_hash_on) {
		if (tx->placeholder_due) {
			act = slot_ok ? WR_PLACEHOLDER : WR_WAIT;
		}
	} else if (pf->kind == ABISA_TXF_REPLAY && pf->active) {
		/* The first replayed write takes the next write slot; a burst's others follow one
		 * payload period apart, and no genuine write goes between them. */
		if (pf->done > 0u && pf->next_us > slot_at) {
			slot_at = pf->next_us;
		}
		act = now >= slot_at ? WR_REPLAY : WR_WAIT;
		if (act == WR_REPLAY) {
			fr = pf->req;
		}
	} else if (tx->have_pend && !frozen) {
		act = slot_ok ? WR_PAYLOAD : WR_WAIT;
	}
	if (act == WR_PAYLOAD) {
		completed = tx->completed;
		if (pf->kind == ABISA_TXF_BADSIG || pf->kind == ABISA_TXF_BCID ||
		    pf->kind == ABISA_TXF_MALFORMED || pf->kind == ABISA_TXF_VERSION) {
			fk = pf->kind;
			fr = pf->req;
			bit = pf->bit;
		}
	}
	if (frozen) {
		*deadline = min64(*deadline, pf->until_us);
	}
	unlock(tx);

	if (act == WR_NONE) {
		return false;
	}
	if (act == WR_WAIT) {
		*deadline = min64(*deadline, slot_at);
		return false;
	}

	if (act == WR_PLACEHOLDER) {
		len = abisa_wire_placeholder(tx->w_proto, tx->cfg.num_bis, tx->w_n, tx->ad,
					    sizeof(tx->ad));
		err = tx->cfg.port->write_pa(tx->cfg.user, tx->ad, len);
		lock(tx);
		tx->last_write_us = now;
		tx->wrote_any = true;
		tx->placeholder_due = false;
		if (err == 0) {
			tx->st_writes++;
		} else {
			tx->st_errors++;
		}
		unlock(tx);
		if (err != 0) {
			log_w(tx, now, "T ERR what=pa_write err=%d ph=1", err);
		} else {
			log_w(tx, now, "T INF kind=placeholder len=%lu", ul((uint32_t)len));
		}
		return true;
	}

	if (act == WR_REPLAY) {
		uint32_t age, count, ref, n = 0;
		uint16_t c0 = 0, c1 = 0;
		bool last = false;
		const struct abisa_tx_hist *h;

		lock(tx);
		if (tx->paf_seq != paf_seq) {
			unlock(tx); /* cleared meanwhile */
			return true;
		}
		if (pf->done == 0u) {
			if (tx->hist_n < 2u) {
				memset(pf, 0, sizeof(*pf));
				tx->paf_seq++;
				unlock(tx);
				log_w(tx, now, "T FLT kind=replay ev=end why=no_history");
				return true;
			}
			/* The genuine writes stay put during the burst (none is written), so the
			 * replayed ones are counted from the history as it stands now. */
			pf->hist_ref = tx->hist_n;
			pf->age0 = fr.age < tx->hist_n - 1u ? fr.age : tx->hist_n - 1u;
			pf->count = fr.count < pf->age0 ? fr.count : pf->age0;
			if (pf->count == 0u) {
				pf->count = 1u;
			}
		}
		age = pf->age0 - pf->done;
		count = pf->count;
		ref = pf->hist_ref;
		unlock(tx);
		h = &tx->hist[(ref - 1u - age) % ABISA_TX_HIST];
		memcpy(tx->ad, h->ad, h->len);
		len = h->len;
		err = tx->cfg.port->write_pa(tx->cfg.user, tx->ad, len);
		lock(tx);
		tx->last_write_us = now;
		tx->wrote_any = true;
		if (tx->paf_seq == paf_seq) {
			if (err == 0) {
				if (!pf->any) {
					pf->c0 = h->counter;
					pf->any = true;
				}
				pf->c1 = h->counter;
			}
			pf->done++;
			pf->next_us = now + (int64_t)abisa_frames_per_window(tx->w_proto) *
						    tx->w_n * tx->cfg.sdu_interval_us;
			if (pf->done >= pf->count) {
				last = true;
				n = pf->done;
				c0 = pf->c0;
				c1 = pf->c1;
				memset(pf, 0, sizeof(*pf));
				tx->paf_seq++;
			}
		}
		if (err == 0) {
			tx->st_writes++;
		} else {
			tx->st_errors++;
		}
		unlock(tx);
		if (err != 0) {
			log_w(tx, now, "T ERR what=pa_write err=%d c=%u flt=replay", err,
			      (unsigned int)h->counter);
		} else {
			log_w(tx, now, "T PAY c=%u ts=%lu lag=%04x f=- h=- bid=%06lx flt=replay%s",
			      (unsigned int)h->counter, ul(h->timestamp),
			      (unsigned int)abisa_get_le16(&h->ad[ABISA_OFF_LAG]),
			      ul(abisa_get_le24(&h->ad[ABISA_OFF_BCAST_ID])),
			      h->ad[ABISA_OFF_VERSION] == ABISA_VERSION_2 ? " v=2" : "");
			log_w(tx, now, "T FLT kind=replay ev=apply c=%u age=%lu exp=alr:replay",
			      (unsigned int)h->counter, ul(age));
		}
		if (last && count > 1u) {
			log_w(tx, now, "T FLT kind=replay ev=end c=%s n=%lu exp=alr:replay",
			      range(cr, sizeof(cr), c0, c1), ul(n));
		}
		return true;
	}

	/* WR_PAYLOAD: stamp, sign, write. */
	u = tx->pend;
	tx->have_pend = false;
	const bool v2 = u.version == ABISA_VERSION_2;
	const unsigned int c_air = air(u.version, u.counter);

	if (v2) {
		ts = u.timestamp; /* fixed when the payload completed: it salts the hashes */
	}
	if ((int32_t)(completed - tx->pend_sdu_after) > 0) {
		uint32_t frames = completed - tx->pend_sdu_after;

		lag = (uint16_t)(frames > ABISA_LAG_MASK ? ABISA_LAG_MASK : frames);
	}
	lag = lag_on ? (uint16_t)(lag | ABISA_LAG_PRESENT) : 0u;
	{
		struct abisa_fields fl = {
			.version = u.version,
			.broadcast_id = fk == ABISA_TXF_BCID ? bid ^ 1u : bid,
			.timestamp = ts,
			.counter = u.counter,
			.lag_field = lag,
			.num_bis = tx->cfg.num_bis,
			.hashes_per_bis = u.hashes_per_bis,
		};

		len = abisa_wire_encode(&fl, u.hashes, tx->ad, sizeof(tx->ad));
	}
	if (len == 0) {
		log_w(tx, now, "T ERR what=encode_ad c=%u", c_air);
		return true;
	}
	/* Faults inside the signed region: the signature stays valid. */
	if (fk == ABISA_TXF_VERSION) {
		tx->ad[ABISA_OFF_VERSION] = fr.version;
	} else if (fk == ABISA_TXF_MALFORMED && fr.mal == ABISA_TX_MAL_B0) {
		tx->ad[ABISA_OFF_NUM_BIS] = 0;
	} else if (fk == ABISA_TXF_MALFORMED && fr.mal == ABISA_TX_MAL_N0) {
		tx->ad[ABISA_OFF_NUM_HASH] = 0;
	} else if (fk == ABISA_TXF_MALFORMED && fr.mal == ABISA_TX_MAL_BN) {
		/* B x N just over the version's limit: 44 > 43 or 22 > 21. */
		const unsigned int max = abisa_max_hashes(u.version);

		tx->ad[ABISA_OFF_NUM_HASH] = (uint8_t)((max + 1u) / tx->cfg.num_bis);
		tx->ad[ABISA_OFF_NUM_BIS] = tx->cfg.num_bis;
		if ((unsigned int)tx->ad[ABISA_OFF_NUM_BIS] * tx->ad[ABISA_OFF_NUM_HASH] <= max) {
			tx->ad[ABISA_OFF_NUM_HASH]++;
		}
	} else if (fk == ABISA_TXF_MALFORMED && fr.mal == ABISA_TX_MAL_RSV && v2) {
		tx->ad[ABISA_OFF_V2_RESERVED] = 0x01;
	}
	if (abisa_sign_ad(tx->cfg.crypto, tx->ad, len) != 0) {
		lock(tx);
		tx->st_errors++;
		unlock(tx);
		log_w(tx, now, "T ERR what=sign c=%u", c_air);
		nowrite(tx, now, &u, "error");
		return true;
	}
	/* Faults outside the signed region, or of the AD structure. */
	if (fk == ABISA_TXF_BADSIG) {
		uint32_t b = bit % (ABISA_SIG_LEN * 8u);

		tx->ad[len - ABISA_SIG_LEN + b / 8u] ^= (uint8_t)(1u << (b % 8u));
	} else if (fk == ABISA_TXF_MALFORMED) {
		switch (fr.mal) {
		case ABISA_TX_MAL_LEN_PLUS:
			tx->ad[len] = 0;
			len++;
			tx->ad[ABISA_OFF_LEN]++;
			break;
		case ABISA_TX_MAL_LEN_MINUS:
			len--;
			tx->ad[ABISA_OFF_LEN]--;
			break;
		case ABISA_TX_MAL_TRUNC:
			len -= ABISA_SIG_LEN / 2u;
			break;
		default:
			break;
		}
	}
	err = tx->cfg.port->write_pa(tx->cfg.user, tx->ad, len);

	lock(tx);
	if (err == 0) {
		tx->last_write_us = now;
		tx->wrote_any = true;
		tx->st_writes++;
		tx->last_lag = lag;
		tx->last_counter = (uint16_t)c_air;
		tx->have_last = true;
		if (fk != ABISA_TXF_NONE && pf->kind == fk && tx->paf_seq == paf_seq) {
			pf->bit += 97u;
			if (pf->left > 0u) {
				pf->left--;
			}
			if (pf->left == 0u) {
				memset(pf, 0, sizeof(*pf));
				tx->paf_seq++;
			}
		} else if (fk == ABISA_TXF_NONE && pf->kind == ABISA_TXF_FREEZE && !pf->active &&
			   tx->paf_seq == paf_seq) {
			pf->active = true;
			pf->until_us = now + (int64_t)pf->req.ms * 1000;
			pf->any = false;
			log_l(tx, now, "T FLT kind=freeze ev=apply c=%u ms=%lu exp=alr:frozen_pa",
			      c_air, ul(pf->req.ms));
			*deadline = min64(*deadline, pf->until_us);
		} else if (fk == ABISA_TXF_NONE && pf->kind == ABISA_TXF_REPLAY && !pf->active &&
			   tx->paf_seq == paf_seq) {
			pf->active = true;
		}
	} else {
		tx->st_errors++;
	}
	unlock(tx);

	if (err != 0) {
		log_w(tx, now, "T ERR what=pa_write err=%d c=%u", err, c_air);
		nowrite(tx, now, &u, "error");
		return true;
	}
	if (fk == ABISA_TXF_NONE) {
		struct abisa_tx_hist *h = &tx->hist[tx->hist_n % ABISA_TX_HIST];

		memcpy(h->ad, tx->ad, len);
		h->len = (uint16_t)len;
		h->counter = (uint16_t)c_air;
		h->timestamp = ts;
		tx->hist_n++;
	}
	log_pay(tx, now, &u, ts, lag, fk == ABISA_TXF_BCID ? bid ^ 1u : bid,
		fk == ABISA_TXF_NONE ? NULL : abisa_tx_fault_name(fk));
	switch (fk) {
	case ABISA_TXF_BADSIG:
		log_w(tx, now, "T FLT kind=badsig ev=apply c=%u bit=%lu exp=alr:signature", c_air,
		      ul(bit % (ABISA_SIG_LEN * 8u)));
		break;
	case ABISA_TXF_BCID:
		log_w(tx, now, "T FLT kind=bcid ev=apply c=%u bid=%06lx exp=alr:broadcast_id",
		      c_air, ul(bid ^ 1u));
		break;
	case ABISA_TXF_MALFORMED:
		log_w(tx, now, "T FLT kind=malformed ev=apply c=%u mk=%s len=%lu exp=alr:malformed",
		      c_air, abisa_tx_malformed_name(fr.mal), ul((uint32_t)len));
		break;
	case ABISA_TXF_VERSION:
		log_w(tx, now, "T FLT kind=version ev=apply c=%u v=%u exp=cv:unsupported", c_air,
		      (unsigned int)fr.version);
		break;
	default:
		break;
	}
	return true;
}

int64_t abisa_tx_process(struct abisa_tx *tx, int64_t now_us)
{
	int64_t deadline = ABISA_TX_NO_DEADLINE;

	if (tx == NULL || !tx->ok) {
		return deadline;
	}
	for (;;) {
		bool have;

		lock(tx);
		have = tx->ring_tail != tx->ring_head;
		if (have) {
			tx->wframe = tx->ring[tx->ring_tail & (ABISA_TX_RING - 1u)];
			tx->ring_tail++;
		}
		unlock(tx);
		if (!have) {
			break;
		}
		handle_entry(tx, now_us, &tx->wframe);
	}
	for (int i = 0; i < 4; i++) {
		if (!write_step(tx, now_us, &deadline)) {
			break;
		}
	}
	return deadline;
}

/* ------------------------------------------------------------------------ */
/* Control                                                                  */
/* ------------------------------------------------------------------------ */

int abisa_tx_init(struct abisa_tx *tx, const struct abisa_tx_cfg *cfg)
{
	if (tx == NULL) {
		return -1;
	}
	memset(tx, 0, sizeof(*tx));
	if (cfg == NULL) {
		return -1;
	}
	const struct abisa_tx_port *p = cfg->port;
	const uint8_t proto = cfg->proto != 0u ? cfg->proto : (uint8_t)ABISA_VERSION_2;
	const uint8_t n1 = cfg->hashes_per_bis != 0u ? cfg->hashes_per_bis : 4u;
	const uint8_t n2 = cfg->v2_windows_per_bis != 0u ? cfg->v2_windows_per_bis : 2u;
	struct abisa_builder_cfg bc = {
		.version = proto,
		.broadcast_id = cfg->broadcast_id & 0xFFFFFFu,
		.num_bis = cfg->num_bis,
		.hashes_per_bis = proto == ABISA_VERSION_2 ? n2 : n1,
	};

	/* Both hashes are needed: "abisa proto" may switch the version while streaming. */
	if (p == NULL || p->encode == NULL || p->send == NULL || p->write_pa == NULL ||
	    p->log == NULL || cfg->crypto == NULL || cfg->crypto->cmac4 == NULL ||
	    cfg->crypto->sha256_8 == NULL || !abisa_version_supported(proto) ||
	    cfg->crypto->ed25519_sign == NULL || cfg->sdu_len == 0u ||
	    cfg->sdu_len > ABISA_TX_MAX_SDU || cfg->sdu_interval_us == 0u ||
	    cfg->queue_depth == 0u || cfg->queue_depth > ABISA_TX_MAX_DEPTH ||
	    cfg->sent_lag >= cfg->queue_depth || cfg->ctlr_depth > 50u ||
	    cfg->slip_phase_us <= -(int32_t)cfg->sdu_interval_us ||
	    cfg->slip_phase_us >= (int32_t)cfg->sdu_interval_us ||
	    cfg->spacing_ms > ABISA_TX_MAX_SPACING_MS) {
		return -1;
	}
	if (abisa_builder_init(&tx->builder, &bc, cfg->crypto, cfg->first_counter) != 0) {
		return -1;
	}
	tx->cfg = *cfg;
	tx->cfg.broadcast_id &= 0xFFFFFFu;
	tx->cfg.proto = proto;
	tx->cfg.hashes_per_bis = n1;
	tx->cfg.v2_windows_per_bis = n2;
	tx->proto = proto;
	tx->n = bc.hashes_per_bis;
	tx->fpp = (uint16_t)(abisa_frames_per_window(proto) * tx->n);
	tx->w_proto = proto;
	tx->w_n = tx->n;
	tx->hash_on = cfg->hash_on;
	tx->w_hash_on = cfg->hash_on;
	tx->placeholder_due = !cfg->hash_on;
	tx->lag_on = cfg->lag_on;
	tx->spacing_us = cfg->spacing_ms * 1000u;
	tx->depth = cfg->queue_depth;
	tx->pay_ctr = cfg->first_counter;
	tx->gap_pending = true;
	tx->ok = true;
	return 0;
}

void abisa_tx_set_hash(struct abisa_tx *tx, int64_t now_us, bool on)
{
	if (tx == NULL || !tx->ok) {
		return;
	}
	lock(tx);
	if (tx->hash_on != on) {
		tx->hash_on = on;
		tx_gap(tx);
		if (!on && txf_needs_payloads(tx->txf.kind)) {
			log_l(tx, now_us, "T FLT kind=%s ev=end why=hash_off",
			      abisa_tx_fault_name(tx->txf.kind));
			txf_done(tx);
		}
		push_marker(tx, now_us, on ? ABISA_TXR_HASH_ON : ABISA_TXR_HASH_OFF);
		log_l(tx, now_us, "T INF kind=%s c=%u", on ? "hash_on" : "hash_off",
		      cair(tx, tx->pay_ctr));
	}
	unlock(tx);
}

int abisa_tx_set_proto(struct abisa_tx *tx, int64_t now_us, uint8_t version)
{
	if (tx == NULL || !tx->ok || !abisa_version_supported(version)) {
		return -EINVAL;
	}
	const uint8_t n = version == ABISA_VERSION_2 ? tx->cfg.v2_windows_per_bis
						      : tx->cfg.hashes_per_bis;
	struct abisa_tx_frame *e;
	int err = 0;

	lock(tx);
	if (tx->proto == version) {
		unlock(tx);
		return 0;
	}
	e = ring_reserve(tx, 0);
	if ((unsigned int)tx->cfg.num_bis * n > abisa_max_hashes(version) ||
	    (version == ABISA_VERSION_2 && n > ABISA_V2_BUILD_WINDOWS)) {
		err = -EINVAL;
	} else if (tx->txf.kind != ABISA_TXF_NONE || tx->paf.kind != ABISA_TXF_NONE ||
		   tx->suspended || tx->holding || e == NULL) {
		/* Fault positions count frames of the old version: clear them first. */
		err = -EBUSY;
	} else {
		tx->proto = version;
		tx->n = n;
		tx->fpp = (uint16_t)(abisa_frames_per_window(version) * n);
		tx_gap(tx);
		memset(e, 0, offsetof(struct abisa_tx_frame, sdu));
		e->kind = ABISA_TXR_PROTO;
		e->count = version;
		e->pos = n;
		ring_commit(tx);
		log_l(tx, now_us, "T INF kind=proto v=%u n=%u c=%u", (unsigned int)version,
		      (unsigned int)n, cair(tx, tx->pay_ctr));
	}
	unlock(tx);
	return err;
}

void abisa_tx_set_lag(struct abisa_tx *tx, int64_t now_us, bool on)
{
	if (tx == NULL || !tx->ok) {
		return;
	}
	lock(tx);
	if (tx->lag_on != on) {
		tx->lag_on = on;
		log_l(tx, now_us, "T INF kind=%s", on ? "lag_on" : "lag_off");
	}
	unlock(tx);
}

int abisa_tx_set_spacing(struct abisa_tx *tx, int64_t now_us, uint32_t ms)
{
	if (tx == NULL || !tx->ok || ms > ABISA_TX_MAX_SPACING_MS) {
		return -EINVAL;
	}
	lock(tx);
	tx->spacing_us = ms * 1000u;
	log_l(tx, now_us, "T INF kind=spacing v=%lu", ul(ms));
	wake(tx);
	unlock(tx);
	return 0;
}

void abisa_tx_set_log_frames(struct abisa_tx *tx, bool on)
{
	if (tx == NULL || !tx->ok) {
		return;
	}
	lock(tx);
	tx->log_frames = on;
	unlock(tx);
}

static bool is_pa_fault(enum abisa_tx_fault_kind k)
{
	return k >= ABISA_TXF_FREEZE && k <= ABISA_TXF_VERSION;
}

static void clear_all(struct abisa_tx *tx, int64_t now)
{
	if (tx->suspended) {
		resume(tx, now);
	}
	if (tx->holding) {
		tx->holding = false;
		tx->hold_until_us = 0;
	}
	if (tx->txf.kind == ABISA_TXF_ALTER45 && tx->txf.active) {
		char cr[24], fr[24];

		log_l(tx, now, "T FLT kind=alter45 ev=end c=%s f=%s why=clear exp=alr:altered",
		      range(cr, sizeof(cr), cair(tx, tx->txf.c0), cair(tx, tx->pay_ctr)),
		      range(fr, sizeof(fr), tx->txf.f0, tx->txf.f1));
	}
	if (tx->paf.kind == ABISA_TXF_FREEZE && tx->paf.active) {
		log_l(tx, now, "T FLT kind=freeze ev=end why=clear");
	}
	if (tx->paf.kind == ABISA_TXF_REPLAY && tx->paf.active && tx->paf.req.count > 1u) {
		log_l(tx, now, "T FLT kind=replay ev=end n=%lu why=clear", ul(tx->paf.done));
	}
	txf_done(tx);
	memset(&tx->paf, 0, sizeof(tx->paf));
	tx->paf_seq++;
	log_l(tx, now, "T FLT kind=clear ev=apply");
	wake(tx);
	/* The TX side refills at its next tick; control calls never send. */
}

int abisa_tx_fault(struct abisa_tx *tx, int64_t now_us, const struct abisa_tx_fault_req *req)
{
	if (tx == NULL || !tx->ok || req == NULL) {
		return -EINVAL;
	}
	struct abisa_tx_fault_req r = *req;
	char extra[48] = "";
	int err;

	lock(tx);
	err = abisa_tx_fault_check(&r, tx->proto, tx->cfg.num_bis, tx->n);
	if (err != 0) {
		unlock(tx);
		return err;
	}
	if (r.kind == ABISA_TXF_CLEAR) {
		clear_all(tx, now_us);
		unlock(tx);
		return 0;
	}
	if (is_pa_fault(r.kind)) {
		if (tx->paf.kind != ABISA_TXF_NONE) {
			unlock(tx);
			return -EBUSY;
		}
		memset(&tx->paf, 0, sizeof(tx->paf));
		tx->paf.kind = r.kind;
		tx->paf.req = r;
		tx->paf.left = r.n;
		tx->paf.bit = 5u;
		tx->paf_seq++;
		wake(tx);
	} else {
		if (tx->txf.kind != ABISA_TXF_NONE) {
			unlock(tx);
			return -EBUSY;
		}
		txf_done(tx);
		tx->txf.kind = r.kind;
		tx->txf.req = r;
		tx->txf.target = -1;
		tx->txf.left = r.n;
		if (r.kind == ABISA_TXF_ALTER45) {
			uint64_t pay_us = (uint64_t)FPP(tx) * tx->cfg.sdu_interval_us;

			tx->txf.left = (uint32_t)(((uint64_t)r.ms * 1000u + pay_us - 1u) / pay_us);
		}
	}
	switch (r.kind) {
	case ABISA_TXF_ALTER:
		if (r.window >= 0) {
			snprintf(extra, sizeof(extra), " n=%lu w=%ld", ul(r.n), (long)r.window);
		} else {
			snprintf(extra, sizeof(extra), " n=%lu w=rot", ul(r.n));
		}
		break;
	case ABISA_TXF_ALTER45:
	case ABISA_TXF_FREEZE:
	case ABISA_TXF_SUSPEND:
		snprintf(extra, sizeof(extra), " ms=%lu", ul(r.ms));
		break;
	case ABISA_TXF_SLIP_PAIR:
		snprintf(extra, sizeof(extra), " n=%lu ms=%lu slip=%s", ul(r.n), ul(r.ms),
			 r.early ? "early" : "late");
		break;
	case ABISA_TXF_REPLAY:
		if (r.count > 1u) {
			snprintf(extra, sizeof(extra), " age=%lu n=%lu", ul(r.age), ul(r.count));
		} else {
			snprintf(extra, sizeof(extra), " age=%lu", ul(r.age));
		}
		break;
	case ABISA_TXF_MALFORMED:
		snprintf(extra, sizeof(extra), " n=%lu mk=%s", ul(r.n),
			 abisa_tx_malformed_name(r.mal));
		break;
	case ABISA_TXF_VERSION:
		snprintf(extra, sizeof(extra), " n=%lu v=%u", ul(r.n), (unsigned int)r.version);
		break;
	case ABISA_TXF_EXTRA:
		snprintf(extra, sizeof(extra), " n=%lu at=%s", ul(r.n), r.mid ? "mid" : "start");
		break;
	default:
		snprintf(extra, sizeof(extra), " n=%lu", ul(r.n));
		break;
	}
	log_l(tx, now_us, "T FLT kind=%s ev=arm%s", abisa_tx_fault_name(r.kind), extra);
	unlock(tx);
	return 0;
}

void abisa_tx_get_status(struct abisa_tx *tx, struct abisa_tx_status *st)
{
	if (st == NULL) {
		return;
	}
	memset(st, 0, sizeof(*st));
	if (tx == NULL || !tx->ok) {
		return;
	}
	lock(tx);
	st->started = tx->started;
	st->hash_on = tx->hash_on;
	st->lag_on = tx->lag_on;
	st->log_frames = tx->log_frames;
	st->suspended = tx->suspended;
	st->spacing_ms = tx->spacing_us / 1000u;
	st->broadcast_id = tx->cfg.broadcast_id;
	st->num_bis = tx->cfg.num_bis;
	st->proto = tx->proto;
	st->hashes_per_bis = tx->n;
	st->frames_per_payload = tx->fpp;
	st->depth = tx->depth;
	st->in_flight = (uint8_t)in_flight(tx);
	st->next_ordinal = tx->next_ordinal;
	st->queued = tx->queued;
	st->completed = tx->completed;
	st->building_counter = tx->pay_ctr;
	st->have_last = tx->have_last;
	st->last_counter = tx->last_counter;
	st->last_lag = tx->last_lag;
	st->writes = tx->st_writes;
	st->nowrites = tx->st_nowrite;
	st->frames = tx->st_frames;
	st->extra = tx->st_extra;
	st->skipped = tx->st_skipped;
	st->altered = tx->st_altered;
	st->overflows = tx->st_overflow;
	st->errors = tx->st_errors;
	st->null_events = tx->mon_reported;
	st->slips_injected = tx->st_slips_inj;
	st->txf = tx->txf.kind;
	st->txf_active = tx->txf.active || tx->suspended || tx->holding;
	st->paf = tx->paf.kind;
	st->paf_active = tx->paf.active;
	unlock(tx);
}

/* Payloads started in s seconds, one per period_us: rounded up, plus one for the phase. */
static uint64_t resume_payloads(uint64_t s, uint32_t period_us)
{
	return period_us != 0 ? (s * 1000000u + period_us - 1u) / period_us + 1u : 0u;
}

uint32_t abisa_tx_resume_max_gap_s(uint32_t period_us)
{
	/* resume_payloads(gap + LATE) + SLACK <= MAX_JUMP, i.e. ceil((gap + LATE) / period) <= n. */
	uint64_t n = ABISA_TX_RESUME_MAX_JUMP - ABISA_TX_RESUME_SLACK - 1u;
	uint64_t s = n * period_us / 1000000u;

	return s > ABISA_TX_RESUME_LATE_S ? (uint32_t)(s - ABISA_TX_RESUME_LATE_S) : 0u;
}

void abisa_tx_resume_limits(uint32_t ts_now, uint16_t ctr_now, uint32_t gap_s, uint32_t period_us,
			   uint32_t *ts_limit, uint16_t *ctr_limit)
{
	/* A shorter gap only makes the next save come sooner: abisa_tx_resume_due() reads it back
	 * from ts_limit. */
	uint32_t max_gap = abisa_tx_resume_max_gap_s(period_us);
	uint32_t gap = gap_s < max_gap ? gap_s : max_gap;
	uint64_t n = resume_payloads((uint64_t)gap + ABISA_TX_RESUME_LATE_S, period_us);

	*ts_limit = ts_now + gap + ABISA_TX_RESUME_LATE_S + 1u;
	*ctr_limit = (uint16_t)(ctr_now + n + ABISA_TX_RESUME_SLACK);
}

int abisa_tx_resume_due(uint32_t ts_now, uint16_t ctr_now, uint32_t ts_limit, uint16_t ctr_limit,
		       uint32_t period_us)
{
	/*
	 * Not due at one check leaves, at the end of the next check's save (at
	 * most LATE + 1 s later), at least one second and one counter value
	 * before the limits: the clock moves on by at most LATE + 1 s and the
	 * counter by resume_payloads(LATE + 1) plus the faults' share.
	 */
	int64_t keep = (int64_t)resume_payloads(ABISA_TX_RESUME_LATE_S + 1u, period_us) +
		       ABISA_TX_RESUME_SLACK / 2u;
	int due = 0;

	if ((int32_t)(ts_limit - ts_now) <= (int32_t)(ABISA_TX_RESUME_LATE_S + 1u)) {
		due |= ABISA_TX_RESUME_DUE_TIME;
	}
	if ((int16_t)(uint16_t)(ctr_limit - ctr_now) <= keep) {
		due |= ABISA_TX_RESUME_DUE_CTR;
	}
	return due;
}

uint32_t abisa_tx_resume_gap(uint32_t n, uint32_t max_s)
{
	static const uint32_t first[] = {10u, 60u, 300u};
	uint32_t gap = n < sizeof(first) / sizeof(first[0]) ? first[n] : max_s;

	return gap < max_s ? gap : max_s;
}

void abisa_tx_resume_keep_ahead(uint32_t *ts_limit, uint16_t *ctr_limit, uint32_t ts_old,
			       uint16_t ctr_old)
{
	if ((int32_t)(*ts_limit - ts_old) < 0) {
		*ts_limit = ts_old;
	}
	if ((int16_t)(uint16_t)(*ctr_limit - ctr_old) < 0) {
		*ctr_limit = ctr_old;
	}
}

void abisa_tx_resume_encode(uint32_t ts_limit, uint16_t ctr_limit, uint32_t seq,
			   uint8_t rec[ABISA_TX_RESUME_REC_LEN])
{
	const uint32_t w[3] = {ts_limit, (uint32_t)ctr_limit | (ABISA_TX_RESUME_REC_VER << 16), seq};

	for (unsigned int i = 0; i < ABISA_TX_RESUME_REC_LEN; i++) {
		rec[i] = (uint8_t)(w[i / 4u] >> (8u * (i % 4u)));
	}
}

int abisa_tx_resume_decode(const uint8_t *rec, size_t len, uint32_t *ts_limit, uint16_t *ctr_limit,
			  uint16_t *version, uint32_t *seq)
{
	uint32_t ts, w1;

	if (rec == NULL || len < 8u) {
		return -EINVAL;
	}
	ts = (uint32_t)rec[0] | (uint32_t)rec[1] << 8 | (uint32_t)rec[2] << 16 |
	     (uint32_t)rec[3] << 24;
	w1 = (uint32_t)rec[4] | (uint32_t)rec[5] << 8 | (uint32_t)rec[6] << 16 |
	     (uint32_t)rec[7] << 24;
	*version = (uint16_t)(w1 >> 16);
	*seq = 0;
	if (*version == 0u) {
		return -EINVAL;
	}
	if (*version == 1u) {
		/* The values at the save: the limits of that build (1800 s, 3 s late, 1000 slack). */
		*ts_limit = ts + 1800u + 3u + 1u;
		*ctr_limit = (uint16_t)(w1 + 10016u);
		return 0;
	}
	*ts_limit = ts;
	*ctr_limit = (uint16_t)w1;
	if (*version >= 3u && len >= 12u) {
		*seq = (uint32_t)rec[8] | (uint32_t)rec[9] << 8 | (uint32_t)rec[10] << 16 |
		       (uint32_t)rec[11] << 24;
	}
	return 0;
}
