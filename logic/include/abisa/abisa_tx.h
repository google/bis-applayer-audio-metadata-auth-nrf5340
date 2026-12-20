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
 * The broadcaster engine: controller-clocked frame production, ABISA payload
 * building, PA writes and fault injection (see docs/broadcaster.md). The
 * Zephyr app and the host simulator drive the same code.
 *
 * Portable C99: no Zephyr, no heap, no clock calls (time is an argument in
 * microseconds), deterministic for a given sequence of calls.
 *
 * Two sides, which may run in different threads:
 *
 * - The TX side clocks audio by the controller. abisa_tx_start() prefills the
 *   controller queue; abisa_tx_on_sent() is called once per completed frame
 *   slot (one SDU per BIS) and tops the queue up again; abisa_tx_tick() keeps
 *   time while the queue is intentionally empty and runs the fault timers.
 *   The TX side encodes (port->encode), sends (port->send) and records each
 *   frame that is to be hashed in a ring. It never calls crypto.
 *
 * - The writer side, abisa_tx_process(), drains that ring into the payload
 *   builder (AES-CMAC for version 1 payloads, SHA-256 for version 2), keeps
 *   the newest completed payload, and when the write spacing allows, stamps
 *   the lag, signs (Ed25519) and writes the PA (port->write_pa). Every crypto
 *   call happens here, in one thread.
 *
 * The engine builds payload version 2 (10-frame windows, salted SHA-256) or
 * version 1 (5-frame windows, AES-CMAC); abisa_tx_set_proto() switches
 * between them while it streams (the broadcaster's "abisa proto").
 *
 * Shared state is guarded by port->lock/unlock (optional; NULL when one
 * thread drives everything, as in the simulator). The engine never holds the
 * lock while it signs, hashes or calls write_pa; it does hold it while it
 * calls encode and send, so those must not call back into the engine.
 */
#ifndef ABISA_TX_H
#define ABISA_TX_H

#include <stdbool.h>
#include <stdint.h>

#include "abisa/abisa_builder.h"
#include "abisa/abisa_crypto.h"
#include "abisa/abisa_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef ABISA_TX_RING
#define ABISA_TX_RING 64u    /* frames queued from the TX side to the writer, power of 2 */
#endif
#ifndef ABISA_TX_MAX_SDU
#define ABISA_TX_MAX_SDU 60u /* octets per SDU (16_2_1 uses 40) */
#endif
#ifndef ABISA_TX_HIST
#define ABISA_TX_HIST 32u    /* signed payloads kept for replay */
#endif
#define ABISA_TX_MAX_DEPTH 3u
#define ABISA_TX_MAX_SKIP 20u  /* frames one "skip" encodes in a single slot */
#define ABISA_TX_MAX_REPLAY 25u /* payloads one "replay" writes in a row */
#define ABISA_TX_LOG_MAX 168u
#define ABISA_TX_NO_DEADLINE INT64_MAX

/* ---- Port: what the app (or the simulator) provides ---- */

struct abisa_tx_port {
	/*
	 * TX side, lock held. Encode frame `ordinal` of BIS `bis` into out
	 * (len octets). Ordinals only increase, but may jump (skipped frames
	 * are hashed with their own content and need no encoding). Returns 0
	 * on success; on failure the engine sends zeros.
	 */
	int (*encode)(void *user, uint32_t ordinal, uint8_t bis, uint8_t *out, uint16_t len);
	/*
	 * TX side, lock held. Hand one frame slot to the controller: one SDU
	 * per BIS, in BIS order (time-of-arrival mode). Returns 0 on success.
	 */
	int (*send)(void *user, const struct abisa_buf *sdus, uint8_t num_bis);
	/*
	 * Writer side, lock not held. Make the PA data the BASE followed by
	 * this ABISA AD (length octet first); len 0 means no ABISA AD. With the
	 * "malformed trunc" fault the AD's length octet claims more octets than
	 * len: the PA data must then end with exactly these len octets.
	 * Returns 0 on success.
	 */
	int (*write_pa)(void *user, const uint8_t *ad, size_t len);
	/*
	 * Either side, lock held or not. One log line in docs/log_format.md
	 * format without the uptime prefix and newline, e.g. "T PAY c=1 ...".
	 * now_us is the engine's time for the event.
	 */
	void (*log)(void *user, int64_t now_us, const char *line);
	/* Optional, lock held: the writer has new work (frames, a command). */
	void (*wake_writer)(void *user);
	/* Optional: guard shared state (NULL when single-threaded). */
	void (*lock)(void *user);
	void (*unlock)(void *user);
	/* Optional: CPU load in percent for T STAT, or negative if unknown. */
	int (*cpu_percent)(void *user);
};

struct abisa_tx_cfg {
	const struct abisa_tx_port *port;
	void *user;                       /* passed to every port call */
	const struct abisa_crypto *crypto; /* cmac4, sha256_8 and ed25519_sign, writer side only */
	uint32_t broadcast_id;            /* 24-bit BAP Broadcast_ID */
	uint8_t num_bis;                  /* B, 1..ABISA_MAX_BIS */
	uint8_t proto;                    /* payload version to start with: ABISA_VERSION_1 or
					   * ABISA_VERSION_2 (0 selects version 2) */
	uint8_t hashes_per_bis;           /* N of version 1 payloads, B x N <= 43 (0 selects 4) */
	uint8_t v2_windows_per_bis;       /* N of version 2 payloads, B x N <= 21 (0 selects 2) */
	uint16_t sdu_len;                 /* octets per SDU, <= ABISA_TX_MAX_SDU */
	uint32_t sdu_interval_us;         /* 10000 */
	uint8_t queue_depth;              /* SDUs kept queued in the controller, 2..3 */
	uint8_t sent_lag;                 /* SDUs whose completion the controller keeps back
					   * while it has nothing to send: 0, or 1 where an
					   * SDU's completion comes only once the next SDU is
					   * sent; < queue_depth */
	uint8_t ctlr_depth;               /* SDUs the controller still sends after their
					   * completions (its own pipeline), <= 50: late slips
					   * and suspends hold that much longer so that their
					   * empty events reach the air */
	int32_t slip_phase_us;            /* where a late slip's refill lands: this long
					   * after (ctlr_depth + n) intervals from the drain
					   * completion, |x| < sdu_interval_us. +interval/2
					   * when completions come right after their event,
					   * -interval/2 when they come right before one */
	uint32_t spacing_ms;              /* minimum time between PA writes, e.g. 100 */
	uint16_t first_counter;           /* counter of the first payload (version 2 sends its
					   * low 8 bits) */
	uint32_t ts_base;                 /* added to uptime seconds for the timestamp */
	bool hash_on;                     /* start with hashing on */
	bool lag_on;                      /* start with the lag-present bit set */
};

/* ---- Faults ---- */

enum abisa_tx_fault_kind {
	ABISA_TXF_NONE = 0,
	/* frame faults (TX side): one at a time */
	ABISA_TXF_ALTER,      /* n payloads, window w (or rotating) */
	ABISA_TXF_ALTER45,    /* ms */
	ABISA_TXF_EXTRA,      /* n frames, at the boundary or mid-payload */
	ABISA_TXF_SKIP,       /* n >= 3 frames */
	ABISA_TXF_SKIPPAY,    /* n payloads */
	ABISA_TXF_SUSPEND,    /* ms, at payload position pos */
	ABISA_TXF_SLIP_LATE,  /* n = 1..2 events */
	ABISA_TXF_SLIP_EARLY, /* n = 1..2 frames */
	ABISA_TXF_SLIP_PAIR,  /* 2 slips of kind early/late, ms apart */
	/* PA faults (writer side): one at a time */
	ABISA_TXF_FREEZE,     /* ms */
	ABISA_TXF_REPLAY,     /* count payloads in a row, from age back */
	ABISA_TXF_BADSIG,     /* n payloads */
	ABISA_TXF_BCID,       /* n payloads */
	ABISA_TXF_MALFORMED,  /* kind, n payloads */
	ABISA_TXF_VERSION,    /* version, n payloads */
	/* both */
	ABISA_TXF_CLEAR,
	ABISA_TXF_KIND_COUNT
};

enum abisa_tx_malformed {
	ABISA_TX_MAL_LEN_PLUS = 0, /* "len+1": one octet appended, length octet + 1 */
	ABISA_TX_MAL_LEN_MINUS,    /* "len-1": last octet removed, length octet - 1 */
	ABISA_TX_MAL_B0,           /* "b0": B = 0 (signed over it) */
	ABISA_TX_MAL_N0,           /* "n0": N = 0 (signed over it) */
	ABISA_TX_MAL_BN,           /* "bn": B x N over its limit, 44 or 22 (signed over it) */
	ABISA_TX_MAL_TRUNC,        /* "trunc": length octet intact, last 32 octets missing */
	ABISA_TX_MAL_RSV,          /* "rsv": version 2, reserved octet = 0x01 (signed over it) */
	ABISA_TX_MAL_COUNT
};

struct abisa_tx_fault_req {
	enum abisa_tx_fault_kind kind;
	uint32_t n;      /* payloads or frames, see the kinds; 0 selects the default */
	int32_t window;  /* alter: fixed window 0..N-1, or -1 to rotate */
	uint32_t ms;     /* alter45, freeze, suspend: duration; slip pair: spacing */
	uint32_t age;    /* replay: written payloads back, default 10 */
	uint32_t count;  /* replay: stored payloads written in a row, default 1 */
	uint8_t version; /* version: the version octet to send, neither 1 nor 2 */
	enum abisa_tx_malformed mal;
	bool mid;        /* extra: in the middle of the payload instead of at its start */
	bool early;      /* slip pair: early slips (else late) */
	int32_t pos;     /* suspend, slips: payload position to act at, -1 default */
};

/* ---- Internal state: allocate struct abisa_tx, don't use its fields ---- */

enum abisa_tx_frame_kind {
	ABISA_TXR_FRAME = 0, /* a frame to hash (sdu[] holds its hashed content) */
	ABISA_TXR_SYNTH,     /* `count` hashed-but-never-sent frames, content from the ordinal */
	ABISA_TXR_GAP,       /* audio gap: drop the partial payload */
	ABISA_TXR_HASH_OFF,  /* hashing turned off */
	ABISA_TXR_HASH_ON,   /* hashing turned on */
	ABISA_TXR_PROTO,     /* payload version changed: count = version, pos = N */
};

#define ABISA_TXR_F_NO_WRITE 0x01u /* payloads completed by these frames are never written */
#define ABISA_TXR_F_GAP      0x02u /* drop the partial payload before this frame */

struct abisa_tx_frame {
	uint32_t ordinal;
	uint32_t sdu_after; /* frame slots that must complete before it is out */
	uint16_t count;     /* SYNTH: frames in the run */
	uint16_t ctr;       /* counter the TX side expects for its payload */
	uint8_t kind;
	uint8_t flags;
	uint8_t pos;        /* position in its payload, 0..frames per payload - 1 */
	uint8_t sdu[ABISA_MAX_BIS][ABISA_TX_MAX_SDU];
};

struct abisa_tx_txfault {
	enum abisa_tx_fault_kind kind; /* NONE when idle */
	bool active;
	struct abisa_tx_fault_req req;
	uint32_t left;       /* payloads or frames still to do */
	uint32_t rot;        /* alter: rotation */
	int32_t target;      /* alter: position to alter in the current payload, -1 none */
	uint16_t c0, c1;     /* counters affected */
	uint32_t f0, f1;     /* frame ordinals affected */
	bool any;
	int64_t t_next;      /* slip pair: when the second slip is due */
	uint8_t pairs_left;
	uint32_t n_done;
};

struct abisa_tx_pafault {
	enum abisa_tx_fault_kind kind;
	bool active;
	struct abisa_tx_fault_req req;
	uint32_t left;
	int64_t until_us;    /* freeze */
	uint16_t c0, c1;
	bool any;
	uint32_t bit;        /* badsig: rotating bit */
	/* replay, set at the first replayed write: genuine writes stored then, the age of the first
	 * one replayed (age, or less if fewer are stored), the count (at most that age), the
	 * writes done, and when the next one is due (one payload period after the last) */
	uint32_t hist_ref;
	uint32_t age0;
	uint32_t count;
	uint32_t done;
	int64_t next_us;
};

struct abisa_tx_hist {
	uint16_t len;
	uint16_t counter;
	uint32_t timestamp;
	uint8_t ad[ABISA_MAX_AD_SIZE];
};

struct abisa_tx {
	struct abisa_tx_cfg cfg;
	bool ok;

	/* settings (shared) */
	bool hash_on;
	bool lag_on;
	bool log_frames;
	uint32_t spacing_us;
	uint8_t proto;        /* payload version the TX side counts frames for */
	uint8_t n;            /* its N */
	uint16_t fpp;         /* frames per payload: 5N (version 1) or 10N (version 2) */

	/* TX side */
	bool started;
	uint32_t next_ordinal;
	uint32_t queued;      /* frame slots handed to the controller */
	uint32_t completed;   /* frame slots the controller completed */
	uint8_t depth;
	uint16_t pos;         /* payload position of the next hashed frame */
	uint16_t pay_ctr;     /* counter of the payload being built */
	bool gap_pending;
	bool suspended;
	int64_t resume_us;
	bool holding;         /* late slip: refills withheld */
	uint8_t hold_n;
	int64_t hold_until_us; /* 0 while the queue still drains */
	int64_t hold_since_us; /* when the refills stopped */
	struct abisa_tx_txfault txf;
	int64_t next_stat_us;
	uint32_t sent_ord[16]; /* ordinal carried by frame slot i (i & 15) */

	/* TX slip monitor */
	bool mon_have;
	uint32_t mon_anchor;
	uint32_t mon_idx;
	int32_t mon_off;      /* NULL events seen so far (minus flushed SDUs) */
	int32_t mon_prev;
	int32_t mon_reported;
	uint32_t mon_bad;     /* reads that weren't a plausible anchor step */

	/* ring, TX side to writer */
	struct abisa_tx_frame ring[ABISA_TX_RING];
	uint32_t ring_head;   /* written by the TX side */
	uint32_t ring_tail;   /* read by the writer */

	/* writer side */
	struct abisa_builder builder;
	uint8_t w_proto;      /* payload version the writer builds */
	uint8_t w_n;
	bool w_hash_on;
	bool have_pend;
	struct abisa_unsigned pend;
	uint32_t pend_sdu_after;
	bool placeholder_due;
	bool wrote_any;
	int64_t last_write_us;
	struct abisa_tx_pafault paf;
	uint32_t paf_seq;     /* incremented on PA fault arm/clear to guard unlocked writes */
	struct abisa_tx_hist hist[ABISA_TX_HIST];
	uint32_t hist_n;      /* genuine payloads written (index = n % ABISA_TX_HIST) */
	struct abisa_tx_frame wframe;
	uint8_t ad[ABISA_MAX_AD_SIZE + 2];

	/* statistics */
	uint32_t st_frames;   /* frame slots sent */
	uint32_t st_hashed;
	uint32_t st_extra;
	uint32_t st_skipped;  /* hashed, never sent */
	uint32_t st_altered;
	uint32_t st_writes;
	uint32_t st_nowrite;  /* completed payloads never written */
	uint32_t st_overflow;
	uint32_t st_errors;
	uint32_t st_slips_inj;
	uint16_t last_lag;
	uint16_t last_counter;
	bool have_last;

	char lbuf[ABISA_TX_LOG_MAX]; /* log scratch, lock held */
	char wbuf[ABISA_TX_LOG_MAX]; /* log scratch, writer without the lock */
};

/* ---- API ---- */

/* Returns 0, or -1 if the configuration is invalid. */
int abisa_tx_init(struct abisa_tx *tx, const struct abisa_tx_cfg *cfg);

/* TX side: start streaming; prefills the controller queue. */
int abisa_tx_start(struct abisa_tx *tx, int64_t now_us);

/*
 * TX side: the controller completed one frame slot (for B > 1, call it once
 * per slot, e.g. on BIS 0's sent callback). Tops the queue up again.
 */
void abisa_tx_on_sent(struct abisa_tx *tx, int64_t now_us);

/*
 * TX side: call at least every 10ms, and at the returned time. Resumes
 * after suspends and injected late slips, refills after a send error, runs
 * slip-pair timers and emits T STAT every 10 s. Returns the time (us) it
 * needs to be called next.
 */
int64_t abisa_tx_tick(struct abisa_tx *tx, int64_t now_us);

/*
 * TX side, optional: the TX slip monitor. Call right after
 * abisa_tx_on_sent() with the BIG anchor point (us) of the last transmitted
 * SDU (bt_bap_stream_get_tx_sync()), every completion or every few. A step
 * that holds more events than completed SDUs is logged as T SLIP src=mon.
 */
void abisa_tx_tx_sync(struct abisa_tx *tx, int64_t now_us, uint32_t anchor_us);

/*
 * Writer side: hash the recorded frames, keep the newest completed payload,
 * and write it (stamp lag, sign, port->write_pa) once the spacing allows.
 * Makes every crypto call. Returns the time (us) it needs to run again, or
 * ABISA_TX_NO_DEADLINE if only new frames (port->wake_writer) give it work.
 */
int64_t abisa_tx_process(struct abisa_tx *tx, int64_t now_us);

/* ---- Control, from any thread ---- */

void abisa_tx_set_hash(struct abisa_tx *tx, int64_t now_us, bool on);
/*
 * Switch the payload version (ABISA_VERSION_1 or ABISA_VERSION_2) while
 * streaming: the payload being built is dropped and the next frame starts
 * one of the new version; the counter carries on. Returns 0, -22 for another
 * version or an N the builder can't take, or -16 (busy) while a fault is
 * armed or active (their positions count frames of the old version).
 */
int abisa_tx_set_proto(struct abisa_tx *tx, int64_t now_us, uint8_t version);
void abisa_tx_set_lag(struct abisa_tx *tx, int64_t now_us, bool on);
int abisa_tx_set_spacing(struct abisa_tx *tx, int64_t now_us, uint32_t ms);
void abisa_tx_set_log_frames(struct abisa_tx *tx, bool on);

/*
 * Arm a fault (or clear them all). Returns 0, -EINVAL-like -22 for bad
 * parameters, or -16 (busy) if a fault of the same side is armed or active.
 */
int abisa_tx_fault(struct abisa_tx *tx, int64_t now_us, const struct abisa_tx_fault_req *req);

/*
 * Parse the words after "abisa fault", e.g. {"alter", "2", "3"}. On error
 * returns negative and writes a message into err.
 */
int abisa_tx_fault_parse(int argc, char **argv, struct abisa_tx_fault_req *req, char *err,
			size_t err_size);

/* One line of usage for the fault commands. */
const char *abisa_tx_fault_usage(void);

const char *abisa_tx_fault_name(enum abisa_tx_fault_kind kind);
const char *abisa_tx_malformed_name(enum abisa_tx_malformed mal);

struct abisa_tx_status {
	bool started;
	bool hash_on;
	bool lag_on;
	bool log_frames;
	bool suspended;
	uint32_t spacing_ms;
	uint32_t broadcast_id;
	uint8_t num_bis;
	uint8_t proto;             /* payload version being built: 1 or 2 */
	uint8_t hashes_per_bis;    /* its N */
	uint16_t frames_per_payload; /* 5N or 10N */
	uint8_t depth;
	uint8_t in_flight;
	uint32_t next_ordinal;
	uint32_t queued;
	uint32_t completed;
	uint16_t building_counter; /* counter of the payload being built (16 bits; version 2
				    * sends the low 8) */
	bool have_last;
	uint16_t last_counter;     /* last payload written, as sent */
	uint16_t last_lag;         /* its raw lag field */
	uint32_t writes;
	uint32_t nowrites;
	uint32_t frames;
	uint32_t extra;
	uint32_t skipped;
	uint32_t altered;
	uint32_t overflows;
	uint32_t errors;
	int32_t null_events;       /* from the TX slip monitor */
	uint32_t slips_injected;
	enum abisa_tx_fault_kind txf; /* frame fault armed or active */
	bool txf_active;
	enum abisa_tx_fault_kind paf; /* PA fault armed or active */
	bool paf_active;
};

void abisa_tx_get_status(struct abisa_tx *tx, struct abisa_tx_status *st);

/*
 * The frame digest of T FRM lines: CRC-32 (IEEE 802.3, reflected, as in
 * zlib) of the SDU as sent on air.
 */
uint32_t abisa_tx_crc32(const uint8_t *p, size_t len);

/*
 * Restarts with a fixed Broadcast ID. A receiver remembers the newest
 * timestamp and counter per Broadcast ID, so a broadcaster that keeps its ID
 * must never go back across a restart. It saves limits: bounds that nothing
 * it sends before its next save will reach. After a restart it starts at the
 * saved limits, whatever firmware wrote them.
 *
 * abisa_tx_resume_limits(): the limits for a save at timestamp ts_now, with
 * ctr_now the counter of the payload being built, when the next save is due
 * gap_s later: ts_limit = ts_now + gap_s + ABISA_TX_RESUME_LATE_S + 1, and
 * ctr_limit the counter gap_s + ABISA_TX_RESUME_LATE_S seconds of payloads (one
 * per period_us) ahead, plus ABISA_TX_RESUME_SLACK payloads for faults (skip,
 * skippay) that move the counter ahead of the clock.
 *
 * abisa_tx_resume_due(), to be checked often (the firmware: every 250ms): whether to save
 * now, because the gap has passed (ABISA_TX_RESUME_DUE_TIME) or faults have
 * used up half the slack (ABISA_TX_RESUME_DUE_CTR); 0 if not. The limits hold
 * as long as each check, and the save it starts, end within
 * ABISA_TX_RESUME_LATE_S + 1 s of the previous check, and faults move the
 * counter by at most ABISA_TX_RESUME_SLACK / 2 in that time.
 */
#define ABISA_TX_RESUME_LATE_S   4u
#define ABISA_TX_RESUME_SLACK    64u
#define ABISA_TX_RESUME_MAX_JUMP 30000u /* well inside the 2^15 a 16-bit counter reads as forward */
#define ABISA_TX_RESUME_DUE_TIME 1
#define ABISA_TX_RESUME_DUE_CTR  2

void abisa_tx_resume_limits(uint32_t ts_now, uint16_t ctr_now, uint32_t gap_s, uint32_t period_us,
			   uint32_t *ts_limit, uint16_t *ctr_limit);
int abisa_tx_resume_due(uint32_t ts_now, uint16_t ctr_now, uint32_t ts_limit, uint16_t ctr_limit,
		       uint32_t period_us);

/* The longest gap_s whose counter allowance stays within ABISA_TX_RESUME_MAX_JUMP. */
uint32_t abisa_tx_resume_max_gap_s(uint32_t period_us);

/*
 * The gap after the n-th save of a boot (n = 0: the boot save): 10, 60 and
 * 300 s, then max_s; never more than max_s. Short boots thus move the limits
 * on by little.
 */
uint32_t abisa_tx_resume_gap(uint32_t n, uint32_t max_s);

/* New limits never go below those in force (ts as signed 32-bit, ctr as 16-bit serial numbers). */
void abisa_tx_resume_keep_ahead(uint32_t *ts_limit, uint16_t *ctr_limit, uint32_t ts_old,
			       uint16_t ctr_old);

/*
 * The record in flash, little-endian: timestamp limit (4 octets), counter
 * limit (2), version (2), then from version 3 a save sequence number (4) that
 * makes every record differ from the last (flash stores skip identical ones)
 * and counts the saves over the device's life.
 * - Version 1 (the first resume build) held the values at the save, saved every 1800 s at 5
 *   payloads/s: decoded as the limits that build allowed, +1804 s and +10016.
 * - Versions 2 and up keep the limits in their first 6 octets, so older firmware still reads them.
 */
#define ABISA_TX_RESUME_REC_LEN 12u
#define ABISA_TX_RESUME_REC_VER 3u

void abisa_tx_resume_encode(uint32_t ts_limit, uint16_t ctr_limit, uint32_t seq,
			   uint8_t rec[ABISA_TX_RESUME_REC_LEN]);
/* 0 and the limits (seq 0 before version 3), or -EINVAL for a record it can't read. */
int abisa_tx_resume_decode(const uint8_t *rec, size_t len, uint32_t *ts_limit, uint16_t *ctr_limit,
			  uint16_t *version, uint32_t *seq);

/*
 * The periodic advertising interval, for the broadcaster's "abisa pa" setting
 * (abisa_tx_pa.c). Bluetooth counts it in units of 1.25ms (the interval of
 * HCI LE Set Periodic Advertising Parameters, and of the SyncInfo receivers
 * sync with), so milliseconds round to the nearest unit: 100ms is 80 units,
 * 102ms becomes 102.5ms (82).
 */
#define ABISA_TX_PA_UNIT_US 1250u
#define ABISA_TX_PA_MIN_MS  10u
#define ABISA_TX_PA_MAX_MS  1000u

/* Whole milliseconds to units, rounded to the nearest. */
uint16_t abisa_tx_pa_units(uint32_t ms);

/*
 * Milliseconds with up to 2 decimals ("100", "55", "102.5") to units.
 * Returns 0, or -EINVAL if s isn't such a number or lies outside
 * ABISA_TX_PA_MIN_MS..ABISA_TX_PA_MAX_MS.
 */
int abisa_tx_pa_parse(const char *s, uint16_t *units);

/* Units as milliseconds without trailing zeros: "100", "102.5", "101.25". */
void abisa_tx_pa_format(uint16_t units, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_TX_H */
