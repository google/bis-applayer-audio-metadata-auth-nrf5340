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
 * The verifier thread. BT callbacks only copy SDUs and PA reports into 2
 * queues, with their arrival time; this thread feeds them to the verifier in
 * arrival order, turns its events into log lines, LEDs and gate input, and
 * owns all crypto (PSA isn't assumed to be thread-safe).
 */
#include <stdarg.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>

#include "abisa/abisa_rxlog.h"
#include "abisa_common.h"
#include "asst.h"

#define SDU_Q 32
#define PA_Q 4
#define PA_MAX 512
#define TICK_MS 50

/* The payload versions this build's verifier takes (CONFIG_ABISA_ASST_ACCEPT_*). */
#if defined(CONFIG_ABISA_ASST_ACCEPT_V2)
#define ACCEPT_VERSIONS ABISA_ACCEPT_V2
#define ACCEPT_STR "2"
#elif defined(CONFIG_ABISA_ASST_ACCEPT_V1)
#define ACCEPT_VERSIONS ABISA_ACCEPT_V1
#define ACCEPT_STR "1"
#else
#define ACCEPT_VERSIONS (ABISA_ACCEPT_V1 | ABISA_ACCEPT_V2)
#define ACCEPT_STR "1 and 2"
#endif

struct sdu_ev {
	int64_t t_us;
	uint32_t gen;
	uint32_t ts;
	uint16_t seq;
	uint16_t len;
	uint8_t bis;
	uint8_t flags;
	uint8_t data[ABISA_MAX_SDU];
};

struct pa_ev {
	int64_t t_us;
	uint32_t gen;
	uint16_t len;
	uint8_t data[PA_MAX];
};

K_MSGQ_DEFINE(sdu_q, sizeof(struct sdu_ev), SDU_Q, 4);
K_MSGQ_DEFINE(pa_q, sizeof(struct pa_ev), PA_Q, 4);

static struct abisa_verifier ver;
static struct abisa_psa psa;
static struct abisa_crypto crypto;
static atomic_t crypto_ok;
static atomic_t dropped_sdu, dropped_pa;
static atomic_t want_reset;
static atomic_t want_stat;
static atomic_t ctl_pending;
static atomic_t stream_gen;

/* Stream control and status snapshot, protected by ctl_lock. */
static struct k_mutex ctl_lock;
static bool ctl_start, ctl_stop;
static uint32_t ctl_gen;
static struct abisa_stream ctl_stream;
static bool running;
static uint32_t active_gen;
static uint32_t seen_gen; /* written in apply_controls() under ctl_lock; read unlocked, asst_thread only */
static atomic_t trace_on;

/* Loss injection (test builds; drop_* and burst_until_us guarded by ctl_lock). */
static uint16_t drop_sdu_pm, drop_pa_pm;
static uint32_t drop_burst_ms;
static int64_t burst_until_us;
static uint32_t rng = 0x12345678u;

/* State shown by "abisa status" and LEDs (snapshot fields guarded by ctl_lock). */
static int64_t last_ok_us;
static int64_t alert_until_us;
static uint32_t n_payload_events;
static struct abisa_counts snap_counts;
static uint32_t snap_call_max_us[4];
static uint32_t snap_payload_events;
static bool snap_running;
static uint8_t snap_version; /* of the payloads accepted last, 0 before any */

/* Join timing (acceptance A3) and the periodic STAT line. */
static int64_t stream_start_us;
static bool first_ok_seen;
#define STAT_PERIOD_US 10000000

/*
 * Verifier call times: the longest per kind, and a log line above SLOW_US
 * with what the call did: this thread's CPU time in it (less than the wall
 * time when other threads or interrupts held the CPU), the trellis runs it
 * made, and the queues it left behind.
 */
#define SLOW_US 50000u
enum { CALL_SDU, CALL_PA, CALL_TICK, CALL_GATE, CALL_KINDS };
static const char *const call_names[CALL_KINDS] = {"sdu", "pa", "tick", "gate"};
static uint32_t call_max_us[CALL_KINDS];

struct call_mark {
	uint32_t cyc0;
	uint64_t cpu0;
	uint32_t trellis0;
};

static uint64_t thread_cycles(void)
{
#ifdef CONFIG_THREAD_RUNTIME_STATS
	k_thread_runtime_stats_t st;

	if (k_thread_runtime_stats_get(k_current_get(), &st) == 0) {
		return st.execution_cycles;
	}
#endif
	return 0;
}

static void call_begin(struct call_mark *m)
{
	m->cyc0 = k_cycle_get_32();
	m->cpu0 = thread_cycles();
	m->trellis0 = ver.trellis_runs;
}

static void call_timed(int kind, const struct call_mark *m)
{
	uint32_t us = k_cyc_to_us_floor32(k_cycle_get_32() - m->cyc0);

	if (us > call_max_us[kind]) {
		call_max_us[kind] = us;
	}
	if (us > SLOW_US) {
		uint64_t cpu = thread_cycles() - m->cpu0;

		abisa_log('A', "INF", "kind=slow v=%u what=%s cpu=%u tr=%u q=%u/%u", (unsigned int)us,
			 call_names[kind], (unsigned int)k_cyc_to_us_floor64(cpu),
			 (unsigned int)(ver.trellis_runs - m->trellis0),
			 (unsigned int)k_msgq_num_used_get(&sdu_q),
			 (unsigned int)k_msgq_num_used_get(&pa_q));
	}
}

/* A log line when the queues overflow, at most once a second. */
static void note_drops(int64_t t)
{
	static long logged_sdu, logged_pa;
	static int64_t logged_at;
	long d_sdu = (long)atomic_get(&dropped_sdu);
	long d_pa = (long)atomic_get(&dropped_pa);

	if ((d_sdu != logged_sdu || d_pa != logged_pa) && t - logged_at >= 1000000) {
		abisa_log('A', "INF", "kind=qdrop v=%ld what=sdu pa=%ld", d_sdu - logged_sdu,
			 d_pa - logged_pa);
		logged_sdu = d_sdu;
		logged_pa = d_pa;
		logged_at = t;
	}
}

static int64_t now_us(void)
{
	return k_ticks_to_us_floor64(k_uptime_ticks());
}

static void update_status_snapshot(void)
{
	k_mutex_lock(&ctl_lock, K_FOREVER);
	snap_counts = *abisa_verifier_counts(&ver);
	memcpy(snap_call_max_us, call_max_us, sizeof(snap_call_max_us));
	snap_payload_events = n_payload_events;
	snap_running = running;
	snap_version = ver.stream_version;
	k_mutex_unlock(&ctl_lock);
}

bool asst_pipe_crypto_ok(void)
{
	return atomic_get(&crypto_ok) != 0;
}

void asst_pipe_sdu(uint8_t bis, const struct bt_iso_recv_info *info, const uint8_t *data,
		 uint16_t len)
{
	static struct sdu_ev ev; /* BT RX thread only */

	ev.t_us = now_us();
	ev.gen = (uint32_t)atomic_get(&stream_gen);
	ev.ts = info->ts;
	ev.seq = info->seq_num;
	ev.bis = bis;
	ev.flags = info->flags;
	ev.len = MIN(len, ABISA_MAX_SDU);
	memcpy(ev.data, data, ev.len);
	if (k_msgq_put(&sdu_q, &ev, K_NO_WAIT) != 0) {
		atomic_inc(&dropped_sdu);
	}
}

void asst_pipe_pa(const uint8_t *data, uint16_t len)
{
	static struct pa_ev ev; /* BT RX thread only */

	ev.t_us = now_us();
	ev.gen = (uint32_t)atomic_get(&stream_gen);
	ev.len = MIN(len, PA_MAX);
	memcpy(ev.data, data, ev.len);
	if (k_msgq_put(&pa_q, &ev, K_NO_WAIT) != 0) {
		atomic_inc(&dropped_pa);
	}
}

void asst_pipe_stream_start(const struct abisa_stream *s)
{
	k_mutex_lock(&ctl_lock, K_FOREVER);
	ctl_gen = (uint32_t)atomic_inc(&stream_gen) + 1u;
	ctl_stream = *s;
	ctl_start = true;
	ctl_stop = false;
	atomic_set(&ctl_pending, 1);
	k_mutex_unlock(&ctl_lock);
}

void asst_pipe_stream_stop(void)
{
	k_mutex_lock(&ctl_lock, K_FOREVER);
	(void)atomic_inc(&stream_gen);
	ctl_stop = true;
	ctl_start = false;
	atomic_set(&ctl_pending, 1);
	k_mutex_unlock(&ctl_lock);
}

void asst_pipe_reset(void)
{
	atomic_set(&want_reset, 1);
	atomic_set(&ctl_pending, 1);
}

void asst_pipe_emit_stat(void)
{
	atomic_set(&want_stat, 1);
	atomic_set(&ctl_pending, 1);
}

void asst_pipe_set_drop(uint16_t sdu_permille, uint16_t pa_permille, uint32_t burst_ms)
{
	k_mutex_lock(&ctl_lock, K_FOREVER);
	drop_sdu_pm = sdu_permille;
	drop_pa_pm = pa_permille;
	drop_burst_ms = burst_ms;
	if (burst_ms == 0) {
		burst_until_us = 0;
	}
	k_mutex_unlock(&ctl_lock);
}

static atomic_t log_hashes;

int asst_pipe_set_trace(bool on)
{
	if (!IS_ENABLED(CONFIG_ABISA_ASST_TRACE)) {
		return -ENOTSUP;
	}
	atomic_set(&trace_on, on ? 1 : 0);
	return 0;
}

void asst_pipe_set_log_hashes(bool on)
{
	atomic_set(&log_hashes, on ? 1 : 0);
}

bool asst_pipe_log_hashes(void)
{
	return atomic_get(&log_hashes) != 0;
}

static uint32_t next_rand(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 17;
	rng ^= rng << 5;
	return rng;
}

static bool drop(uint16_t permille)
{
	return IS_ENABLED(CONFIG_ABISA_ASST_TEST_LOSS) && permille > 0 &&
	       (next_rand() % 1000u) < permille;
}

/* ---- verifier events ---- */

static void on_event(void *user, const struct abisa_event *ev)
{
	ARG_UNUSED(user);
	const struct abisa_counts *c = abisa_verifier_counts(&ver);
	char line[ABISA_RXLOG_MAX];
	const char *tag = abisa_rxlog_event(line, sizeof(line), ev, c);

	abisa_log('A', tag, "%s", line);
	switch (ev->type) {
	case ABISA_EV_PAYLOAD: {
		bool all_ok, any_tamper, any_ok;

		if (atomic_get(&log_hashes) != 0) {
			int idx = 0, n;

			while ((n = abisa_rxlog_hashes(line, sizeof(line), &ver, ev, idx)) > 0) {
				abisa_log('A', "PAYH", "%s", line);
				idx += n;
			}
		}

		abisa_rxlog_payload_summary(ev, &all_ok, &any_tamper, &any_ok);
		n_payload_events++;
		if (any_ok && !first_ok_seen) {
			/* A3: from PA sync established; also from BIG sync. */
			first_ok_seen = true;
			abisa_log('A', "INF", "kind=first_ok v=%lld big_ms=%lld",
				 ev->time_us / 1000 - asst_sync_pa_synced_at(),
				 (ev->time_us - stream_start_us) / 1000);
		}
		if (all_ok) {
			last_ok_us = ev->time_us;
			abisa_led_pulse(1, 60);
		}
		if (ev->version == ABISA_VERSION_2) {
			/* Before the verdict: no payload re-authenticates with the credit at 0. */
			asst_gate_credit(ev->credit);
		}
		asst_gate_payload(all_ok, any_tamper);
		break;
	}
	case ABISA_EV_ALERT:
		alert_until_us = ev->time_us + 3000000;
		abisa_led_set(3, true);
		asst_gate_alert();
		break;
	case ABISA_EV_INFO:
		if (ev->info == ABISA_INFO_CREDIT) {
			/* 1 s of audio without a verified hash: at 0 the gate mutes the buds. */
			asst_gate_credit((uint8_t)ev->value);
		} else if (ev->info == ABISA_INFO_VERSION) {
			/* The credit runs with version 2 payloads only: full again otherwise. */
			asst_gate_credit(abisa_verifier_credit(&ver));
		}
		break;
	}
}

static void leds_tick(int64_t t)
{
	/* LED3: unverifiable for more than a second while streaming. */
	abisa_led_set(2, running && t - last_ok_us > 1000000);
	/* LED4: latched tamper alert, else blinking while the buds are deauthenticated. */
	if (t < alert_until_us) {
		abisa_led_set(3, true);
	} else if (asst_gate_deauthenticated()) {
		abisa_led_set(3, ((t / 250000) & 1) != 0);
	} else {
		abisa_led_set(3, false);
	}
}

/* ---- the thread ---- */

static void stat_line(void)
{
	char line[ABISA_RXLOG_STAT_MAX];

	abisa_rxlog_stat(line, sizeof(line), abisa_verifier_counts(&ver));
	abisa_log_long('A', "STAT", "%s qdrop=%ld/%ld", line, (long)atomic_get(&dropped_sdu),
		       (long)atomic_get(&dropped_pa));
}

static void apply_controls(void)
{
	k_mutex_lock(&ctl_lock, K_FOREVER);
	bool start = ctl_start, stop = ctl_stop;
	uint32_t gen = ctl_gen;
	struct abisa_stream s = ctl_stream;

	seen_gen = (uint32_t)atomic_get(&stream_gen);
	ctl_start = ctl_stop = false;
	atomic_set(&ctl_pending, 0);
	k_mutex_unlock(&ctl_lock);
	if (stop && running) {
		abisa_verifier_stop(&ver, now_us());
		running = false;
	}
	if (start && atomic_get(&crypto_ok) != 0) {
		if (running) {
			abisa_verifier_stop(&ver, now_us());
		}
		abisa_verifier_start(&ver, &s, now_us());
		running = true;
		active_gen = gen;
		last_ok_us = now_us();
		stream_start_us = last_ok_us;
		first_ok_seen = false;
	}
	if (atomic_cas(&want_reset, 1, 0)) {
		abisa_verifier_reset(&ver);
		memset(call_max_us, 0, sizeof(call_max_us));
		abisa_log('A', "INF", "kind=reset v=0");
	}
	if (atomic_cas(&want_stat, 1, 0)) {
		stat_line();
	}
	update_status_snapshot();
}

static bool burst_drop(int64_t t_us, uint16_t *out_sdu_pm, uint16_t *out_pa_pm)
{
	bool in_burst;

	if (!IS_ENABLED(CONFIG_ABISA_ASST_TEST_LOSS)) {
		if (out_sdu_pm != NULL) {
			*out_sdu_pm = 0;
		}
		if (out_pa_pm != NULL) {
			*out_pa_pm = 0;
		}
		return false;
	}
	k_mutex_lock(&ctl_lock, K_FOREVER);
	if (drop_burst_ms > 0 && burst_until_us == 0) {
		burst_until_us = t_us + (int64_t)drop_burst_ms * 1000;
		drop_burst_ms = 0;
	}
	if (burst_until_us != 0 && t_us >= burst_until_us) {
		burst_until_us = 0;
	}
	in_burst = t_us < burst_until_us;
	if (out_sdu_pm != NULL) {
		*out_sdu_pm = drop_sdu_pm;
	}
	if (out_pa_pm != NULL) {
		*out_pa_pm = drop_pa_pm;
	}
	k_mutex_unlock(&ctl_lock);
	return in_burst;
}

static void handle_sdu(const struct sdu_ev *e)
{
	enum abisa_sdu_status st;
	uint16_t sdu_pm = 0;

	if ((e->flags & BT_ISO_FLAGS_VALID) != 0) {
		st = e->len > 0 ? ABISA_SDU_VALID : ABISA_SDU_EMPTY;
	} else {
		st = ABISA_SDU_LOST;
	}
	if (burst_drop(e->t_us, &sdu_pm, NULL) || drop(sdu_pm)) {
		st = ABISA_SDU_LOST;
	}
	if (IS_ENABLED(CONFIG_ABISA_ASST_TRACE) && atomic_get(&trace_on) != 0) {
		abisa_log('A', "TRC", "sdu bis=%u seq=%u ts=%u len=%u st=%d", (unsigned int)e->bis,
			 (unsigned int)e->seq, (unsigned int)e->ts, (unsigned int)e->len, (int)st);
	}
	abisa_rx_sdu(&ver, e->bis, e->seq, (e->flags & BT_ISO_FLAGS_TS) != 0, e->ts, st, e->data,
		    e->len, e->t_us);
}

static void handle_pa(const struct pa_ev *e)
{
	uint16_t pa_pm = 0;

	if (burst_drop(e->t_us, NULL, &pa_pm) || drop(pa_pm)) {
		return;
	}
	if (IS_ENABLED(CONFIG_ABISA_ASST_TRACE) && atomic_get(&trace_on) != 0) {
		abisa_log('A', "TRC", "pa len=%u", (unsigned int)e->len);
	}
	abisa_rx_pa(&ver, e->data, e->len, e->t_us);
}

static void asst_thread(void *a, void *b, void *c)
{
	ARG_UNUSED(a);
	ARG_UNUSED(b);
	ARG_UNUSED(c);
	static struct sdu_ev sdu;
	static struct pa_ev pa;
	struct abisa_verifier_cfg cfg = {
		.crypto = &crypto,
		.on_event = on_event,
		.versions = ACCEPT_VERSIONS,
	};
	size_t n_keys;
	bool ok = abisa_common_crypto_init(&psa, &crypto, false) == 0;

	cfg.keys = abisa_common_trusted_keys(&n_keys);
	cfg.num_keys = (uint8_t)n_keys;
	if (!ok || n_keys == 0 || abisa_verifier_init(&ver, &cfg) != 0) {
		ok = false;
		abisa_log('A', "INF", "kind=not_configured v=%u", (unsigned int)n_keys);
	}
	atomic_set(&crypto_ok, ok ? 1 : 0);
	update_status_snapshot();
	int64_t next_tick = now_us();
	int64_t next_stat = next_tick + STAT_PERIOD_US;

	for (;;) {
		struct k_poll_event evs[2] = {
			K_POLL_EVENT_INITIALIZER(K_POLL_TYPE_MSGQ_DATA_AVAILABLE,
						 K_POLL_MODE_NOTIFY_ONLY, &sdu_q),
			K_POLL_EVENT_INITIALIZER(K_POLL_TYPE_MSGQ_DATA_AVAILABLE,
						 K_POLL_MODE_NOTIFY_ONLY, &pa_q),
		};

		k_poll(evs, 2, K_MSEC(TICK_MS));
		apply_controls();
		/* Drain both queues in arrival order, applying newer stream controls before
		 * popping an event stamped with a generation ahead of seen_gen. */
		for (;;) {
			if (atomic_get(&ctl_pending) != 0) {
				apply_controls();
			}
			bool have_s = k_msgq_peek(&sdu_q, &sdu) == 0;
			bool have_p = k_msgq_peek(&pa_q, &pa) == 0;

			if (!have_s && !have_p) {
				break;
			}
			bool pick_s = have_s && (!have_p || sdu.t_us <= pa.t_us);
			uint32_t ev_gen = pick_s ? sdu.gen : pa.gen;

			if ((int32_t)(ev_gen - seen_gen) > 0) {
				apply_controls();
				continue;
			}
			if (pick_s) {
				if (k_msgq_get(&sdu_q, &sdu, K_NO_WAIT) == 0 && running &&
				    sdu.gen == active_gen) {
					struct call_mark m;

					call_begin(&m);
					handle_sdu(&sdu);
					call_timed(CALL_SDU, &m);
					update_status_snapshot();
				}
			} else {
				if (k_msgq_get(&pa_q, &pa, K_NO_WAIT) == 0 && running &&
				    pa.gen == active_gen) {
					struct call_mark m;

					call_begin(&m);
					handle_pa(&pa);
					call_timed(CALL_PA, &m);
					update_status_snapshot();
				}
			}
		}
		int64_t t = now_us();

		if (t >= next_tick) {
			struct call_mark m;

			next_tick = t + TICK_MS * 1000;
			if (running) {
				call_begin(&m);
				abisa_rx_tick(&ver, t);
				call_timed(CALL_TICK, &m);
			}
			call_begin(&m);
			asst_gate_tick();
			call_timed(CALL_GATE, &m);
			update_status_snapshot();
			leds_tick(t);
			note_drops(t);
		}
		if (t >= next_stat) {
			next_stat = t + STAT_PERIOD_US;
			if (running) {
				stat_line();
			}
		}
	}
}

/* The version 2 tracker and one SHA-256 call at a time run on it, besides the trellis. */
K_THREAD_STACK_DEFINE(asst_stack, 12288);
static struct k_thread asst_thread_data;

void asst_pipe_start(void)
{
	k_mutex_init(&ctl_lock);
	k_thread_create(&asst_thread_data, asst_stack, K_THREAD_STACK_SIZEOF(asst_stack), asst_thread,
			NULL, NULL, NULL, K_PRIO_PREEMPT(5), 0, K_NO_WAIT);
	k_thread_name_set(&asst_thread_data, "abisa_asst");
}

void asst_pipe_status(void (*print)(void *ctx, const char *fmt, ...), void *ctx)
{
	struct abisa_counts c;
	uint32_t max_us[CALL_KINDS];
	uint32_t payload_events;
	uint16_t sdu_pm, pa_pm;
	uint8_t version;
	bool is_running;

	k_mutex_lock(&ctl_lock, K_FOREVER);
	c = snap_counts;
	memcpy(max_us, snap_call_max_us, sizeof(max_us));
	payload_events = snap_payload_events;
	is_running = snap_running;
	version = snap_version;
	sdu_pm = drop_sdu_pm;
	pa_pm = drop_pa_pm;
	k_mutex_unlock(&ctl_lock);

	print(ctx, "verifier: %s, crypto %s, payload events %u, hash log %s",
	      is_running ? "running" : "stopped", asst_pipe_crypto_ok() ? "ok" : "FAILED",
	      payload_events, asst_pipe_log_hashes() ? "on" : "off");
	print(ctx, "payload version %u (accepts %s); coverage credit %u/%u, lowest %u, ran out %u "
		   "times; 100ms windows verified %u, frames unverified %u",
	      (unsigned int)version, ACCEPT_STR, (unsigned int)c.credit,
	      (unsigned int)ABISA_V2_CREDIT_MAX,
	      (unsigned int)c.credit_min, c.credit_out, c.windows_ok, c.frames_unverified);
	print(ctx, "hashes: ok %u, tamper %u, can't verify %u (loss %u slip %u gap %u noframes %u "
		   "ambiguous %u unresolved %u unplaced %u)",
	      c.hashes_ok, c.hashes_tamper, c.hashes_cant, c.by_result[ABISA_H_LOSS],
	      c.by_result[ABISA_H_SLIP], c.by_result[ABISA_H_GAP], c.by_result[ABISA_H_NOFRAMES],
	      c.by_result[ABISA_H_AMBIGUOUS], c.by_result[ABISA_H_UNRESOLVED],
	      c.by_result[ABISA_H_UNPLACED]);
	print(ctx, "alerts: altered %u extra %u missing %u frozen %u replay %u signature %u id %u "
		   "malformed %u unplaceable %u",
	      c.alerts[ABISA_ALERT_ALTERED], c.alerts[ABISA_ALERT_EXTRA_FRAMES],
	      c.alerts[ABISA_ALERT_MISSING_FRAMES], c.alerts[ABISA_ALERT_FROZEN_PA],
	      c.alerts[ABISA_ALERT_REPLAY], c.alerts[ABISA_ALERT_SIGNATURE],
	      c.alerts[ABISA_ALERT_BROADCAST_ID], c.alerts[ABISA_ALERT_MALFORMED],
	      c.alerts[ABISA_ALERT_UNPLACEABLE]);
	print(ctx, "payloads %u repeats %u slips %u gaps %u first_ok_ms %lld dropped sdu %ld pa %ld",
	      c.payloads, c.repeats, c.slips, c.gaps,
	      c.first_ok_us < 0 ? -1LL : c.first_ok_us / 1000, (long)atomic_get(&dropped_sdu),
	      (long)atomic_get(&dropped_pa));
	print(ctx, "longest verifier call (us): sdu %u, pa %u, tick %u, gate tick %u",
	      (unsigned int)max_us[CALL_SDU], (unsigned int)max_us[CALL_PA],
	      (unsigned int)max_us[CALL_TICK], (unsigned int)max_us[CALL_GATE]);
	if (IS_ENABLED(CONFIG_ABISA_ASST_TEST_LOSS)) {
		print(ctx, "loss injection: sdu %u/1000, pa %u/1000", sdu_pm, pa_pm);
	}
}
