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
 * The simulated world: broadcaster engine, controller model, periodic
 * advertising, channel, receiver, gate and fake BASS server. See sim.h.
 *
 * Controller model (SoftDevice Controller, ISO TX in time-of-arrival mode):
 * - SDUs handed over by abisa_tx (port send) wait in a FIFO of CTL_BUFS
 *   buffers; a full FIFO rejects the SDU.
 * - At every ISO event the head goes out if it arrived at least
 *   TOA_GUARD_US before the event; otherwise the event carries no data (a
 *   NULL event, received as an empty SDU).
 * - A completion ("sent" callback) follows each transmitted or dropped SDU.
 *   Host stalls delay the TX side's callbacks and timers; long ones let the
 *   FIFO run dry, which is a genuine late slip. Controller drops discard a
 *   queued SDU, which is a genuine early slip.
 *
 * Periodic advertising: a PA event every pa_interval_us at a random phase
 * carries the data last applied to the controller. A write (port write_pa)
 * reaches the controller after the signing time plus HCI latency.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "abisa/abisa_rxlog.h"
#include "sim.h"

#define CTL_BUFS 3u        /* SDC ISO TX HCI buffers (its default) */
#define TOA_GUARD_US 400   /* an SDU must reach the controller this long before its event */
#define AIR_RING 256u
#define PA_RING 64u
#define APPLY_RING 16u
#define BASS_RING 256u
#define PA_MAX 251u
#define RX_TICK_US 50000
#define GATE_TICK_US 100000
#define ISO0_US 5000
#define SDU_INTERVAL_US 10000
#define SDU_LEN 40u
#define AUDIO_FRAMES 6000u /* 60 s of audio, then it wraps */

static const char test_seed[] = "BMR hash PA test key, NOT SECRET";

enum ev_type {
	EV_ISO = 0,
	EV_PIPE,
	EV_TX_SENT,
	EV_TX_TICK,
	EV_WRITER,
	EV_PA_APPLY,
	EV_PA,
	EV_RX_SDU,
	EV_RX_PA,
	EV_RX_TICK,
	EV_RX_START,
	EV_BASS,
	EV_GATE_TICK,
	EV_SCN,
	EV_END,
};

struct ev {
	int64_t t;
	uint64_t seq;
	uint8_t type;
	uint32_t a;
	uint32_t b;
};

struct slot {
	int64_t t_arrival;
	uint32_t fid; /* the reference's id of the frame */
	uint16_t len[ABISA_MAX_BIS];
	uint8_t d[ABISA_MAX_BIS][ABISA_TX_MAX_SDU];
};

struct air {
	int64_t k;
	bool data;
	uint32_t fid;
	uint8_t st[ABISA_MAX_BIS];
	uint16_t len[ABISA_MAX_BIS];
	uint8_t d[ABISA_MAX_BIS][ABISA_TX_MAX_SDU];
};

struct pa_data {
	uint16_t len;
	int32_t counter;
	uint8_t d[PA_MAX];
};

#if defined(SIM_HAVE_GATE)
enum bass_kind {
	BA_OP_DONE = 0,
	BA_APPLY_BIS,
};

struct bass_act {
	uint8_t kind;
	uint8_t bud;
	uint8_t op;
	uint32_t mask;
};

struct bud {
	bool linked;
	bool have_src;
	uint8_t src_id;
	uint8_t pa_state;
	uint32_t bis_sync;
	uint32_t pending_bis;
};
#endif

struct sim {
	struct sim_cfg cfg;
	struct sim_score *sc;
	struct sim_rng rng;    /* timing */
	struct sim_rng rng_ch; /* channel */
	struct sim_rng rng_sc; /* scenario */
	int64_t now;
	bool stop;
	struct sim_stats st;

	struct ev *heap;
	size_t heap_n, heap_cap;
	uint64_t seq;

	sim_step_fn step;
	void *step_ctx;
	uint32_t step_gen;

	struct sim_audio *audio;

	/* broadcaster */
	struct abisa_openssl tx_ossl;
	struct abisa_crypto tx_crypto;
	struct abisa_tx *tx;
	struct abisa_tx_port port;
	uint32_t bid;
	struct slot ctl[CTL_BUFS];
	unsigned int ctl_head, ctl_n;
	struct slot pipe[50];
	unsigned int pipe_head, pipe_n;
	uint32_t last_tx_iso_k;
	int64_t tx_busy_until;
	int64_t next_stall;
	int64_t next_drop;
	uint32_t tick_gen;
	uint32_t writer_gen;
	int64_t writer_at;  /* 0: not scheduled */
	int64_t writer_busy_until;
	struct pa_data apply[APPLY_RING];
	uint32_t apply_n;
	struct pa_data pa_cur;
	uint8_t base[64];
	size_t base_len;
	int64_t pa0;

	/* channel */
	bool ge_bad;
	int64_t blackout_until;
	int64_t pa_blackout_until;

	/* receiver */
	struct abisa_openssl rx_ossl;
	struct abisa_crypto rx_crypto;
	uint8_t pub[1][ABISA_KEY_LEN];
	struct abisa_verifier *ver;
	struct sim_oracle *oracle; /* the coverage credit's reference; NULL in version 1 */
	bool joined;
	bool running;
	uint32_t epoch;
	int64_t rx_off;
	uint16_t seq_base;
	struct air air[AIR_RING];
	struct pa_data pa_air[PA_RING];
	FILE *tx_log;
	FILE *rx_log;

#if defined(SIM_HAVE_GATE)
	struct abisa_gate gate;
	struct bud bud[ABISA_GATE_MAX_BUDS];
	struct bass_act bass[BASS_RING];
	uint32_t bass_n;
	uint32_t seen_deauths, seen_reauths;
	bool deauth_credit; /* the last deauthentication logged: the credit ran out */
#endif
};

/* ---- random numbers ---- */

static uint64_t splitmix64(uint64_t *x)
{
	uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);

	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return z ^ (z >> 31);
}

void rng_seed(struct sim_rng *r, uint64_t seed)
{
	for (int i = 0; i < 4; i++) {
		r->s[i] = splitmix64(&seed);
	}
}

static uint64_t rotl(uint64_t x, int k)
{
	return (x << k) | (x >> (64 - k));
}

uint64_t rng_next(struct sim_rng *r)
{
	uint64_t *s = r->s;
	uint64_t result = rotl(s[1] * 5, 7) * 9;
	uint64_t t = s[1] << 17;

	s[2] ^= s[0];
	s[3] ^= s[1];
	s[1] ^= s[2];
	s[0] ^= s[3];
	s[2] ^= t;
	s[3] = rotl(s[3], 45);
	return result;
}

double rng_unit(struct sim_rng *r)
{
	return (double)(rng_next(r) >> 11) * (1.0 / 9007199254740992.0);
}

int64_t rng_range(struct sim_rng *r, int64_t lo, int64_t hi)
{
	if (hi <= lo) {
		return lo;
	}
	return lo + (int64_t)(rng_next(r) % (uint64_t)(hi - lo + 1));
}

bool rng_chance(struct sim_rng *r, double p)
{
	return p > 0 && rng_unit(r) < p;
}

int64_t rng_exp_us(struct sim_rng *r, double rate_hz)
{
	double u = rng_unit(r);

	if (rate_hz <= 0) {
		return INT64_MAX / 4;
	}
	if (u < 1e-12) {
		u = 1e-12;
	}
	/* -ln(u) / rate, without libm: ln(u) = log2(u) * ln 2 via frexp-free series is overkill;
	 * use the inverse-CDF on a fine grid instead. */
	double x = 0;
	double v = u;
	/* ln(v) = 2 * atanh((v-1)/(v+1)), converge by halving v into [0.5, 1). */
	int k = 0;

	while (v < 0.5) {
		v *= 2;
		k++;
	}
	double y = (v - 1) / (v + 1), y2 = y * y, term = y, sum = 0;

	for (int i = 1; i < 40; i += 2) {
		sum += term / i;
		term *= y2;
	}
	x = 2 * sum - k * 0.6931471805599453;
	return (int64_t)(-x / rate_hz * 1e6);
}

/* ---- event heap ---- */

static bool ev_less(const struct ev *x, const struct ev *y)
{
	return x->t < y->t || (x->t == y->t && x->seq < y->seq);
}

static void push(struct sim *s, int64_t t, uint8_t type, uint32_t a, uint32_t b)
{
	if (s->heap_n == s->heap_cap) {
		size_t cap = s->heap_cap ? 2 * s->heap_cap : 1024;
		struct ev *h = realloc(s->heap, cap * sizeof(*h));

		if (h == NULL) {
			abort();
		}
		s->heap = h;
		s->heap_cap = cap;
	}
	struct ev e = {.t = t < s->now ? s->now : t, .seq = s->seq++, .type = type, .a = a, .b = b};
	size_t i = s->heap_n++;

	while (i > 0) {
		size_t p = (i - 1) / 2;

		if (!ev_less(&e, &s->heap[p])) {
			break;
		}
		s->heap[i] = s->heap[p];
		i = p;
	}
	s->heap[i] = e;
}

static bool pop(struct sim *s, struct ev *out)
{
	if (s->heap_n == 0) {
		return false;
	}
	*out = s->heap[0];
	struct ev last = s->heap[--s->heap_n];
	size_t i = 0;

	for (;;) {
		size_t l = 2 * i + 1, r = l + 1, m = i;
		const struct ev *best = &last;

		if (l < s->heap_n && ev_less(&s->heap[l], best)) {
			m = l;
			best = &s->heap[l];
		}
		if (r < s->heap_n && ev_less(&s->heap[r], best)) {
			m = r;
		}
		if (m == i) {
			break;
		}
		s->heap[i] = s->heap[m];
		i = m;
	}
	if (s->heap_n > 0) {
		s->heap[i] = last;
	}
	return true;
}

/* ---- time ---- */

static int64_t iso_time(int64_t k)
{
	return ISO0_US + k * SDU_INTERVAL_US;
}

static int64_t pa_time(const struct sim *s, int64_t j)
{
	return s->pa0 + j * (int64_t)s->cfg.pa_interval_us;
}

/* The receiver's uptime clock: an offset and a rate error. */
static int64_t rx_clock(const struct sim *s, int64_t t)
{
	return t + s->rx_off + t * s->cfg.rx_ppm / 1000000;
}

/* ---- logs ---- */

static void rxlog(struct sim *s, const char *tag, const char *fmt, ...)
{
	char line[200];
	va_list ap;

	if (s->rx_log == NULL && s->cfg.verbose < 2) {
		return;
	}
	va_start(ap, fmt);
	vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (s->rx_log != NULL) {
		fprintf(s->rx_log, "%lld A %s %s\n", (long long)(rx_clock(s, s->now) / 1000), tag,
			line);
	}
	if (s->cfg.verbose > 1) {
		printf("%9.3f A %s %s\n", (double)s->now / 1e6, tag, line);
	}
}

/* ---- PA data ---- */

static size_t build_base(uint8_t *out, uint8_t num_bis)
{
	uint8_t *p = out + 1;

	*p++ = 0x16; /* Service Data - 16-bit UUID */
	*p++ = 0x51; /* Basic Audio Announcement */
	*p++ = 0x18;
	*p++ = 0x40; /* presentation delay 40ms */
	*p++ = 0x9c;
	*p++ = 0x00;
	*p++ = 1;    /* subgroups */
	*p++ = num_bis;
	*p++ = 0x06; /* LC3 */
	*p++ = 0;
	*p++ = 0;
	*p++ = 0;
	*p++ = 0;
	*p++ = 10;   /* codec configuration: 16 kHz, 10ms, 40 octets */
	*p++ = 2;
	*p++ = 0x01;
	*p++ = 0x03;
	*p++ = 2;
	*p++ = 0x02;
	*p++ = 0x01;
	*p++ = 3;
	*p++ = 0x04;
	*p++ = SDU_LEN;
	*p++ = 0;
	*p++ = 0;    /* metadata */
	for (uint8_t b = 0; b < num_bis; b++) {
		*p++ = (uint8_t)(b + 1);
		*p++ = 0;
	}
	out[0] = (uint8_t)(p - out - 1);
	return (size_t)(p - out);
}

/* The counter of the ABISA AD in PA data (even a malformed one), or -1. */
static int32_t pa_counter(const uint8_t *d, size_t len)
{
	size_t i = 0;

	while (i + 1 < len) {
		size_t l = d[i];

		if (l == 0) {
			break;
		}
		if (d[i + 1] == ABISA_AD_TYPE_MSD && len - i >= 14 && l >= 13 &&
		    (uint16_t)(d[i + 2] | (d[i + 3] << 8)) == ABISA_COMPANY_ID &&
		    d[i + ABISA_OFF_VERSION] != 0) {
			/* 16 bits in version 1; version 2 has 8, then its reserved octet. */
			if (d[i + ABISA_OFF_VERSION] == ABISA_VERSION_2) {
				return (int32_t)d[i + 12];
			}
			return (int32_t)(d[i + 12] | (d[i + 13] << 8));
		}
		i += 1 + l;
	}
	return -1;
}

/* ---- broadcaster port ---- */

static int port_encode(void *user, uint32_t ordinal, uint8_t bis, uint8_t *out, uint16_t len)
{
	struct sim *s = user;

	sim_audio_frame(s->audio, ordinal + 977u * bis, out, len);
	return 0;
}

static int port_send(void *user, const struct abisa_buf *sdus, uint8_t num_bis)
{
	struct sim *s = user;

	if (s->ctl_n >= CTL_BUFS) {
		s->st.send_errors++;
		return -ENOBUFS;
	}
	struct slot *q = &s->ctl[(s->ctl_head + s->ctl_n) % CTL_BUFS];

	q->t_arrival = s->now;
	for (uint8_t b = 0; b < num_bis && b < ABISA_MAX_BIS; b++) {
		size_t n = sdus[b].len < ABISA_TX_MAX_SDU ? sdus[b].len : ABISA_TX_MAX_SDU;

		memcpy(q->d[b], sdus[b].p, n);
		q->len[b] = (uint16_t)n;
	}
	q->fid = s->oracle != NULL ? oracle_tx_frame(s->oracle, sdus, num_bis) : 0;
	s->ctl_n++;
	return 0;
}

static int port_write_pa(void *user, const uint8_t *ad, size_t len)
{
	struct sim *s = user;
	struct pa_data *d = &s->apply[s->apply_n % APPLY_RING];

	if (s->base_len + len > PA_MAX) {
		s->st.pa_too_long++;
		return -EMSGSIZE;
	}
	if (s->oracle != NULL) {
		oracle_tx_pa(s->oracle, ad, len);
	}
	memcpy(d->d, s->base, s->base_len);
	if (len > 0) {
		memcpy(d->d + s->base_len, ad, len);
	}
	d->len = (uint16_t)(s->base_len + len);
	d->counter = pa_counter(d->d, d->len);
	int64_t sign = rng_range(&s->rng, s->cfg.sign_lo_us, s->cfg.sign_hi_us);

	s->writer_busy_until = s->now + sign;
	push(s, s->now + sign + rng_range(&s->rng, 300, 1200), EV_PA_APPLY, s->apply_n % APPLY_RING,
	     0);
	s->apply_n++;
	s->st.pa_writes++;
	return 0;
}

static void port_log(void *user, int64_t now_us, const char *line)
{
	struct sim *s = user;

	if (s->tx_log != NULL) {
		fprintf(s->tx_log, "%lld %s\n", (long long)(now_us / 1000), line);
	}
	if (s->cfg.verbose > 1) {
		printf("%9.3f %s\n", (double)now_us / 1e6, line);
	}
	score_tx_line(s->sc, now_us, line);
}

static void schedule_writer(struct sim *s, int64_t t)
{
	if (t < s->writer_busy_until) {
		t = s->writer_busy_until;
	}
	if (s->writer_at != 0 && s->writer_at <= t) {
		return;
	}
	s->writer_gen++;
	s->writer_at = t;
	push(s, t, EV_WRITER, 0, s->writer_gen);
}

static void port_wake(void *user)
{
	struct sim *s = user;

	schedule_writer(s, s->now + rng_range(&s->rng, 50, 300));
}

/* ---- broadcaster side events ---- */

/* Host stalls: defer TX-side work while the TX thread is held up. */
static bool tx_deferred(struct sim *s, const struct ev *e)
{
	if (s->cfg.stall_hz > 0 && s->now >= s->next_stall) {
		s->tx_busy_until = s->now + rng_range(&s->rng, (int64_t)s->cfg.stall_lo_ms * 1000,
						      (int64_t)s->cfg.stall_hi_ms * 1000);
		s->next_stall = s->now + rng_exp_us(&s->rng, s->cfg.stall_hz);
		s->st.stalls++;
	}
	if (s->now < s->tx_busy_until) {
		push(s, s->tx_busy_until, e->type, e->a, e->b);
		return true;
	}
	return false;
}

static void schedule_tick(struct sim *s, int64_t t)
{
	s->tick_gen++;
	push(s, t, EV_TX_TICK, 0, s->tick_gen);
}

/* x to the n-th power (no libm). */
static double pow_n(double x, unsigned int n)
{
	double r = 1;

	for (; n != 0; n >>= 1) {
		if (n & 1u) {
			r *= x;
		}
		x *= x;
	}
	return r;
}

/* The chance that a PDU of `octets` (access address through CRC) takes a bit error. */
static double pdu_loss(const struct sim *s, unsigned int octets)
{
	return s->cfg.ber > 0 ? 1 - pow_n(1 - s->cfg.ber, 8u * octets) : 0;
}

static bool sdu_lost(struct sim *s)
{
	if (s->now < s->blackout_until) {
		return true;
	}
	if (s->ge_bad && rng_chance(&s->rng_ch, s->cfg.ge_loss)) {
		return true;
	}
	/*
	 * Bit errors: a BIS data PDU is 4 octets of access address, a 2-octet
	 * header, the SDU and 3 octets of CRC; the SDU is lost if every
	 * transmission of it takes an error.
	 */
	if (s->cfg.ber > 0 &&
	    rng_chance(&s->rng_ch, pow_n(pdu_loss(s, 4u + 2u + SDU_LEN + 3u),
					 s->cfg.bis_tx > 0 ? s->cfg.bis_tx : 1u))) {
		return true;
	}
	return rng_chance(&s->rng_ch, s->cfg.sdu_loss);
}

/* Pipelined controller (SDC): move HCI buffers into internal pipeline and raise sent. */
static void on_pipe(struct sim *s)
{
	while (s->pipe_n < s->cfg.ctlr_depth && s->ctl_n > s->cfg.sent_lag &&
	       s->ctl[s->ctl_head].t_arrival <= s->now) {
		struct slot *src = &s->ctl[s->ctl_head];
		struct slot *dst = &s->pipe[(s->pipe_head + s->pipe_n) % 50u];

		*dst = *src;
		s->pipe_n++;
		s->ctl_head = (s->ctl_head + 1) % CTL_BUFS;
		s->ctl_n--;
		push(s, s->now + rng_range(&s->rng, 100, 400), EV_TX_SENT, s->last_tx_iso_k, 0);
	}
}

static void on_iso(struct sim *s, int64_t k)
{
	struct air *a = &s->air[k % AIR_RING];
	bool any_lost = false;

	a->k = k;
	a->data = false;
	s->st.iso_events++;
	if (s->cfg.ge_enter > 0) {
		s->ge_bad = s->ge_bad ? !rng_chance(&s->rng_ch, s->cfg.ge_leave)
				      : rng_chance(&s->rng_ch, s->cfg.ge_enter);
	}
	/* A controller drop: the head SDU is discarded unsent (an early slip). */
	if (s->cfg.ctl_drop_hz > 0 && s->now >= s->next_drop) {
		s->next_drop = s->now + rng_exp_us(&s->rng, s->cfg.ctl_drop_hz);
		if (s->cfg.ctlr_depth > 0) {
			if (s->pipe_n >= 2) {
				s->pipe_head = (s->pipe_head + 1) % 50u;
				s->pipe_n--;
				s->st.ctl_drops++;
				score_ctl_drop(s->sc, s->now);
			}
		} else if (s->ctl_n >= 2 && s->ctl[s->ctl_head].t_arrival <= s->now - TOA_GUARD_US) {
			s->ctl_head = (s->ctl_head + 1) % CTL_BUFS;
			s->ctl_n--;
			s->st.ctl_drops++;
			score_ctl_drop(s->sc, s->now);
			push(s, s->now + rng_range(&s->rng, 800, 2500), EV_TX_SENT, (uint32_t)k, 1);
		}
	}
	if (s->cfg.ctlr_depth > 0) {
		if (s->pipe_n > 0) {
			struct slot *q = &s->pipe[s->pipe_head];

			a->data = true;
			a->fid = q->fid;
			for (unsigned int b = 0; b < s->cfg.num_bis; b++) {
				a->len[b] = q->len[b];
				memcpy(a->d[b], q->d[b], q->len[b]);
			}
			s->pipe_head = (s->pipe_head + 1) % 50u;
			s->pipe_n--;
			s->last_tx_iso_k = (uint32_t)k;
		} else {
			s->st.null_events++;
		}
		/* SDC pulls into its pipeline just before the next ISO event. */
		push(s, iso_time(k + 1) - 1000, EV_PIPE, 0, 0);
	} else if (s->ctl_n > 0 && s->ctl[s->ctl_head].t_arrival <= s->now - TOA_GUARD_US) {
		struct slot *q = &s->ctl[s->ctl_head];

		a->data = true;
		a->fid = q->fid;
		for (unsigned int b = 0; b < s->cfg.num_bis; b++) {
			a->len[b] = q->len[b];
			memcpy(a->d[b], q->d[b], q->len[b]);
		}
		s->ctl_head = (s->ctl_head + 1) % CTL_BUFS;
		s->ctl_n--;
		push(s, s->now + rng_range(&s->rng, 800, 2500), EV_TX_SENT, (uint32_t)k, 0);
	} else {
		s->st.null_events++;
	}
	for (unsigned int b = 0; b < s->cfg.num_bis; b++) {
		bool lost = sdu_lost(s);

		/* An event without data: an empty SDU, or (as the SDC reports it) a lost one. */
		a->st[b] = lost || (!a->data && s->cfg.null_lost)
				   ? ABISA_SDU_LOST
				   : (a->data ? ABISA_SDU_VALID : ABISA_SDU_EMPTY);
		if (lost) {
			s->st.sdu_lost++;
			any_lost = true;
		}
	}
	if (s->joined && !(any_lost && rng_chance(&s->rng_ch, s->cfg.unreported))) {
		push(s, s->now + rng_range(&s->rng, 2000, 4500), EV_RX_SDU, (uint32_t)k, s->epoch);
	}
	push(s, iso_time(k + 1), EV_ISO, (uint32_t)(k + 1), 0);
}

static bool pa_lost(struct sim *s)
{
	if (s->now < s->blackout_until || s->now < s->pa_blackout_until) {
		return true;
	}
	if (s->ge_bad && rng_chance(&s->rng_ch, s->cfg.ge_loss)) {
		return true;
	}
	/*
	 * Bit errors: an AUX_SYNC_IND PDU is 4 octets of access address, a
	 * 2-octet header, 37 octets of extended header with the BIGInfo, the PA
	 * data and 3 octets of CRC, sent once per PA event.
	 */
	if (rng_chance(&s->rng_ch, pdu_loss(s, 4u + 2u + 37u + s->pa_cur.len + 3u))) {
		return true;
	}
	return rng_chance(&s->rng_ch, s->cfg.pa_loss);
}

static void on_pa(struct sim *s, int64_t j)
{
	struct pa_data *d = &s->pa_air[j % PA_RING];

	*d = s->pa_cur;
	s->st.pa_events++;
	if (pa_lost(s)) {
		s->st.pa_lost++;
	} else if (s->joined) {
		push(s, s->now + rng_range(&s->rng, 1200, 2800), EV_RX_PA, (uint32_t)j, s->epoch);
	}
	push(s, pa_time(s, j + 1), EV_PA, (uint32_t)(j + 1), 0);
}

/* ---- gate and fake BASS server ---- */

#if defined(SIM_HAVE_GATE)
static void bass_push(struct sim *s, int64_t t, uint8_t kind, uint8_t bud, uint8_t op,
		      uint32_t mask)
{
	struct bass_act *b = &s->bass[s->bass_n % BASS_RING];

	b->kind = kind;
	b->bud = bud;
	b->op = op;
	b->mask = mask;
	push(s, t, EV_BASS, s->bass_n % BASS_RING, 0);
	s->bass_n++;
}

static void gate_check(struct sim *s)
{
	while (s->seen_deauths < s->gate.deauths) {
		s->seen_deauths++;
		s->st.gate_deauths++;
		s->st.credit_deauths += s->deauth_credit;
		score_gate(s->sc, s->now, true, s->deauth_credit);
		if (s->cfg.verbose > 0) {
			printf("%9.3f A GATE deauth%s\n", (double)s->now / 1e6,
			       s->deauth_credit ? " (credit)" : "");
		}
	}
	while (s->seen_reauths < s->gate.reauths) {
		s->seen_reauths++;
		s->st.gate_reauths++;
		score_gate(s->sc, s->now, false, false);
		if (s->cfg.verbose > 0) {
			printf("%9.3f A GATE reauth\n", (double)s->now / 1e6);
		}
	}
}

static int g_add_src(void *ctx, uint8_t bud, uint32_t bis_mask)
{
	struct sim *s = ctx;

	s->st.bass_writes++;
	if (bud >= ABISA_GATE_MAX_BUDS || !s->bud[bud].linked) {
		return -ENOTCONN;
	}
	bass_push(s, s->now + rng_range(&s->rng, 20000, 80000), BA_OP_DONE, bud, ABISA_GATE_OP_ADD,
		  bis_mask);
	return 0;
}

static int g_mod_src(void *ctx, uint8_t bud, uint8_t src_id, uint32_t bis_mask)
{
	struct sim *s = ctx;

	s->st.bass_writes++;
	if (bud >= ABISA_GATE_MAX_BUDS || !s->bud[bud].linked || !s->bud[bud].have_src ||
	    s->bud[bud].src_id != src_id) {
		return -EINVAL;
	}
	bass_push(s, s->now + rng_range(&s->rng, 20000, 80000), BA_OP_DONE, bud, ABISA_GATE_OP_MOD,
		  bis_mask);
	return 0;
}

static int g_past(void *ctx, uint8_t bud, uint8_t src_id)
{
	struct sim *s = ctx;

	if (bud >= ABISA_GATE_MAX_BUDS || !s->bud[bud].linked || !s->bud[bud].have_src ||
	    s->bud[bud].src_id != src_id || !s->running) {
		return -EINVAL;
	}
	bass_push(s, s->now + rng_range(&s->rng, 30000, 120000), BA_OP_DONE, bud,
		  ABISA_GATE_OP_PAST, 0);
	return 0;
}

static void g_log(void *ctx, const char *line)
{
	struct sim *s = ctx;

	/* The gate's decision ("bud=-"), not the operations on each bud that follow it. */
	if (strncmp(line, "act=deauth bud=-", 16) == 0) {
		s->deauth_credit = strstr(line, "why=credit") != NULL;
	}
	rxlog(s, "GATE", "%s", line);
}

static void bud_notify(struct sim *s, uint8_t i)
{
	struct bud *b = &s->bud[i];

	abisa_gate_recv_state(&s->gate, i, b->src_id, s->bid, b->pa_state, b->bis_sync,
			     rx_clock(s, s->now));
	if (i == 0) {
		score_bud_bis(s->sc, s->now, b->bis_sync);
	}
	gate_check(s);
}

static void schedule_apply(struct sim *s, uint8_t i)
{
	struct bud *b = &s->bud[i];
	/* Turning BIS sync off is quick; turning it on means syncing to the BIG. */
	int64_t d = b->pending_bis == 0 ? rng_range(&s->rng, 20000, 60000)
					 : rng_range(&s->rng, 100000, 300000);

	bass_push(s, s->now + d, BA_APPLY_BIS, i, 0, b->pending_bis);
}

static void on_bass(struct sim *s, const struct bass_act *a)
{
	struct bud *b = &s->bud[a->bud];
	int64_t rnow = rx_clock(s, s->now);

	if (!b->linked) {
		return;
	}
	if (a->kind == BA_APPLY_BIS) {
		if (b->have_src && b->pa_state == ABISA_GATE_PA_SYNCED && b->pending_bis == a->mask &&
		    b->bis_sync != a->mask) {
			b->bis_sync = s->running ? a->mask : 0;
			bud_notify(s, a->bud);
		}
		return;
	}
	abisa_gate_op_done(&s->gate, a->bud, (enum abisa_gate_op)a->op, 0, rnow);
	gate_check(s);
	switch (a->op) {
	case ABISA_GATE_OP_ADD:
		b->have_src = true;
		b->src_id = 1;
		b->pa_state = ABISA_GATE_PA_INFO_REQ; /* asks for PAST */
		b->bis_sync = 0;
		b->pending_bis = a->mask;
		bud_notify(s, a->bud);
		break;
	case ABISA_GATE_OP_MOD:
		b->pending_bis = a->mask;
		if (b->pa_state != ABISA_GATE_PA_SYNCED) {
			b->pa_state = ABISA_GATE_PA_INFO_REQ;
			bud_notify(s, a->bud);
		} else {
			schedule_apply(s, a->bud);
		}
		break;
	case ABISA_GATE_OP_PAST:
		b->pa_state = ABISA_GATE_PA_SYNCED;
		bud_notify(s, a->bud);
		if (b->pending_bis != b->bis_sync) {
			schedule_apply(s, a->bud);
		}
		break;
	default:
		break;
	}
}
#endif

/* ---- receiver ---- */

static void on_vevent(void *user, const struct abisa_event *ev)
{
	struct sim *s = user;
	char line[ABISA_RXLOG_MAX];
	const char *tag = abisa_rxlog_event(line, sizeof(line), ev, abisa_verifier_counts(s->ver));

	rxlog(s, tag, "%s", line);
	if (ev->type == ABISA_EV_PAYLOAD && (s->rx_log != NULL || s->cfg.verbose > 1)) {
		/* The PA hashes against those of the received frames, as the firmware logs them. */
		for (int i = 0, n; (n = abisa_rxlog_hashes(line, sizeof(line), s->ver, ev, i)) > 0;
		     i += n) {
			rxlog(s, "PAYH", "%s", line);
		}
	}
	if (s->cfg.verbose == 1 && ev->type == ABISA_EV_ALERT) {
		(void)abisa_rxlog_event(line, sizeof(line), ev, abisa_verifier_counts(s->ver));
		printf("%9.3f A %s %s\n", (double)s->now / 1e6, tag, line);
	}
	score_rx_event(s->sc, s->now, ev);
#if defined(SIM_HAVE_GATE)
	if (s->cfg.gate) {
		const int64_t rnow = rx_clock(s, s->now);

		if (ev->type == ABISA_EV_PAYLOAD) {
			bool all_ok, any_tamper, any_ok;

			if (ev->version == ABISA_VERSION_2) {
				abisa_gate_credit(&s->gate, ev->credit, rnow);
			}
			abisa_rxlog_payload_summary(ev, &all_ok, &any_tamper, &any_ok);
			abisa_gate_payload(&s->gate, all_ok, any_tamper, rnow);
		} else if (ev->type == ABISA_EV_ALERT) {
			abisa_gate_alert(&s->gate, rnow);
		} else if (ev->info == ABISA_INFO_CREDIT) {
			/* 1 s of audio without a verified hash: the gate mutes at 0. */
			abisa_gate_credit(&s->gate, (uint8_t)ev->value, rnow);
		} else if (ev->info == ABISA_INFO_VERSION) {
			abisa_gate_credit(&s->gate, abisa_verifier_credit(s->ver), rnow);
		}
		gate_check(s);
	}
#endif
}

static void on_rx_start(struct sim *s, uint32_t epoch)
{
	if (epoch != s->epoch || !s->joined || s->running) {
		return;
	}
	struct abisa_stream st = {
		.broadcast_id = s->bid,
		.num_bis = s->cfg.num_bis,
		.base_bis_count = s->cfg.num_bis,
		.sdu_interval_us = SDU_INTERVAL_US,
		.pa_interval_us = s->cfg.pa_interval_us,
	};

	abisa_verifier_start(s->ver, &st, rx_clock(s, s->now));
	s->running = true;
	if (s->oracle != NULL) {
		oracle_rx_start(s->oracle, s->now);
	}
	rxlog(s, "SYNC", "big=synced bis=%u", (unsigned int)s->cfg.num_bis);
#if defined(SIM_HAVE_GATE)
	if (s->cfg.gate) {
		abisa_gate_source(&s->gate, true, s->bid, (1u << s->cfg.num_bis) - 1u,
				 rx_clock(s, s->now));
		gate_check(s);
	}
#endif
}

static void on_rx_sdu(struct sim *s, uint32_t k, uint32_t epoch)
{
	if (epoch != s->epoch || !s->running) {
		return;
	}
	struct air *a = &s->air[k % AIR_RING];

	if (a->k != (int64_t)k) {
		return;
	}
	int64_t rnow = rx_clock(s, s->now);
	uint32_t ts = (uint32_t)rx_clock(s, iso_time(k) + 3000);

	if (s->oracle != NULL) {
		oracle_rx_slot(s->oracle, s->now, k, a->data, a->fid, a->st);
	}
	for (unsigned int b = 0; b < s->cfg.num_bis; b++) {
		if (a->st[b] == ABISA_SDU_LOST) {
			score_rx_lost(s->sc, s->now);
			break;
		}
	}

	for (unsigned int b = 0; b < s->cfg.num_bis; b++) {
		bool valid = a->st[b] == ABISA_SDU_VALID;

		abisa_rx_sdu(s->ver, (uint8_t)b, (uint16_t)(k + s->seq_base), true, ts,
			    (enum abisa_sdu_status)a->st[b], valid ? a->d[b] : NULL,
			    valid ? a->len[b] : 0, rnow);
	}
}

static void on_rx_pa(struct sim *s, uint32_t j, uint32_t epoch)
{
	if (epoch != s->epoch || !s->running) {
		return;
	}
	struct pa_data *d = &s->pa_air[j % PA_RING];

	score_rx_pa(s->sc, s->now, d->counter);
	if (s->oracle != NULL) {
		oracle_rx_pa(s->oracle, s->now, d->d, d->len);
	}
	abisa_rx_pa(s->ver, d->d, d->len, rx_clock(s, s->now));
}

/* ---- public ---- */

void sim_cfg_defaults(struct sim_cfg *c, enum sim_profile profile)
{
	memset(c, 0, sizeof(*c));
	c->seed = 1;
	c->signal = ABISA_SIGNAL_VARIED;
	c->profile = profile;
	c->duration_us = 60 * 1000000LL;
	c->proto = ABISA_VERSION_2;
	c->num_bis = 1;
	c->hashes_per_bis = 4;
	c->v2_windows = 2;
	c->bis_tx = 3;
	c->queue_depth = 2;
	c->spacing_ms = 100;
	if (profile == SIM_PROFILE_PA110) {
		c->pa_interval_us = 110000;
		c->sign_lo_us = 2000;
		c->sign_hi_us = 30000;
	} else {
		c->pa_interval_us = 100000;
		c->sign_lo_us = 8000;
		c->sign_hi_us = 14000;
	}
	c->stall_hz = 0.2;
	c->stall_lo_ms = 2;
	c->stall_hi_ms = 12;
	c->sdu_loss = 0.002;
	c->pa_loss = 0.02;
	c->rx_ppm = 30;
	c->gate = true;
}

struct sim *sim_new(const struct sim_cfg *cfg, struct sim_score *sc)
{
	struct sim *s = calloc(1, sizeof(*s));

	if (s == NULL) {
		return NULL;
	}
	s->cfg = *cfg;
	s->sc = sc;
	rng_seed(&s->rng, cfg->seed);
	rng_seed(&s->rng_ch, cfg->seed ^ 0x5bd1e9955bd1e995ULL);
	rng_seed(&s->rng_sc, cfg->seed ^ 0xc2b2ae3d27d4eb4fULL);
	s->tx = calloc(1, sizeof(*s->tx));
	s->ver = calloc(1, sizeof(*s->ver));
	s->audio = sim_audio_new(cfg->signal, cfg->tone_hz, SDU_LEN, AUDIO_FRAMES);
	if (s->tx == NULL || s->ver == NULL || s->audio == NULL) {
		fprintf(stderr, "sim: out of memory or bad signal\n");
		sim_free(s);
		return NULL;
	}
	if (abisa_openssl_init(&s->tx_ossl, &s->tx_crypto, (const uint8_t *)test_seed) != 0 ||
	    abisa_openssl_init(&s->rx_ossl, &s->rx_crypto, NULL) != 0 ||
	    abisa_openssl_public_key((const uint8_t *)test_seed, s->pub[0]) != 0) {
		fprintf(stderr, "sim: crypto init failed\n");
		sim_free(s);
		return NULL;
	}
	s->bid = (uint32_t)(rng_next(&s->rng) & 0xFFFFFFu);
	s->base_len = build_base(s->base, cfg->num_bis);
	memcpy(s->pa_cur.d, s->base, s->base_len);
	s->pa_cur.len = (uint16_t)s->base_len;
	s->pa_cur.counter = -1;
	s->pa0 = rng_range(&s->rng, 0, cfg->pa_interval_us - 1);
	s->rx_off = rng_range(&s->rng, 1000000, 30000000);
	s->seq_base = (uint16_t)rng_next(&s->rng);
	s->next_stall = rng_exp_us(&s->rng, cfg->stall_hz);
	s->next_drop = rng_exp_us(&s->rng, cfg->ctl_drop_hz);

	s->port.encode = port_encode;
	s->port.send = port_send;
	s->port.write_pa = port_write_pa;
	s->port.log = port_log;
	s->port.wake_writer = port_wake;
	struct abisa_tx_cfg tc = {
		.port = &s->port,
		.user = s,
		.crypto = &s->tx_crypto,
		.broadcast_id = s->bid,
		.num_bis = cfg->num_bis,
		.proto = cfg->proto,
		.hashes_per_bis = cfg->hashes_per_bis,
		.v2_windows_per_bis = cfg->v2_windows,
		.sdu_len = SDU_LEN,
		.sdu_interval_us = SDU_INTERVAL_US,
		.queue_depth = cfg->queue_depth,
		.sent_lag = cfg->sent_lag,
		.ctlr_depth = cfg->ctlr_depth,
		/* Ideal controller completes right after its event; SDC right before one. */
		.slip_phase_us = cfg->ctlr_depth > 0 ? -(SDU_INTERVAL_US / 2)
						     : (SDU_INTERVAL_US / 2),
		.spacing_ms = cfg->spacing_ms,
		.first_counter = (uint16_t)rng_next(&s->rng),
		.ts_base = 1700000000u + (uint32_t)(rng_next(&s->rng) % 100000000u),
		.hash_on = true,
		.lag_on = true,
	};

	if (abisa_tx_init(s->tx, &tc) != 0) {
		fprintf(stderr, "sim: abisa_tx_init failed\n");
		sim_free(s);
		return NULL;
	}
	struct abisa_verifier_cfg vc = {
		.crypto = &s->rx_crypto,
		.keys = (const uint8_t(*)[ABISA_KEY_LEN])s->pub,
		.num_keys = 1,
		.on_event = on_vevent,
		.user = s,
		.versions = cfg->rx_versions,
	};

	if (abisa_verifier_init(s->ver, &vc) != 0) {
		fprintf(stderr, "sim: abisa_verifier_init failed\n");
		sim_free(s);
		return NULL;
	}
	if (cfg->proto == ABISA_VERSION_2 &&
	    (cfg->rx_versions == 0 || (cfg->rx_versions & ABISA_ACCEPT_V2) != 0)) {
		s->oracle = oracle_new(cfg, s->bid, &s->rx_crypto, s->pub[0], sc);
		if (s->oracle == NULL) {
			fprintf(stderr, "sim: out of memory\n");
			sim_free(s);
			return NULL;
		}
	}
	if (cfg->log_dir != NULL) {
		char path[512];

		snprintf(path, sizeof(path), "%s/tx.log", cfg->log_dir);
		s->tx_log = fopen(path, "w");
		snprintf(path, sizeof(path), "%s/asst.log", cfg->log_dir);
		s->rx_log = fopen(path, "w");
	}
#if defined(SIM_HAVE_GATE)
	if (cfg->gate) {
		struct abisa_gate_ops ops = {
			.ctx = s,
			.add_src = g_add_src,
			.mod_src = g_mod_src,
			.past = g_past,
			.log = g_log,
		};
		struct abisa_gate_cfg gc = {0};

		abisa_gate_init(&s->gate, &gc, &ops);
		abisa_gate_enable(&s->gate, true, rx_clock(s, 0));
		s->bud[0].linked = true;
		abisa_gate_bud_link(&s->gate, 0, true, rx_clock(s, 0));
	}
#endif
	return s;
}

void sim_free(struct sim *s)
{
	if (s == NULL) {
		return;
	}
	if (s->tx_log != NULL) {
		fclose(s->tx_log);
	}
	if (s->rx_log != NULL) {
		fclose(s->rx_log);
	}
	abisa_openssl_deinit(&s->tx_ossl);
	abisa_openssl_deinit(&s->rx_ossl);
	sim_audio_free(s->audio);
	oracle_free(s->oracle);
	free(s->tx);
	free(s->ver);
	free(s->heap);
	free(s);
}

void sim_run(struct sim *s, sim_step_fn step, void *ctx)
{
	struct ev e;

	s->step = step;
	s->step_ctx = ctx;
	s->now = 1000;
	abisa_tx_start(s->tx, s->now);
	schedule_tick(s, s->now + 10000);
	if (s->cfg.ctlr_depth > 0) {
		push(s, iso_time(0) - 1000, EV_PIPE, 0, 0);
	}
	push(s, iso_time(0), EV_ISO, 0, 0);
	push(s, s->pa0, EV_PA, 0, 0);
	push(s, RX_TICK_US, EV_RX_TICK, 0, 0);
	push(s, GATE_TICK_US, EV_GATE_TICK, 0, 0);
	push(s, s->now, EV_SCN, 0, s->step_gen);
	push(s, s->cfg.duration_us, EV_END, 0, 0);

	while (!s->stop && pop(s, &e)) {
		s->now = e.t;
		switch (e.type) {
		case EV_ISO:
			on_iso(s, e.a);
			break;
		case EV_PIPE:
			on_pipe(s);
			break;
		case EV_TX_SENT:
			if (!tx_deferred(s, &e)) {
				abisa_tx_on_sent(s->tx, s->now);
				if (e.b == 0) {
					abisa_tx_tx_sync(s->tx, s->now, (uint32_t)iso_time(e.a));
				}
			}
			break;
		case EV_TX_TICK:
			if (e.b == s->tick_gen && !tx_deferred(s, &e)) {
				int64_t next = abisa_tx_tick(s->tx, s->now);
				int64_t lim = s->now + 10000;

				schedule_tick(s, next > s->now && next < lim ? next : lim);
			}
			break;
		case EV_WRITER:
			if (e.b == s->writer_gen) {
				s->writer_at = 0;
				if (s->now < s->writer_busy_until) {
					schedule_writer(s, s->writer_busy_until);
					break;
				}
				int64_t next = abisa_tx_process(s->tx, s->now);

				if (next != ABISA_TX_NO_DEADLINE) {
					schedule_writer(s, next > s->now + 100 ? next : s->now + 100);
				}
			}
			break;
		case EV_PA_APPLY:
			s->pa_cur = s->apply[e.a];
			break;
		case EV_PA:
			on_pa(s, e.a);
			break;
		case EV_RX_SDU:
			on_rx_sdu(s, e.a, e.b);
			break;
		case EV_RX_PA:
			on_rx_pa(s, e.a, e.b);
			break;
		case EV_RX_TICK:
			if (s->running) {
				abisa_rx_tick(s->ver, rx_clock(s, s->now));
			}
			push(s, s->now + RX_TICK_US, EV_RX_TICK, 0, 0);
			break;
		case EV_RX_START:
			on_rx_start(s, e.b);
			break;
		case EV_BASS:
#if defined(SIM_HAVE_GATE)
			on_bass(s, &s->bass[e.a]);
#endif
			break;
		case EV_GATE_TICK:
#if defined(SIM_HAVE_GATE)
			if (s->cfg.gate) {
				abisa_gate_tick(&s->gate, rx_clock(s, s->now));
				gate_check(s);
			}
#endif
			push(s, s->now + GATE_TICK_US, EV_GATE_TICK, 0, 0);
			break;
		case EV_SCN:
			if (e.b == s->step_gen && s->step != NULL) {
				s->step(s, s->step_ctx);
			}
			break;
		case EV_END:
			s->stop = true;
			break;
		default:
			break;
		}
	}
	s->st.windows_ok = abisa_verifier_counts(s->ver)->windows_ok;
	if (s->oracle != NULL) {
		s->st.ref_windows = oracle_stats(s->oracle)->frames_verified /
				    ABISA_V2_FRAMES_PER_WINDOW;
	}
}

int64_t sim_now(const struct sim *s)
{
	return s->now;
}

struct sim_rng *sim_rng(struct sim *s)
{
	return &s->rng_sc;
}

const struct sim_cfg *sim_cfg(const struct sim *s)
{
	return &s->cfg;
}

void sim_at(struct sim *s, int64_t t_us)
{
	s->step_gen++;
	push(s, t_us, EV_SCN, 0, s->step_gen);
}

int sim_fault(struct sim *s, const char *words)
{
	char buf[128];
	char *argv[12];
	int argc = 0;
	char err[96];
	struct abisa_tx_fault_req req;

	snprintf(buf, sizeof(buf), "%s", words);
	for (char *p = strtok(buf, " "); p != NULL && argc < 12; p = strtok(NULL, " ")) {
		argv[argc++] = p;
	}
	err[0] = '\0';
	int r = abisa_tx_fault_parse(argc, argv, &req, err, sizeof(err));

	if (r < 0) {
		fprintf(stderr, "sim: fault \"%s\": %s\n", words, err);
		return r;
	}
	r = abisa_tx_fault(s->tx, s->now, &req);
	if (r == 0) {
		score_fault_armed(s->sc, s->now, words);
		if (s->cfg.verbose > 0) {
			printf("%9.3f S fault %s\n", (double)s->now / 1e6, words);
		}
	}
	return r;
}

bool sim_fault_idle(struct sim *s)
{
	struct abisa_tx_status st;

	abisa_tx_get_status(s->tx, &st);
	return st.txf == ABISA_TXF_NONE && st.paf == ABISA_TXF_NONE;
}

void sim_hash(struct sim *s, bool on)
{
	abisa_tx_set_hash(s->tx, s->now, on);
	if (on) {
		score_mark(s->sc, SIM_MARK_HASH_ON, s->now);
	} else {
		score_disrupt(s->sc, s->now);
	}
	if (s->cfg.verbose > 0) {
		printf("%9.3f S hash %s\n", (double)s->now / 1e6, on ? "on" : "off");
	}
}

void sim_lag(struct sim *s, bool on)
{
	abisa_tx_set_lag(s->tx, s->now, on);
}

void sim_blackout(struct sim *s, uint32_t ms)
{
	int64_t until = s->now + (int64_t)ms * 1000;

	score_disrupt(s->sc, s->now);
	if (until > s->blackout_until) {
		s->blackout_until = until;
	}
	score_mark(s->sc, SIM_MARK_BURST_END, s->blackout_until);
	score_blackout(s->sc, s->now, s->blackout_until);
	if (s->cfg.verbose > 0) {
		printf("%9.3f S blackout %ums\n", (double)s->now / 1e6, ms);
	}
}

void sim_pa_blackout(struct sim *s, uint32_t ms)
{
	int64_t until = s->now + (int64_t)ms * 1000;

	score_disrupt(s->sc, s->now);
	if (until > s->pa_blackout_until) {
		s->pa_blackout_until = until;
	}
	score_mark(s->sc, SIM_MARK_BURST_END, s->pa_blackout_until);
	if (s->cfg.verbose > 0) {
		printf("%9.3f S PA blackout %ums\n", (double)s->now / 1e6, ms);
	}
}

void sim_null_lost(struct sim *s, bool on)
{
	s->cfg.null_lost = on;
}

void sim_channel(struct sim *s, double sdu_loss, double pa_loss)
{
	if (sdu_loss >= 0) {
		s->cfg.sdu_loss = sdu_loss;
	}
	if (pa_loss >= 0) {
		s->cfg.pa_loss = pa_loss;
	}
}

void sim_rx_join(struct sim *s)
{
	if (s->joined) {
		return;
	}
	s->joined = true;
	s->epoch++;
	s->st.joins++;
	score_join(s->sc, s->now, sim_tx_lag_on(s));
	rxlog(s, "SYNC", "pa=synced bid=%06x", (unsigned int)s->bid);
	/* BIGInfo comes with the next PA events; the BIG sync takes a few ISO events. */
	int64_t d = rng_range(&s->rng, 0, s->cfg.pa_interval_us) + rng_range(&s->rng, 20000, 60000);

	push(s, s->now + d, EV_RX_START, 0, s->epoch);
}

void sim_rx_leave(struct sim *s)
{
	if (!s->joined) {
		return;
	}
	if (s->running) {
		abisa_verifier_stop(s->ver, rx_clock(s, s->now));
	}
	if (s->oracle != NULL) {
		oracle_rx_stop(s->oracle);
	}
	s->joined = false;
	s->running = false;
	s->epoch++;
	score_leave(s->sc, s->now);
	score_disrupt(s->sc, s->now);
	rxlog(s, "SYNC", "pa=lost reason=sim");
#if defined(SIM_HAVE_GATE)
	if (s->cfg.gate) {
		abisa_gate_source(&s->gate, false, s->bid, 0, rx_clock(s, s->now));
		gate_check(s);
	}
#endif
}

bool sim_rx_joined(const struct sim *s)
{
	return s->joined;
}

bool sim_tx_lag_on(const struct sim *s)
{
	struct abisa_tx_status st;

	abisa_tx_get_status(s->tx, &st);
	return st.lag_on;
}

bool sim_tx_hash_on(const struct sim *s)
{
	struct abisa_tx_status st;

	abisa_tx_get_status(s->tx, &st);
	return st.hash_on;
}

void sim_tx_status(struct sim *s, struct abisa_tx_status *st)
{
	abisa_tx_get_status(s->tx, st);
}

const struct abisa_counts *sim_rx_counts(const struct sim *s)
{
	return abisa_verifier_counts(s->ver);
}

uint8_t sim_rx_credit(const struct sim *s)
{
	return abisa_verifier_credit(s->ver);
}

bool sim_gate_authenticated(const struct sim *s)
{
#if defined(SIM_HAVE_GATE)
	return s->gate.authenticated;
#else
	(void)s;
	return true;
#endif
}

const struct oracle_stats *sim_ref_stats(const struct sim *s)
{
	return s->oracle != NULL ? oracle_stats(s->oracle) : NULL;
}

const struct sim_stats *sim_stats(const struct sim *s)
{
	return &s->st;
}
