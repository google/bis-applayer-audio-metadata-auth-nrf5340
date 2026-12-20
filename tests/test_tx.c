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
 * The broadcaster engine against a fake controller: a FIFO of 3 SDUs, one
 * event every 10ms that sends the oldest SDU (or a NULL event), and a
 * completion 1ms later. Checks the on-air frame sequence, the PA writes
 * (hashes, signature, lag, counters) and the log lines, for a clean stream
 * and for every fault.
 */
#include <stdlib.h>

#include "harness.h"
#include "abisa/abisa_crypto.h"
#include "abisa/abisa_tx.h"
#include "abisa/abisa_wire.h"
#include "abisa_crypto_openssl.h"
#include "abisa_tx_int.h"

#define SDU     40
#define T0      1000000 /* first event at 1 s */
#define MAX_EV  4000
#define MAX_ORD 8000
#define MAX_PA  600
#define MAX_LOG 16000
#define LOGLEN  200
#define MAX_PAY 600
#define MAX_PIPE 16

/* The ABISA test key pair, for interoperability in test builds. */
static const char seed[] = "BMR hash PA test key, NOT SECRET";
static uint8_t pub[ABISA_KEY_LEN];
static struct abisa_openssl o;
static struct abisa_crypto c;

struct pa_write {
	int64_t t;
	uint32_t oncount; /* completions seen when written */
	size_t len;
	uint8_t ad[ABISA_MAX_AD_SIZE + 2];
};

struct pay_rec {
	uint16_t c;
	uint32_t ts;
	uint16_t lag;
	uint32_t f;     /* UINT32_MAX for "-" */
	bool flt;
	uint32_t pa;    /* index of its PA write */
};

struct world {
	struct abisa_tx tx;
	struct abisa_tx_cfg cfg;
	struct abisa_tx_port port;
	uint32_t event;
	/* controller */
	int fifo_n;
	int fifo_cap;
	uint8_t fifo[4][ABISA_MAX_BIS][SDU];
	/* on air, per event: ordinal or -1 for a NULL event */
	int32_t air_ord[MAX_EV];
	uint8_t air_sdu[MAX_EV][ABISA_MAX_BIS][SDU];
	/* per ordinal */
	char otype[MAX_ORD];
	int32_t send_idx[MAX_ORD];
	uint32_t hseq[MAX_ORD];
	uint32_t n_hseq;
	uint32_t sends;
	uint32_t oncount;
	int send_fail;
	/* Like the SoftDevice Controller: an SDU's completion comes only once
	 * the next SDU is sent, so one stays outstanding while idle. */
	bool lag_ctl;
	bool held;
	uint32_t past_deadlines; /* abisa_tx_tick() deadlines not after now: a spin on target */
	/* The SoftDevice Controller as measured: SDUs complete as they move from
	 * the HCI stage (fifo) into a pipeline of `pipe` SDUs that go out one per
	 * event, and one SDU always stays behind in the HCI stage while idle. */
	int pipe;
	int q_n;
	uint32_t last_tx_ev;
	uint8_t q[MAX_PIPE][ABISA_MAX_BIS][SDU];
	/* PA */
	struct pa_write pa[MAX_PA];
	uint32_t n_pa;
	struct pay_rec pay[MAX_PAY];
	uint32_t n_pay;
	/* logs */
	char logs[MAX_LOG][LOGLEN];
	uint32_t n_logs;
	int64_t next_tick;
	int64_t next_proc;
};

static struct world *w;

/* The payload version the next world starts with; its N is world_start()'s n. */
static uint8_t g_proto = ABISA_VERSION_1;
/* The counter of the next world's first payload. */
static uint16_t g_first_counter = 100;

/* ---- fake app ---- */

static void fake_frame(uint32_t ord, uint8_t bis, uint8_t *out)
{
	uint32_t x = ord * 2654435761u + bis * 40503u + 7u;

	abisa_put_le32(out, ord);
	out[4] = bis;
	for (int i = 5; i < SDU; i++) {
		x ^= x << 13;
		x ^= x >> 17;
		x ^= x << 5;
		out[i] = (uint8_t)x;
	}
}

static int p_encode(void *user, uint32_t ordinal, uint8_t bis, uint8_t *out, uint16_t len)
{
	(void)user;
	if (len != SDU) {
		return -1;
	}
	fake_frame(ordinal, bis, out);
	return 0;
}

static int p_send(void *user, const struct abisa_buf *sdus, uint8_t num_bis)
{
	struct world *wd = user;
	uint32_t ord = abisa_get_le32(sdus[0].p);

	if (wd->send_fail > 0) {
		wd->send_fail--;
		return -5;
	}
	if (wd->fifo_n >= wd->fifo_cap) {
		return -105;
	}
	for (uint8_t b = 0; b < num_bis; b++) {
		memcpy(wd->fifo[wd->fifo_n][b], sdus[b].p, SDU);
	}
	wd->fifo_n++;
	if (ord < MAX_ORD) {
		wd->send_idx[ord] = (int32_t)wd->sends;
	}
	wd->sends++;
	return 0;
}

static int p_write_pa(void *user, const uint8_t *ad, size_t len)
{
	struct world *wd = user;
	struct pa_write *p;

	if (wd->n_pa >= MAX_PA || len > sizeof(p->ad)) {
		return -1;
	}
	p = &wd->pa[wd->n_pa++];
	p->t = 0;
	p->oncount = wd->oncount;
	p->len = len;
	memcpy(p->ad, ad, len);
	return 0;
}

static void p_log(void *user, int64_t now, const char *line)
{
	struct world *wd = user;
	unsigned long f, a, z, ts;
	unsigned int cc, lag;
	char t;

	(void)now;
	CHECK(strlen(line) + 12 <= 160);
	if (wd->n_logs < MAX_LOG) {
		snprintf(wd->logs[wd->n_logs++], LOGLEN, "%s", line);
	}
	if (sscanf(line, "T FRM f=%lu", &f) == 1 && strstr(line, " t=") != NULL && f < MAX_ORD) {
		t = strstr(line, " t=")[3];
		wd->otype[f] = t;
		if (t == 'h' || t == 'a' || t == 's') {
			wd->hseq[wd->n_hseq++] = (uint32_t)f;
		}
	} else if (strncmp(line, "T FLT kind=skippay ev=apply", 27) == 0) {
		const char *fp = strstr(line, " f=");

		if (fp != NULL && sscanf(fp, " f=%lu-%lu", &a, &z) == 2) {
			for (unsigned long i = a; i <= z && i < MAX_ORD; i++) {
				wd->otype[i] = 'y';
				wd->hseq[wd->n_hseq++] = (uint32_t)i;
			}
		}
	} else if (strncmp(line, "T PAY ", 6) == 0 && wd->n_pay < MAX_PAY) {
		struct pay_rec *r = &wd->pay[wd->n_pay++];

		memset(r, 0, sizeof(*r));
		if (sscanf(line, "T PAY c=%u ts=%lu lag=%x f=%lu", &cc, &ts, &lag, &f) == 4) {
			r->f = (uint32_t)f;
		} else {
			sscanf(line, "T PAY c=%u ts=%lu lag=%x", &cc, &ts, &lag);
			r->f = UINT32_MAX;
		}
		r->c = (uint16_t)cc;
		r->ts = (uint32_t)ts;
		r->lag = (uint16_t)lag;
		r->flt = strstr(line, " flt=") != NULL;
		r->pa = wd->n_pa - 1u;
	}
}

static int count_logs(const char *needle)
{
	int n = 0;

	for (uint32_t i = 0; i < w->n_logs; i++) {
		if (strstr(w->logs[i], needle) != NULL) {
			n++;
		}
	}
	return n;
}

static const char *find_log(const char *needle)
{
	for (uint32_t i = 0; i < w->n_logs; i++) {
		if (strstr(w->logs[i], needle) != NULL) {
			return w->logs[i];
		}
	}
	return NULL;
}

static void dump_logs(uint32_t from)
{
	for (uint32_t i = from; i < w->n_logs; i++) {
		if (strncmp(w->logs[i], "T FRM", 5) != 0) {
			fprintf(stderr, "  %s\n", w->logs[i]);
		}
	}
}

/* ---- the fake controller and scheduler ---- */

static void call_due(int64_t t)
{
	for (;;) {
		int64_t nt = w->next_tick < w->next_proc ? w->next_tick : w->next_proc;

		if (nt > t) {
			break;
		}
		if (w->next_tick <= w->next_proc) {
			int64_t d = abisa_tx_tick(&w->tx, nt);

			w->past_deadlines += d <= nt;
			w->next_tick = d > nt ? d : nt + 1;
		} else {
			int64_t d = abisa_tx_process(&w->tx, nt);

			w->next_proc = d > nt ? d : nt + 1;
		}
	}
}

/* Pipelined controller: moves from the HCI stage complete; one SDU stays behind. */
static void pipe_moves(int64_t t)
{
	while (w->q_n < w->pipe && w->fifo_n >= 2) {
		memcpy(w->q[w->q_n], w->fifo[0], sizeof(w->q[0]));
		w->q_n++;
		memmove(w->fifo[0], w->fifo[1], sizeof(w->fifo[0]) * 3);
		w->fifo_n--;
		w->oncount++;
		abisa_tx_on_sent(&w->tx, t);
		abisa_tx_tx_sync(&w->tx, t, (uint32_t)(T0 + (int64_t)w->last_tx_ev * 10000));
	}
}

static void step_pipe(void)
{
	int64_t t = T0 + (int64_t)w->event * 10000;
	uint32_t ev = w->event;

	call_due(t);
	if (w->q_n > 0) {
		memcpy(w->air_sdu[ev], w->q[0], sizeof(w->q[0]));
		w->air_ord[ev] = (int32_t)abisa_get_le32(w->q[0][0]);
		memmove(w->q[0], w->q[1], sizeof(w->q[0]) * (size_t)(w->q_n - 1));
		w->q_n--;
		w->last_tx_ev = ev;
	} else {
		w->air_ord[ev] = -1;
	}
	w->event++;
	if (w->next_proc > t + 2000) {
		w->next_proc = t + 2000;
	}
	call_due(t + 2000);
	/* The SDC fills its pipeline (and completes) just before each event. */
	call_due(t + 9000);
	pipe_moves(t + 9000);
}

static void step(void)
{
	int64_t t = T0 + (int64_t)w->event * 10000;
	uint32_t ev = w->event;
	bool sent = false;

	if (w->pipe > 0) {
		step_pipe();
		return;
	}
	call_due(t);
	if (w->fifo_n > 0) {
		memcpy(w->air_sdu[ev], w->fifo[0], sizeof(w->fifo[0]));
		w->air_ord[ev] = (int32_t)abisa_get_le32(w->fifo[0][0]);
		memmove(w->fifo[0], w->fifo[1], sizeof(w->fifo[0]) * 3);
		w->fifo_n--;
		sent = true;
	} else {
		w->air_ord[ev] = -1;
	}
	w->event++;
	call_due(t + 1000);
	if (sent && w->lag_ctl) {
		if (w->held) {
			w->oncount++;
			abisa_tx_on_sent(&w->tx, t + 1000);
			abisa_tx_tx_sync(&w->tx, t + 1000, (uint32_t)t);
		}
		w->held = true;
	} else if (sent) {
		w->oncount++;
		abisa_tx_on_sent(&w->tx, t + 1000);
		abisa_tx_tx_sync(&w->tx, t + 1000, (uint32_t)t);
	}
	if (w->next_proc > t + 2000) {
		w->next_proc = t + 2000;
	}
	call_due(t + 2000);
}

static void run(uint32_t events)
{
	for (uint32_t i = 0; i < events && w->event < MAX_EV; i++) {
		step();
	}
}

static int64_t now_us(void)
{
	return T0 + (int64_t)w->event * 10000 + 3000;
}

/*
 * lag_ctl: the controller keeps one completion back; pipe: it has a pipeline of
 * that many SDUs beyond the completions; sent_lag and ctlr_depth: what the
 * engine is told.
 */
static void world_start_ex(uint8_t num_bis, uint8_t n, uint32_t spacing_ms, bool lag_ctl,
			   int pipe, uint8_t sent_lag, uint8_t ctlr_depth)
{
	w = calloc(1, sizeof(*w));
	if (w == NULL) {
		abort();
	}
	w->fifo_cap = 3;
	w->lag_ctl = lag_ctl;
	w->pipe = pipe;
	for (uint32_t i = 0; i < MAX_ORD; i++) {
		w->send_idx[i] = -1;
	}
	w->port = (struct abisa_tx_port){
		.encode = p_encode,
		.send = p_send,
		.write_pa = p_write_pa,
		.log = p_log,
	};
	w->cfg = (struct abisa_tx_cfg){
		.port = &w->port,
		.user = w,
		.crypto = &c,
		.broadcast_id = 0xABCDEF,
		.num_bis = num_bis,
		.proto = g_proto,
		.hashes_per_bis = g_proto == ABISA_VERSION_1 ? n : 4,
		.v2_windows_per_bis = g_proto == ABISA_VERSION_2 ? n : 2,
		.sdu_len = SDU,
		.sdu_interval_us = 10000,
		.queue_depth = 2,
		.sent_lag = sent_lag,
		.ctlr_depth = ctlr_depth,
		/* The pipelined fake completes just before an event, like the SDC. */
		.slip_phase_us = pipe > 0 ? -5000 : 5000,
		.spacing_ms = spacing_ms,
		.first_counter = g_first_counter,
		.ts_base = 0,
		.hash_on = true,
		.lag_on = true,
	};
	CHECK_EQ(abisa_tx_init(&w->tx, &w->cfg), 0);
	abisa_tx_set_log_frames(&w->tx, true);
	CHECK_EQ(abisa_tx_start(&w->tx, T0 - 5000), 0);
	w->next_tick = T0 - 4000;
	w->next_proc = T0 - 4000;
}

static void world_start_lag(uint8_t num_bis, uint8_t n, uint32_t spacing_ms, bool lag_ctl,
			    uint8_t sent_lag)
{
	world_start_ex(num_bis, n, spacing_ms, lag_ctl, 0, sent_lag, 0);
}

static void world_start(uint8_t num_bis, uint8_t n, uint32_t spacing_ms)
{
	world_start_ex(num_bis, n, spacing_ms, false, 0, 0, 0);
}

static void world_end(void)
{
	free(w);
	w = NULL;
}

static int fault(const char *cmd)
{
	char buf[96];
	char *argv[8];
	int argc = 0;
	struct abisa_tx_fault_req req;
	char err[96];
	int r;

	snprintf(buf, sizeof(buf), "%s", cmd);
	for (char *tok = strtok(buf, " "); tok != NULL && argc < 8; tok = strtok(NULL, " ")) {
		argv[argc++] = tok;
	}
	r = abisa_tx_fault_parse(argc, argv, &req, err, sizeof(err));
	if (r != 0) {
		fprintf(stderr, "parse '%s': %s\n", cmd, err);
		return r;
	}
	return abisa_tx_fault(&w->tx, now_us(), &req);
}

/* ---- checks ---- */

static void frame_content(uint32_t ord, uint8_t bis, uint8_t *out)
{
	if (w->otype[ord] == 'y') {
		abisa_tx_synth_sdu(ord, bis, out, SDU);
	} else {
		fake_frame(ord, bis, out);
	}
}

static int hseq_index(uint32_t f)
{
	for (uint32_t i = 0; i < w->n_hseq; i++) {
		if (w->hseq[i] == f) {
			return (int)i;
		}
	}
	return -1;
}

/*
 * The hashes payload p, starting at hashed ordinal f, must carry: 4 octets of
 * AES-CMAC over 5 frames (version 1), or 8 octets of SHA-256 over the
 * payload's salt and 10 frames (version 2). out holds them in AD order.
 */
static bool expected_hashes(const struct abisa_payload *p, uint32_t f, uint8_t *out,
			    uint32_t *newest)
{
	const uint8_t b_n = p->f.num_bis, n = p->f.hashes_per_bis;
	const unsigned int fpw = abisa_frames_per_window(p->f.version);
	const unsigned int hl = abisa_hash_len(p->f.version);
	int j = hseq_index(f);

	if (j < 0 || (uint32_t)j + fpw * n > w->n_hseq) {
		return false;
	}
	for (uint8_t b = 0; b < b_n; b++) {
		for (uint8_t k = 0; k < n; k++) {
			uint8_t sdu[ABISA_MAX_FRAMES_PER_WINDOW][SDU];
			struct abisa_buf parts[ABISA_MAX_FRAMES_PER_WINDOW];
			uint8_t *h = &out[hl * (b * n + k)];

			for (unsigned int i = 0; i < fpw; i++) {
				frame_content(w->hseq[(unsigned int)j + fpw * k + i], b, sdu[i]);
				parts[i].p = sdu[i];
				parts[i].len = SDU;
			}
			if (p->f.version == ABISA_VERSION_2) {
				uint8_t salt[ABISA_V2_SALT_LEN];

				abisa_v2_salt(salt, p->f.broadcast_id, p->f.timestamp,
					      (uint8_t)p->f.counter, (uint8_t)(b + 1u), k);
				abisa_v2_window_hash(&c, salt, parts, h);
			} else {
				c.cmac4(c.ctx, parts, 5, h);
			}
		}
	}
	*newest = w->hseq[(unsigned int)j + fpw * n - 1u];
	return true;
}

/* Check a genuine payload write: format, signature, ID, hashes and lag. */
static bool check_payload(const struct pay_rec *r)
{
	const struct pa_write *pw = &w->pa[r->pa];
	struct abisa_payload p;
	uint8_t exp[ABISA_MAX_HASH_OCTETS];
	uint32_t newest = 0;
	bool ok = true;

	if (abisa_wire_parse(pw->ad, pw->len, &p) != ABISA_WIRE_OK) {
		fprintf(stderr, "c=%u doesn't parse\n", r->c);
		return false;
	}
	const unsigned int hl = abisa_hash_len(p.f.version);

	ok &= p.f.counter == r->c && p.f.broadcast_id == 0xABCDEF && p.f.timestamp == r->ts;
	ok &= abisa_verify_ad(&c, (const uint8_t(*)[32])pub, 1, pw->ad, pw->len) == 0;
	if (!expected_hashes(&p, r->f, exp, &newest)) {
		fprintf(stderr, "c=%u: frames from %lu not known\n", r->c, (unsigned long)r->f);
		return false;
	}
	for (unsigned int i = 0; i < (unsigned int)p.f.num_bis * p.f.hashes_per_bis; i++) {
		if (memcmp(p.ad + ABISA_OFF_HASHES + hl * i, &exp[hl * i], hl) != 0) {
			fprintf(stderr, "c=%u hash %u differs\n", r->c, i);
			ok = false;
		}
	}
	if (abisa_lag_present(p.f.lag_field) && newest < MAX_ORD && w->send_idx[newest] >= 0 &&
	    (w->otype[newest] == 'h' || w->otype[newest] == 'a')) {
		uint32_t after = (uint32_t)w->send_idx[newest] + 1u;
		uint32_t lag = pw->oncount > after ? pw->oncount - after : 0u;

		if ((p.f.lag_field & ABISA_LAG_MASK) != lag) {
			fprintf(stderr, "c=%u lag %u, expected %u\n", r->c,
				p.f.lag_field & ABISA_LAG_MASK, lag);
			ok = false;
		}
	}
	return ok;
}

/* Check every genuine payload; returns how many. */
static int check_all_payloads(void)
{
	int n = 0;

	for (uint32_t i = 0; i < w->n_pay; i++) {
		if (!w->pay[i].flt) {
			CHECK(check_payload(&w->pay[i]));
			n++;
		}
	}
	return n;
}

static int null_events(uint32_t from, uint32_t to)
{
	int n = 0;

	for (uint32_t e = from; e < to && e < w->event; e++) {
		n += w->air_ord[e] < 0;
	}
	return n;
}

/* On-air ordinals: returns the number of frames that differ from their encoding. */
static int altered_on_air(uint32_t from, uint32_t to)
{
	int n = 0;

	for (uint32_t e = from; e < to && e < w->event; e++) {
		uint8_t ref[SDU];

		if (w->air_ord[e] < 0) {
			continue;
		}
		fake_frame((uint32_t)w->air_ord[e], 0, ref);
		n += memcmp(ref, w->air_sdu[e][0], SDU) != 0;
	}
	return n;
}

/* ---- tests ---- */

static void test_crc32(void)
{
	CHECK_EQ(abisa_tx_crc32((const uint8_t *)"123456789", 9), 0xCBF43926u);
}

static void test_clean_stream(void)
{
	world_start(1, 4, 100);
	run(1100); /* 11 s */
	CHECK_EQ(null_events(0, w->event), 0);
	for (uint32_t e = 0; e < w->event; e++) {
		CHECK_EQ(w->air_ord[e], (int32_t)e);
	}
	CHECK_EQ(altered_on_air(0, w->event), 0);
	/* One payload per 200ms, consecutive counters from 100, all valid. */
	CHECK(w->n_pay >= 54);
	for (uint32_t i = 0; i < w->n_pay; i++) {
		CHECK_EQ(w->pay[i].c, 100 + i);
		CHECK_EQ(w->pay[i].f, 20 * i);
		CHECK(!w->pay[i].flt);
		CHECK(w->pay[i].lag & ABISA_LAG_PRESENT);
	}
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK_EQ(w->n_pa, w->n_pay);
	CHECK(count_logs("T STAT frames=") >= 1);
	CHECK(count_logs("T INF kind=start bid=abcdef b=1 n=4 sdu=40 q=2") == 1);
	CHECK_EQ(count_logs("T ERR"), 0);
	CHECK_EQ(count_logs("T NOWR"), 0);
	CHECK_EQ(count_logs("T SLIP"), 0);

	struct abisa_tx_status st;

	abisa_tx_get_status(&w->tx, &st);
	CHECK_EQ(st.in_flight, 2);
	CHECK_EQ(st.writes, w->n_pa);
	CHECK(st.have_last && st.last_counter == w->pay[w->n_pay - 1].c);
	world_end();
}

static void test_two_bis(void)
{
	world_start(2, 4, 100);
	run(300);
	CHECK(w->n_pay >= 13);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK_EQ(w->pa[0].len, ABISA_V1_AD_SIZE(2, 4));
	world_end();
}

static void test_lag_and_spacing(void)
{
	uint32_t before;

	world_start(1, 4, 100);
	run(200);
	/* Writes 300ms apart: payloads wait (lag > 0) and some are coalesced. */
	CHECK_EQ(abisa_tx_set_spacing(&w->tx, now_us(), 300), 0);
	before = w->n_pay;
	run(300);
	CHECK(count_logs("why=coalesced") >= 2);
	CHECK(w->n_pay - before >= 9 && w->n_pay - before <= 11);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	{
		bool lagged = false;

		for (uint32_t i = before; i < w->n_pay; i++) {
			lagged |= (w->pay[i].lag & ABISA_LAG_MASK) > 0;
			if (i > before) {
				int64_t gap = (int64_t)w->pa[w->pay[i].pa].oncount -
					      w->pa[w->pay[i - 1].pa].oncount;
				CHECK(gap >= 29);
			}
		}
		CHECK(lagged);
	}
	/* Counters stay consecutive across written and coalesced payloads. */
	CHECK_EQ(w->pay[w->n_pay - 1].c - w->pay[0].c + 1,
		 (int)w->n_pay + count_logs("why=coalesced"));
	/* lag off: the field is 0 */
	abisa_tx_set_lag(&w->tx, now_us(), false);
	CHECK_EQ(abisa_tx_set_spacing(&w->tx, now_us(), 100), 0);
	before = w->n_pay;
	run(100);
	CHECK(w->n_pay > before);
	for (uint32_t i = before + 1; i < w->n_pay; i++) {
		CHECK_EQ(w->pay[i].lag, 0);
	}
	CHECK(count_logs("T INF kind=lag_off") == 1);
	CHECK_EQ(abisa_tx_set_spacing(&w->tx, now_us(), 20000), -EINVAL);
	world_end();
}

static void test_hash_off_on(void)
{
	uint32_t pay_before, pa_before;
	struct abisa_payload p;
	uint16_t last;

	world_start(1, 4, 100);
	run(250);
	pay_before = w->n_pay;
	pa_before = w->n_pa;
	last = w->pay[w->n_pay - 1].c;
	abisa_tx_set_hash(&w->tx, now_us(), false);
	run(100);
	/* The placeholder: same size, company 0xFFFF, zero-filled. */
	CHECK_EQ(w->n_pay, pay_before);
	CHECK_EQ(w->n_pa, pa_before + 1);
	CHECK_EQ(w->pa[pa_before].len, 98);
	CHECK_EQ(abisa_wire_parse(w->pa[pa_before].ad, 98, &p), ABISA_WIRE_PLACEHOLDER);
	CHECK(count_logs("t=u") >= 90);
	abisa_tx_set_hash(&w->tx, now_us(), true);
	run(100);
	CHECK(w->n_pay >= pay_before + 3);
	/* No counter value is reused; a jump is explained by unwritten payloads. */
	CHECK(w->pay[pay_before].c > last);
	CHECK_EQ(w->pay[pay_before].c - last - 1, count_logs("T NOWR"));
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK(count_logs("T INF kind=hash_off") == 1 && count_logs("T INF kind=hash_on") == 1);
	world_end();
}

static void test_alter(void)
{
	world_start(1, 4, 100);
	run(110);
	CHECK_EQ(fault("alter 2"), 0);
	CHECK_EQ(fault("alter"), -EBUSY);
	run(100);
	CHECK_EQ(altered_on_air(0, w->event), 2);
	CHECK_EQ(count_logs("T FLT kind=alter ev=apply"), 2);
	/* Rotating windows: 0, then 1, at frame 2 of the window. */
	{
		const char *a = find_log("T FLT kind=alter ev=apply");
		unsigned int cc;
		unsigned long f, win;

		CHECK(a != NULL && sscanf(a, "T FLT kind=alter ev=apply c=%u f=%lu w=%lu", &cc, &f,
					  &win) == 3);
		CHECK_EQ(win, 0);
		CHECK_EQ(f % 20, 2);
		CHECK(strstr(a, "exp=alr:altered") != NULL);
		/* The payload's hashes cover the original frames, not the altered ones. */
		for (uint32_t i = 0; i < w->n_pay; i++) {
			if (w->pay[i].c == cc) {
				CHECK_EQ(w->pay[i].f, f - 2);
			}
		}
	}
	CHECK(count_logs("w=1 exp=alr:altered") == 1);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK_EQ(count_logs("t=a"), 2);
	/* A fixed window, including the last. */
	CHECK_EQ(fault("alter 1 3"), 0);
	run(60);
	CHECK(count_logs("w=3 exp=alr:altered") == 1);
	CHECK_EQ(altered_on_air(0, w->event), 3);
	CHECK_EQ(fault("alter 1 4"), -EINVAL);
	world_end();
}

static void test_alter45(void)
{
	uint32_t from;

	world_start(1, 4, 100);
	run(110);
	CHECK_EQ(fault("alter45 1"), 0);
	from = w->event;
	run(200);
	/* 5 payloads (1 s), 16 of every 20 frames altered. */
	CHECK_EQ(altered_on_air(from, w->event), 5 * 16);
	CHECK(count_logs("T FLT kind=alter45 ev=apply") == 1);
	CHECK(count_logs("T FLT kind=alter45 ev=end") == 1);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	world_end();
}

static void test_extra(void)
{
	uint32_t from;
	int x = 0;

	world_start(1, 4, 100);
	run(105);
	from = w->event;
	CHECK_EQ(fault("extra 3"), 0);
	run(60);
	for (uint32_t e = from; e < w->event; e++) {
		if (w->air_ord[e] >= 0 && w->otype[w->air_ord[e]] == 'x') {
			x++;
		}
	}
	CHECK_EQ(x, 3);
	CHECK_EQ(null_events(0, w->event), 0);
	CHECK(count_logs("kind=extra ev=apply") == 1);
	CHECK(strstr(find_log("kind=extra ev=apply"), "n=3 at=start exp=alr:extra_frames") != NULL);
	/* The extra frames sit between payloads; the hashes skip them. */
	{
		const char *l = find_log("kind=extra ev=apply");
		unsigned int cc;
		unsigned long a, z;

		CHECK(l != NULL && sscanf(l, "T FLT kind=extra ev=apply c=%u f=%lu-%lu", &cc, &a, &z) == 3);
		CHECK_EQ(z - a, 2);
		for (uint32_t i = 0; i < w->n_pay; i++) {
			if (w->pay[i].c == cc) {
				CHECK_EQ(w->pay[i].f, z + 1);
			}
		}
	}
	CHECK_EQ(fault("extra 2 mid"), 0);
	run(60);
	CHECK(count_logs("n=2 at=mid exp=alr:extra_frames") == 1);
	CHECK_EQ(count_logs("t=x"), 5);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	world_end();
}

static void test_skip(void)
{
	int missing = 0;

	world_start(1, 4, 100);
	run(105);
	CHECK_EQ(fault("skip 4"), 0);
	run(60);
	for (uint32_t ord = 0; ord < 150; ord++) {
		missing += w->send_idx[ord] < 0;
	}
	CHECK_EQ(missing, 4);
	CHECK_EQ(count_logs("t=s"), 4);
	CHECK_EQ(null_events(0, w->event), 0);
	CHECK(count_logs("kind=skip ev=apply") == 1 && count_logs("exp=alr:missing_frames") == 1);
	/* Counters stay consecutive: the skipped frames are part of a payload. */
	for (uint32_t i = 1; i < w->n_pay; i++) {
		CHECK_EQ(w->pay[i].c, w->pay[i - 1].c + 1);
	}
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK_EQ(fault("skip 2"), -EINVAL);
	world_end();
}

static void test_skippay(void)
{
	int jumps = 0;

	world_start(1, 4, 100);
	run(105);
	CHECK_EQ(fault("skippay 2"), 0);
	run(100);
	CHECK_EQ(count_logs("why=skippay"), 2);
	for (uint32_t i = 1; i < w->n_pay; i++) {
		int d = w->pay[i].c - w->pay[i - 1].c;

		CHECK(d == 1 || d == 3);
		jumps += d == 3;
	}
	CHECK_EQ(jumps, 1);
	CHECK_EQ(null_events(0, w->event), 0);
	{
		int missing = 0;

		for (uint32_t ord = 0; ord < 300; ord++) {
			missing += w->send_idx[ord] < 0 && w->otype[ord] == 'y';
		}
		CHECK_EQ(missing, 40);
	}
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	world_end();
}

static void test_freeze(void)
{
	uint32_t pa_before;
	int64_t longest = 0;

	world_start(1, 4, 100);
	run(110);
	pa_before = w->n_pa;
	CHECK_EQ(fault("freeze 1"), 0);
	run(250);
	CHECK(count_logs("T FLT kind=freeze ev=apply") == 1);
	CHECK(count_logs("T FLT kind=freeze ev=end c=") == 1);
	CHECK(count_logs("why=frozen") >= 3);
	for (uint32_t i = pa_before + 1; i < w->n_pa; i++) {
		int64_t gap = (int64_t)w->pa[i].oncount - w->pa[i - 1].oncount;

		if (gap > longest) {
			longest = gap;
		}
	}
	/* About 1 s without a PA write while audio continues. */
	CHECK(longest >= 99 && longest <= 105);
	CHECK_EQ(null_events(0, w->event), 0);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	world_end();
}

static void test_replay(void)
{
	world_start(1, 4, 100);
	run(400);
	CHECK_EQ(fault("replay 3"), 0);
	/* count 1, the default: the arm line and the writes are as before the burst option */
	CHECK(find_log("T FLT kind=replay ev=arm age=3") != NULL);
	CHECK_EQ(count_logs("T FLT kind=replay ev=arm age=3 n="), 0);
	run(60);
	CHECK(count_logs("T FLT kind=replay ev=apply") == 1);
	CHECK_EQ(count_logs("T FLT kind=replay ev=end"), 0);
	CHECK_EQ(count_logs("why=replay"), 0);
	for (uint32_t i = 0; i < w->n_pay; i++) {
		if (w->pay[i].flt) {
			const struct pa_write *rp = &w->pa[w->pay[i].pa];
			int matches = 0;
			uint32_t back = 0;

			/* identical to the genuine write 3 genuine writes earlier */
			for (uint32_t k = 0; k < w->pay[i].pa; k++) {
				if (w->pa[k].len == rp->len && memcmp(w->pa[k].ad, rp->ad, rp->len) == 0) {
					matches++;
					back = w->pay[i].pa - k;
				}
			}
			CHECK_EQ(matches, 1);
			CHECK_EQ(back, 4); /* 3 genuine writes back, plus the one just before */
			CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[32])pub, 1, rp->ad, rp->len), 0);
		}
	}
	CHECK_EQ(check_all_payloads(), (int)w->n_pay - 1);
	world_end();
}

/*
 * replay 20 15: 15 stored payloads in a row, oldest first (20 genuine writes back, then 19, ...,
 * 6), one per payload period, with no genuine write between them; then genuine writes resume.
 */
static void test_replay_burst(void)
{
	static uint32_t gen[MAX_PAY];
	uint32_t ng = 0, first = UINT32_MAX, last = 0, nrep = 0;
	const char *end;

	world_start(1, 4, 100);
	run(700); /* 35 payloads: 21 or more stored */
	CHECK_EQ(fault("replay 20 15"), 0);
	CHECK(find_log("T FLT kind=replay ev=arm age=20 n=15") != NULL);
	CHECK_EQ(fault("freeze 1"), -EBUSY); /* one PA fault at a time */
	run(450);
	CHECK_EQ(count_logs("T FLT kind=replay ev=apply"), 15);
	end = find_log("T FLT kind=replay ev=end c=");
	CHECK(end != NULL && strstr(end, " n=15 exp=alr:replay") != NULL);
	CHECK(find_log("T FLT kind=replay ev=apply c=") != NULL &&
	      strstr(find_log("T FLT kind=replay ev=apply c="), " age=20 ") != NULL);
	CHECK(count_logs("why=replay") >= 13); /* the genuine payloads held back */
	for (uint32_t i = 0; i < w->n_pay; i++) {
		if (w->pay[i].flt) {
			if (first == UINT32_MAX) {
				first = i;
			}
			last = i;
			nrep++;
		} else if (first == UINT32_MAX) {
			gen[ng++] = w->pay[i].pa;
		}
	}
	CHECK_EQ(nrep, 15);
	CHECK_EQ(last - first + 1u, 15); /* no genuine write in between */
	CHECK(ng > 20);
	for (uint32_t k = 0; k < 15 && ng > 20; k++) {
		const struct pa_write *rp = &w->pa[w->pay[first + k].pa];
		const struct pa_write *orig = &w->pa[gen[ng - 1u - (20u - k)]];

		/* byte for byte the genuine write 20 - k genuine writes before the burst */
		CHECK(rp->len == orig->len && memcmp(rp->ad, orig->ad, rp->len) == 0);
		CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[32])pub, 1, rp->ad, rp->len), 0);
		if (k > 0) {
			uint32_t d = rp->oncount - w->pa[w->pay[first + k - 1u].pa].oncount;

			CHECK(d >= 19 && d <= 21); /* one payload period apart */
		}
	}
	/* Genuine writes resume, the counter moved on over the burst. */
	CHECK(last + 1u < w->n_pay && !w->pay[last + 1u].flt);
	CHECK(first > 0 && w->pay[last + 1u].c > w->pay[first - 1u].c + 14u);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay - 15);
	world_end();
}

/* abisa fault clear in the middle of a burst ends it at once; genuine writes resume. */
static void test_replay_burst_clear(void)
{
	char needle[64];
	int applied;

	world_start(1, 4, 100);
	run(700);
	CHECK_EQ(fault("replay 20 15"), 0);
	run(80);
	applied = count_logs("T FLT kind=replay ev=apply");
	CHECK(applied >= 2 && applied < 15);
	CHECK_EQ(fault("clear"), 0);
	snprintf(needle, sizeof(needle), "T FLT kind=replay ev=end n=%d why=clear", applied);
	CHECK(find_log(needle) != NULL);
	run(300);
	CHECK_EQ(count_logs("T FLT kind=replay ev=apply"), applied);
	CHECK_EQ(count_logs("T FLT kind=replay ev=end c="), 0);
	CHECK(w->n_pay > 0 && !w->pay[w->n_pay - 1u].flt);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay - applied);
	CHECK_EQ(fault("replay 3"), 0); /* free again */
	world_end();
}

/* Fewer payloads stored than asked for: the burst starts at the oldest and stops at age 1. */
static void test_replay_burst_short_history(void)
{
	const char *end;
	int applied;

	world_start(1, 4, 100);
	run(250); /* about 12 payloads */
	CHECK_EQ(fault("replay 20 15"), 0);
	run(450);
	applied = count_logs("T FLT kind=replay ev=apply");
	CHECK(applied >= 8 && applied < 15);
	end = find_log("T FLT kind=replay ev=end c=");
	CHECK(end != NULL);
	if (end != NULL) {
		char n[16];

		snprintf(n, sizeof(n), " n=%d ", applied);
		CHECK(strstr(end, n) != NULL);
	}
	CHECK_EQ(count_logs(" age=1 exp=alr:replay"), 1);
	CHECK_EQ(count_logs(" age=0 "), 0);
	world_end();
}

static void test_pa_faults(void)
{
	struct abisa_payload p;
	int bad = 0, bcid = 0, ver = 0;

	world_start(1, 4, 100);
	run(110);
	CHECK_EQ(fault("badsig 2"), 0);
	CHECK_EQ(fault("bcid"), -EBUSY);
	run(60);
	CHECK_EQ(fault("bcid 1"), 0);
	run(30);
	CHECK_EQ(fault("version 3 1"), 0);
	run(30);
	CHECK_EQ(fault("version 1"), -EINVAL);
	for (uint32_t i = 0; i < w->n_pay; i++) {
		const struct pa_write *pw = &w->pa[w->pay[i].pa];
		enum abisa_wire_result r = abisa_wire_parse(pw->ad, pw->len, &p);

		if (!w->pay[i].flt) {
			continue;
		}
		if (r == ABISA_WIRE_OK && p.f.broadcast_id == 0xABCDEF) {
			CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[32])pub, 1, pw->ad, pw->len), -1);
			bad++;
		} else if (r == ABISA_WIRE_OK && p.f.broadcast_id == (0xABCDEF ^ 1)) {
			CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[32])pub, 1, pw->ad, pw->len), 0);
			bcid++;
		} else if (r == ABISA_WIRE_UNSUPPORTED_VERSION) {
			CHECK_EQ(pw->ad[ABISA_OFF_VERSION], 3);
			CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[32])pub, 1, pw->ad, pw->len), 0);
			ver++;
		}
	}
	CHECK_EQ(bad, 2);
	CHECK_EQ(bcid, 1);
	CHECK_EQ(ver, 1);
	CHECK_EQ(count_logs("exp=alr:signature"), 2);
	CHECK_EQ(count_logs("exp=alr:broadcast_id"), 1);
	CHECK_EQ(count_logs("exp=cv:unsupported"), 1);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay - 4);
	/* counters stay consecutive through faulty writes */
	for (uint32_t i = 1; i < w->n_pay; i++) {
		CHECK_EQ(w->pay[i].c, w->pay[i - 1].c + 1);
	}
	world_end();
}

static void test_malformed(void)
{
	static const char *const kinds[] = {"len+1", "len-1", "b0", "n0", "bn", "trunc"};
	static const enum abisa_wire_result want[] = {
		ABISA_WIRE_MALFORMED_LENGTH, ABISA_WIRE_MALFORMED_LENGTH, ABISA_WIRE_MALFORMED_COUNTS,
		ABISA_WIRE_MALFORMED_COUNTS, ABISA_WIRE_MALFORMED_COUNTS, ABISA_WIRE_MALFORMED_LENGTH,
	};
	/* A stand-in BASE AD before the ABISA AD, as in the app's PA data. */
	static const uint8_t base[] = {0x07, 0x16, 0x51, 0x18, 0x40, 0x9c, 0x00, 0x01};

	world_start(1, 4, 100);
	run(110);
	for (unsigned int k = 0; k < 6; k++) {
		char cmd[32];
		uint32_t before = w->n_pay;

		snprintf(cmd, sizeof(cmd), "malformed %s", kinds[k]);
		CHECK_EQ(fault(cmd), 0);
		run(30);
		for (uint32_t i = before; i < w->n_pay; i++) {
			const struct pa_write *pw = &w->pa[w->pay[i].pa];
			uint8_t pa[300];
			size_t off = 0, len = 0;
			struct abisa_payload p;
			enum abisa_wire_result r;

			if (!w->pay[i].flt) {
				continue;
			}
			memcpy(pa, base, sizeof(base));
			memcpy(pa + sizeof(base), pw->ad, pw->len);
			r = abisa_wire_find(pa, sizeof(base) + pw->len, &off, &len);
			if (r == ABISA_WIRE_OK) {
				r = abisa_wire_parse(pa + off, len, &p);
			}
			if (r != want[k]) {
				fprintf(stderr, "malformed %s gave %s\n", kinds[k], abisa_wire_result_str(r));
			}
			CHECK_EQ(r, want[k]);
		}
	}
	CHECK_EQ(count_logs("exp=alr:malformed"), 6);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay - 6);
	world_end();
}

static void test_suspend(void)
{
	uint32_t from, pay_before;
	uint16_t last;
	const char *l;
	unsigned long f, ms, drop;

	world_start(1, 4, 100);
	run(103);
	from = w->event;
	CHECK_EQ(fault("suspend 0.5"), 0);
	run(150);
	/* About 50 NULL events, then audio again. */
	CHECK(null_events(from, w->event) >= 49 && null_events(from, w->event) <= 52);
	l = find_log("T FLT kind=suspend ev=apply");
	CHECK(l != NULL && sscanf(l, "T FLT kind=suspend ev=apply f=%lu ms=%lu drop=%lu", &f, &ms,
				  &drop) == 3);
	CHECK_EQ(drop, 12); /* the partial payload dropped at position 12 */
	CHECK_EQ(ms, 500);
	CHECK(count_logs("T FLT kind=suspend ev=end") == 1);
	/* The partial used no counter; the next payload starts after the resume. */
	pay_before = 0;
	for (uint32_t i = 0; i < w->n_pay; i++) {
		if (w->pay[i].f > f) {
			pay_before = i;
			break;
		}
	}
	CHECK(pay_before > 0);
	last = w->pay[pay_before - 1].c;
	CHECK_EQ(w->pay[pay_before].c, last + 1);
	CHECK_EQ(w->pay[pay_before].f, f + 1);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK_EQ(count_logs("T NOWR"), 0);
	world_end();
}

static void test_slips(void)
{
	uint32_t from;
	int missing = 0;

	world_start(1, 4, 100);
	run(100);
	from = w->event;
	CHECK_EQ(fault("slip late 1"), 0);
	run(40);
	CHECK_EQ(null_events(from, w->event), 1);
	CHECK_EQ(count_logs("src=inj"), 1);
	CHECK(strstr(find_log("src=inj"), "T SLIP kind=late n=1 f=") != NULL);
	CHECK_EQ(count_logs("src=mon"), 1); /* the monitor saw the NULL event */
	CHECK(strstr(find_log("src=mon"), "T SLIP kind=late n=1 f=") != NULL);
	from = w->event;
	CHECK_EQ(fault("slip late 2"), 0);
	run(40);
	CHECK_EQ(null_events(from, w->event), 2);
	CHECK_EQ(count_logs("T SLIP kind=late n=2"), 2); /* injected, and seen by the monitor */
	/* Frames continue in order across late slips. */
	for (uint32_t e = 1, prev = 0; e < w->event; e++) {
		if (w->air_ord[e] >= 0) {
			if (prev != 0) {
				CHECK_EQ((uint32_t)w->air_ord[e], prev + 1);
			}
			prev = (uint32_t)w->air_ord[e];
		}
	}
	from = w->event;
	CHECK_EQ(fault("slip early 2"), 0);
	run(40);
	CHECK_EQ(null_events(from, w->event), 0);
	for (uint32_t ord = 0; ord < 300; ord++) {
		missing += w->send_idx[ord] < 0 && w->otype[ord] == 's';
	}
	CHECK_EQ(missing, 2);
	CHECK(count_logs("T SLIP kind=early n=2") >= 1);
	/* A pair of early slips 300ms apart. */
	CHECK_EQ(fault("slip pair early 300"), 0);
	run(60);
	CHECK_EQ(count_logs("T FLT kind=slip_pair ev=apply"), 2);
	{
		unsigned long f1 = 0, f2 = 0;
		int k = 0;

		for (uint32_t i = 0; i < w->n_logs; i++) {
			if (strstr(w->logs[i], "T FLT kind=slip_pair ev=apply") != NULL) {
				sscanf(w->logs[i], "T FLT kind=slip_pair ev=apply f=%lu", k++ ? &f2 : &f1);
			}
		}
		CHECK(f2 - f1 >= 30 && f2 - f1 <= 32);
	}
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK_EQ(fault("slip pair late 100"), -EINVAL);
	CHECK_EQ(w->past_deadlines, 0u);
	world_end();
}

/* Each frame on air is the one after the previous frame on air. */
static bool frames_in_order(void)
{
	for (uint32_t e = 1, prev = 0; e < w->event; e++) {
		if (w->air_ord[e] >= 0) {
			if (prev != 0 && (uint32_t)w->air_ord[e] != prev + 1u) {
				return false;
			}
			prev = (uint32_t)w->air_ord[e];
		}
	}
	return true;
}

/*
 * A controller that keeps one completion back while it has nothing to send
 * (the SoftDevice Controller): the queue never drains to 0. Told so
 * (sent_lag 1), late slips give exactly n NULL events and then go on.
 */
static void test_slips_sent_lag(void)
{
	struct abisa_tx_status st;
	uint32_t from;

	world_start_lag(1, 4, 100, true, 1);
	run(100);
	from = w->event;
	CHECK_EQ(fault("slip late 1"), 0);
	run(40);
	CHECK_EQ(null_events(from, w->event), 1);
	CHECK_EQ(count_logs("T SLIP kind=late n=1"), 2); /* injected, and seen by the monitor */
	from = w->event;
	CHECK_EQ(fault("slip late 2"), 0);
	run(40);
	CHECK_EQ(null_events(from, w->event), 2);
	CHECK_EQ(count_logs("T SLIP kind=late n=2"), 2);
	from = w->event;
	CHECK_EQ(fault("slip pair late 300"), 0);
	run(80);
	CHECK_EQ(count_logs("T FLT kind=slip_pair ev=apply"), 2);
	CHECK_EQ(null_events(from, w->event), 2);
	CHECK(frames_in_order()); /* late slips delay frames, they don't drop any */
	from = w->event;
	CHECK_EQ(fault("slip pair early 300"), 0);
	run(80);
	CHECK_EQ(count_logs("T FLT kind=slip_pair ev=apply"), 4);
	CHECK_EQ(null_events(from, w->event), 0);
	CHECK_EQ(count_logs("T ERR what=slip_drain"), 0);
	CHECK_EQ(w->past_deadlines, 0u);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	abisa_tx_get_status(&w->tx, &st);
	CHECK_EQ(st.txf, ABISA_TXF_NONE);
	world_end();
}

/* Told 0 by mistake: the queue never drains, and the late slip still ends. */
static void test_slip_drain_timeout(void)
{
	struct abisa_tx_status st;
	uint32_t from;

	world_start_lag(1, 4, 100, true, 0);
	run(100);
	from = w->event;
	CHECK_EQ(fault("slip late 1"), 0);
	run(40);
	CHECK_EQ(count_logs("T ERR what=slip_drain q=1"), 1);
	CHECK_EQ(count_logs("T FLT kind=slip_late ev=apply"), 1);
	CHECK(null_events(from, w->event) >= 1);
	abisa_tx_get_status(&w->tx, &st);
	CHECK_EQ(st.txf, ABISA_TXF_NONE);
	from = w->event;
	run(50);
	CHECK_EQ(null_events(from, w->event), 0);
	CHECK(frames_in_order());
	world_end();
}

/*
 * The SoftDevice Controller as measured on the DK: 10 SDUs still go out after
 * their completions. Told so (ctlr_depth 10), late slips and suspends put the
 * asked-for empty events on air; told nothing, a late slip puts none.
 */
static void test_slips_ctlr_pipeline(void)
{
	uint32_t from;

	world_start_ex(1, 4, 100, false, 10, 1, 10);
	run(150);
	CHECK_EQ(null_events(50, w->event), 0);
	from = w->event;
	CHECK_EQ(fault("slip late 1"), 0);
	run(60);
	CHECK_EQ(null_events(from, w->event), 1);
	from = w->event;
	CHECK_EQ(fault("slip late 2"), 0);
	run(60);
	CHECK_EQ(null_events(from, w->event), 2);
	from = w->event;
	CHECK_EQ(fault("slip pair late 300"), 0);
	run(100);
	CHECK_EQ(count_logs("T FLT kind=slip_pair ev=apply"), 2);
	CHECK_EQ(null_events(from, w->event), 2);
	CHECK(frames_in_order());
	from = w->event;
	CHECK_EQ(fault("suspend 0.05"), 0);
	run(100);
	CHECK_EQ(null_events(from, w->event), 5);
	CHECK(frames_in_order());
	CHECK_EQ(count_logs("T ERR what=slip_drain"), 0);
	CHECK_EQ(w->past_deadlines, 0u);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	world_end();

	/* As seen on the DK: refilled half an interval late, a late slip gives n + 1. */
	world_start_ex(1, 4, 100, false, 10, 1, 10);
	w->tx.cfg.slip_phase_us = 5000;
	run(150);
	from = w->event;
	CHECK_EQ(fault("slip late 1"), 0);
	run(60);
	CHECK_EQ(null_events(from, w->event), 2);
	world_end();

	world_start_ex(1, 4, 100, false, 10, 1, 0);
	run(150);
	from = w->event;
	CHECK_EQ(fault("slip late 1"), 0);
	run(60);
	CHECK_EQ(count_logs("T FLT kind=slip_late ev=apply"), 1);
	CHECK_EQ(null_events(from, w->event), 0);
	/* As measured on the DK: a suspend of s ms leaves (s - 100) / 10 empty events. */
	from = w->event;
	CHECK_EQ(fault("suspend 0.05"), 0);
	run(100);
	CHECK_EQ(null_events(from, w->event), 0);
	from = w->event;
	CHECK_EQ(fault("suspend 0.15"), 0);
	run(100);
	CHECK_EQ(null_events(from, w->event), 5);
	world_end();
}

static void test_clear_and_busy(void)
{
	uint32_t from;

	world_start(1, 4, 100);
	run(100);
	CHECK_EQ(fault("suspend 5"), 0);
	run(30);
	CHECK(w->tx.suspended);
	CHECK_EQ(fault("freeze 2"), 0);
	CHECK_EQ(fault("clear"), 0);
	CHECK(!w->tx.suspended);
	from = w->event;
	run(50);
	CHECK(null_events(from, w->event) <= 1);
	CHECK(count_logs("T FLT kind=clear ev=apply") == 1);
	{
		struct abisa_tx_status st;

		abisa_tx_get_status(&w->tx, &st);
		CHECK_EQ(st.txf, ABISA_TXF_NONE);
		CHECK_EQ(st.paf, ABISA_TXF_NONE);
	}
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	world_end();
}

static void test_send_error_recovers(void)
{
	world_start(1, 4, 100);
	run(100);
	w->send_fail = 1;
	run(50);
	CHECK_EQ(count_logs("T ERR what=send"), 1);
	CHECK(null_events(0, w->event) <= 1);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	world_end();
}

/* A controller that returns no usable anchors doesn't produce slip reports. */
static void test_monitor_ignores_bad_anchors(void)
{
	world_start(1, 4, 100);
	run(50);
	for (int i = 0; i < 20; i++) {
		abisa_tx_tx_sync(&w->tx, now_us(), 12345u);
	}
	run(20);
	CHECK_EQ(count_logs("src=mon"), 0);
	CHECK_EQ(count_logs("T ERR what=tx_sync"), 1);
	world_end();
}

/* Starting with hashing off: the placeholder goes out at once. */
static void test_start_hash_off(void)
{
	struct abisa_payload p;

	w = calloc(1, sizeof(*w));
	if (w == NULL) {
		abort();
	}
	w->fifo_cap = 3;
	for (uint32_t i = 0; i < MAX_ORD; i++) {
		w->send_idx[i] = -1;
	}
	w->port = (struct abisa_tx_port){
		.encode = p_encode, .send = p_send, .write_pa = p_write_pa, .log = p_log};
	w->cfg = (struct abisa_tx_cfg){
		.port = &w->port, .user = w, .crypto = &c, .broadcast_id = 0xABCDEF, .num_bis = 1,
		.proto = ABISA_VERSION_1,
		.hashes_per_bis = 4, .sdu_len = SDU, .sdu_interval_us = 10000, .queue_depth = 3,
		.spacing_ms = 100, .hash_on = false, .lag_on = true};
	CHECK_EQ(abisa_tx_init(&w->tx, &w->cfg), 0);
	abisa_tx_set_log_frames(&w->tx, true);
	CHECK_EQ(abisa_tx_start(&w->tx, T0 - 5000), 0);
	w->next_tick = T0 - 4000;
	w->next_proc = T0 - 4000;
	run(100);
	CHECK_EQ(w->n_pa, 1);
	CHECK_EQ(abisa_wire_parse(w->pa[0].ad, w->pa[0].len, &p), ABISA_WIRE_PLACEHOLDER);
	CHECK_EQ(w->n_pay, 0);
	CHECK_EQ(null_events(0, w->event), 0);
	abisa_tx_set_hash(&w->tx, now_us(), true);
	run(100);
	CHECK(w->n_pay >= 4);
	CHECK_EQ(w->pay[0].c, 0);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	world_end();
}

/* ---- version 2 payloads ---- */

/* Start a world that builds version 2 payloads with N windows per BIS. */
static void world_start_v2(uint8_t num_bis, uint8_t n, uint16_t first_counter)
{
	g_proto = ABISA_VERSION_2;
	g_first_counter = first_counter;
	world_start(num_bis, n, 100);
	g_proto = ABISA_VERSION_1;
	g_first_counter = 100;
}

/* The AD of written payload i, parsed. */
static enum abisa_wire_result pay_parse(uint32_t i, struct abisa_payload *p)
{
	const struct pa_write *pw = &w->pa[w->pay[i].pa];

	return abisa_wire_parse(pw->ad, pw->len, p);
}

/* A receiver's replay rule: is (ts, ctr) new after (ts0, ctr0)? */
static bool v2_accepts(uint32_t ts0, uint8_t ctr0, uint32_t ts, uint8_t ctr)
{
	const uint8_t ahead = (uint8_t)(ctr - ctr0);

	return ts > ts0 || (ts == ts0 && ahead >= 1 && ahead <= ABISA_V2_SAME_TS_MAX);
}

static void test_v2_clean_stream(void)
{
	struct abisa_tx_status st;
	const char *l;

	world_start_v2(1, 2, 100);
	run(1100); /* 11 s */
	CHECK_EQ(null_events(0, w->event), 0);
	CHECK_EQ(altered_on_air(0, w->event), 0);
	/* One payload per 200ms (2 windows of 100ms), counters from 100, all valid. */
	CHECK(w->n_pay >= 54);
	for (uint32_t i = 0; i < w->n_pay; i++) {
		const struct pa_write *pw = &w->pa[w->pay[i].pa];
		struct abisa_payload p;

		CHECK_EQ(w->pay[i].c, 100 + i);
		CHECK_EQ(w->pay[i].f, 20 * i);
		CHECK(!w->pay[i].flt);
		CHECK(w->pay[i].lag & ABISA_LAG_PRESENT);
		CHECK_EQ(pw->len, 98);
		CHECK_EQ(pw->ad[ABISA_OFF_LEN], 97);
		CHECK_EQ(pw->ad[ABISA_OFF_VERSION], 2);
		CHECK_EQ(pw->ad[ABISA_OFF_V2_RESERVED], 0);
		CHECK_EQ(pw->ad[ABISA_OFF_NUM_BIS], 1);
		CHECK_EQ(pw->ad[ABISA_OFF_NUM_HASH], 2);
		CHECK_EQ(pay_parse(i, &p), ABISA_WIRE_OK);
		/* The timestamp is the uptime second in which the payload completed. */
		CHECK(p.f.timestamp >= 1 && p.f.timestamp <= 12);
		if (i > 0) {
			CHECK(w->pay[i].ts >= w->pay[i - 1].ts);
			CHECK(v2_accepts(w->pay[i - 1].ts, (uint8_t)w->pay[i - 1].c, w->pay[i].ts,
					 (uint8_t)w->pay[i].c));
		}
	}
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK_EQ(w->n_pa, w->n_pay);
	CHECK(count_logs(
		      "T INF kind=start bid=abcdef b=1 n=2 sdu=40 q=2 sp=100 hash=1 lag=1 v=2") ==
	      1);
	/* T PAY lines carry 2 hashes of 16 hex digits and end with v=2. */
	l = find_log("T PAY c=100 ");
	CHECK(l != NULL);
	if (l != NULL) {
		const char *h = strstr(l, " h=");
		size_t len = strlen(l);

		CHECK(h != NULL && strcspn(h + 3, " ") == 33 && h[3 + 16] == ',');
		CHECK(len > 4 && strcmp(l + len - 4, " v=2") == 0);
	}
	CHECK_EQ(count_logs(" v=2"), (int)w->n_pay + 1);
	CHECK_EQ(count_logs("T PAYH"), 0);
	CHECK_EQ(count_logs("T ERR"), 0);
	CHECK_EQ(count_logs("T NOWR"), 0);
	abisa_tx_get_status(&w->tx, &st);
	CHECK_EQ(st.proto, ABISA_VERSION_2);
	CHECK_EQ(st.hashes_per_bis, 2);
	CHECK_EQ(st.frames_per_payload, 20);
	CHECK(st.have_last && st.last_counter == w->pay[w->n_pay - 1].c);
	world_end();
}

static void test_v2_shapes(void)
{
	/* B = 2, N = 2: 114 octets, 4 hashes on the T PAY line. */
	world_start_v2(2, 2, 0);
	run(300);
	CHECK(w->n_pay >= 13);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK_EQ(w->pa[0].len, 114);
	CHECK_EQ(count_logs("T PAYH"), 0);
	world_end();
	/* B = 2, N = 3: 130 octets, 30 frames per payload; hashes 4 and 5 go on a T PAYH line. */
	world_start_v2(2, 3, 0);
	run(400);
	CHECK(w->n_pay >= 12);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK_EQ(w->pa[0].len, 130);
	CHECK_EQ(w->pay[1].f, 30);
	CHECK_EQ(count_logs("T PAYH"), (int)w->n_pay);
	CHECK(find_log("T PAYH c=0 i=4 h=") != NULL);
	world_end();
	/* B = 1, N = 1: 90 octets, a payload every 100ms. */
	world_start_v2(1, 1, 0);
	run(300);
	CHECK(w->n_pay >= 28);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK_EQ(w->pa[0].len, 90);
	world_end();
}

/* The 8-bit counter wraps 0xFF -> 0x00, and the timestamp moves on with it. */
static void test_v2_counter_wrap(void)
{
	struct abisa_tx_status st;
	bool wrapped = false;

	world_start_v2(1, 2, 250);
	run(400);
	CHECK(w->n_pay >= 18);
	for (uint32_t i = 0; i < w->n_pay; i++) {
		/* As sent and as logged: the low 8 bits. */
		CHECK_EQ(w->pay[i].c, (250 + i) & 0xFF);
		if (i == 0) {
			continue;
		}
		CHECK(v2_accepts(w->pay[i - 1].ts, (uint8_t)w->pay[i - 1].c, w->pay[i].ts,
				 (uint8_t)w->pay[i].c));
		if (w->pay[i].c == 0) {
			/* 0xFF and 0x00 never share a timestamp. */
			CHECK_EQ(w->pay[i - 1].c, 0xFF);
			CHECK(w->pay[i].ts > w->pay[i - 1].ts);
			wrapped = true;
		}
	}
	CHECK(wrapped);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	/* Inside, the counter keeps its 16 bits (the resume record saves them). */
	abisa_tx_get_status(&w->tx, &st);
	CHECK(st.building_counter > 255);
	CHECK_EQ(st.last_counter, w->pay[w->n_pay - 1].c);
	world_end();
}

/* A pause mid-payload: the partial payload is dropped, never an older one reused. */
static void test_v2_suspend(void)
{
	uint32_t from, k = 0;
	const char *l;
	unsigned long f, ms, drop;

	world_start_v2(1, 2, 100);
	run(103);
	from = w->event;
	CHECK_EQ(fault("suspend 0.5"), 0);
	run(150);
	CHECK(null_events(from, w->event) >= 49 && null_events(from, w->event) <= 52);
	l = find_log("T FLT kind=suspend ev=apply");
	CHECK(l != NULL && sscanf(l, "T FLT kind=suspend ev=apply f=%lu ms=%lu drop=%lu", &f, &ms,
				  &drop) == 3);
	CHECK_EQ(drop, 12); /* default position 10 * (N / 2) + 2 */
	for (uint32_t i = 0; i < w->n_pay; i++) {
		if (w->pay[i].f > f) {
			k = i;
			break;
		}
	}
	CHECK(k > 0);
	/* The partial used no counter and no timestamp; the next payload starts on resume. */
	CHECK_EQ(w->pay[k].c, w->pay[k - 1].c + 1);
	CHECK_EQ(w->pay[k].f, f + 1);
	CHECK(w->pay[k].ts >= w->pay[k - 1].ts);
	for (uint32_t i = 1; i < w->n_pay; i++) {
		/* Every write is a new (Timestamp, Counter): nothing signed earlier comes back. */
		CHECK(v2_accepts(w->pay[i - 1].ts, (uint8_t)w->pay[i - 1].c, w->pay[i].ts,
				 (uint8_t)w->pay[i].c));
		CHECK(w->pay[i].f >= w->pay[i - 1].f + 20);
	}
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK_EQ(count_logs("T NOWR"), 0);
	world_end();
}

static void test_v2_frame_faults(void)
{
	uint32_t from;

	/* alter: one frame of window 1 changes after it is hashed. */
	world_start_v2(1, 2, 100);
	run(103);
	from = w->event;
	CHECK_EQ(fault("alter 1 1"), 0);
	run(60);
	CHECK_EQ(altered_on_air(from, w->event), 1);
	CHECK(find_log("T FLT kind=alter ev=apply") != NULL);
	CHECK(strstr(find_log("T FLT kind=alter ev=apply"), " w=1 ") != NULL);
	CHECK_EQ(fault("alter 1 2"), -EINVAL); /* N = 2: windows 0 and 1 */
	/* alter45: every frame but the first of each 10-frame window, for 2 payloads. */
	from = w->event;
	CHECK_EQ(fault("alter45 0.4"), 0);
	run(100);
	CHECK_EQ(altered_on_air(from, w->event), 2 * 2 * 9);
	/* Slips: early ones read as missing frames to a version 2 receiver, late ones verify. */
	CHECK_EQ(fault("slip early 1"), 0);
	run(40);
	CHECK(find_log("T FLT kind=slip_early ev=apply") != NULL);
	CHECK(strstr(find_log("T FLT kind=slip_early ev=apply"), "exp=alr:missing_frames") != NULL);
	CHECK_EQ(fault("slip late 1"), 0);
	run(60);
	CHECK(find_log("T FLT kind=slip_late ev=apply") != NULL);
	CHECK(strstr(find_log("T FLT kind=slip_late ev=apply"), "exp=ok") != NULL);
	/* skippay: 2 payloads of frames hashed, never sent, never written. */
	CHECK_EQ(fault("skippay 2"), 0);
	run(60);
	CHECK_EQ(count_logs("why=skippay"), 2);
	CHECK(strstr(find_log("T FLT kind=skippay ev=apply"), " n=40 ") != NULL);
	/* Positions count the 20 frames of a payload. */
	CHECK_EQ(fault("suspend 0.1 19"), 0);
	run(60);
	CHECK_EQ(fault("suspend 0.1 20"), -EINVAL);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK_EQ(count_logs("T ERR"), 0);
	world_end();
}

static void test_v2_pa_faults(void)
{
	/* A stand-in BASE AD before the ABISA AD, as in the app's PA data. */
	static const uint8_t base[] = {0x07, 0x16, 0x51, 0x18, 0x40, 0x9c, 0x00, 0x01};
	static const char *const kinds[] = {"len+1", "len-1", "b0", "n0", "bn", "trunc", "rsv"};
	static const enum abisa_wire_result want[] = {
		ABISA_WIRE_MALFORMED_LENGTH,   ABISA_WIRE_MALFORMED_LENGTH,
		ABISA_WIRE_MALFORMED_COUNTS,   ABISA_WIRE_MALFORMED_COUNTS,
		ABISA_WIRE_MALFORMED_COUNTS,   ABISA_WIRE_MALFORMED_LENGTH,
		ABISA_WIRE_MALFORMED_RESERVED,
	};
	int faulty = 0, ver = 0;

	world_start_v2(1, 2, 100);
	run(110);
	for (unsigned int k = 0; k < 7; k++) {
		char cmd[32];
		uint32_t before = w->n_pay;

		snprintf(cmd, sizeof(cmd), "malformed %s", kinds[k]);
		CHECK_EQ(fault(cmd), 0);
		run(30);
		for (uint32_t i = before; i < w->n_pay; i++) {
			const struct pa_write *pw = &w->pa[w->pay[i].pa];
			uint8_t pa[300];
			size_t off = 0, len = 0;
			struct abisa_payload p;
			enum abisa_wire_result r;

			if (!w->pay[i].flt) {
				continue;
			}
			faulty++;
			memcpy(pa, base, sizeof(base));
			memcpy(pa + sizeof(base), pw->ad, pw->len);
			r = abisa_wire_find(pa, sizeof(base) + pw->len, &off, &len);
			if (r == ABISA_WIRE_OK) {
				r = abisa_wire_parse(pa + off, len, &p);
			}
			if (r != want[k]) {
				fprintf(stderr, "v2 malformed %s gave %s\n", kinds[k],
					abisa_wire_result_str(r));
			}
			CHECK_EQ(r, want[k]);
			if (k == 4) {
				/* B x N just over version 2's limit of 21. */
				CHECK_EQ(pw->ad[ABISA_OFF_NUM_BIS] * pw->ad[ABISA_OFF_NUM_HASH],
					 22);
			}
			if (k == 6) {
				/* The reserved octet is set under a valid signature. */
				CHECK_EQ(pw->ad[ABISA_OFF_V2_RESERVED], 0x01);
				CHECK_EQ(abisa_verify_ad(&c, (const uint8_t(*)[32])pub, 1, pw->ad,
							 pw->len),
					 0);
			}
		}
	}
	CHECK_EQ(faulty, 7);
	CHECK_EQ(count_logs("exp=alr:malformed"), 7);
	/* The version fault sends a version no parser accepts: not 1, not 2. */
	CHECK_EQ(fault("version 1"), -EINVAL);
	CHECK_EQ(fault("version 2"), -EINVAL);
	CHECK_EQ(fault("version 3 1"), 0);
	run(30);
	CHECK_EQ(fault("version 0 1"), 0);
	run(30);
	for (uint32_t i = 0; i < w->n_pay; i++) {
		const struct pa_write *pw = &w->pa[w->pay[i].pa];
		struct abisa_payload p;

		if (w->pay[i].flt && abisa_wire_parse(pw->ad, pw->len, &p) ==
					     ABISA_WIRE_UNSUPPORTED_VERSION) {
			CHECK(pw->ad[ABISA_OFF_VERSION] == 3 || pw->ad[ABISA_OFF_VERSION] == 0);
			CHECK_EQ(
				abisa_verify_ad(&c, (const uint8_t (*)[32])pub, 1, pw->ad, pw->len),
				0);
			ver++;
		}
	}
	CHECK_EQ(ver, 2);
	CHECK_EQ(count_logs("exp=cv:unsupported"), 2);
	/* badsig, bcid, and a replayed old payload: still version 2 ADs. */
	CHECK_EQ(fault("badsig 1"), 0);
	run(30);
	CHECK_EQ(fault("bcid 1"), 0);
	run(30);
	CHECK_EQ(fault("replay 5"), 0);
	run(60);
	CHECK(find_log("flt=replay v=2") != NULL);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay - 7 - 2 - 2 - 1);
	/* Counters stay consecutive (mod 256) through faulty writes; the replay repeats one. */
	world_end();

	/* The reserved octet exists in version 2 only. */
	world_start(1, 4, 100);
	run(50);
	CHECK_EQ(fault("malformed rsv"), -EINVAL);
	CHECK_EQ(fault("version 2"), -EINVAL);
	world_end();
}

static void test_v2_hash_off_on(void)
{
	struct abisa_payload p;
	uint32_t before;

	world_start_v2(1, 2, 100);
	run(110);
	before = w->n_pa;
	abisa_tx_set_hash(&w->tx, now_us(), false);
	run(100);
	/* The placeholder has the size of a version 2 payload of this B and N. */
	CHECK_EQ(w->n_pa, before + 1);
	CHECK_EQ(w->pa[before].len, 98);
	CHECK_EQ(abisa_wire_parse(w->pa[before].ad, w->pa[before].len, &p), ABISA_WIRE_PLACEHOLDER);
	abisa_tx_set_hash(&w->tx, now_us(), true);
	run(100);
	CHECK(w->n_pa > before + 3);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	for (uint32_t i = 1; i < w->n_pay; i++) {
		CHECK_EQ(w->pay[i].c, w->pay[i - 1].c + 1);
	}
	world_end();
}

/* "abisa proto": switching between version 2 and version 1 while streaming. */
static void test_proto_switch(void)
{
	struct abisa_tx_status st;
	struct abisa_payload p;
	uint32_t n_v2, n_v1;

	world_start_v2(1, 2, 100);
	run(110);
	n_v2 = w->n_pay;
	CHECK(n_v2 >= 5);
	CHECK_EQ(abisa_tx_set_proto(&w->tx, now_us(), ABISA_VERSION_2), 0); /* no change */
	CHECK_EQ(count_logs("T INF kind=proto"), 0);
	CHECK_EQ(abisa_tx_set_proto(&w->tx, now_us(), 3), -EINVAL);
	CHECK_EQ(abisa_tx_set_proto(&w->tx, now_us(), 0), -EINVAL);
	/* Version 1 with N = 4: the same 200ms payload, the same 98 octets. */
	CHECK_EQ(abisa_tx_set_proto(&w->tx, now_us(), ABISA_VERSION_1), 0);
	CHECK_EQ(count_logs("T INF kind=proto v=1 n=4"), 1);
	run(110);
	CHECK(w->n_pay >= n_v2 + 4);
	abisa_tx_get_status(&w->tx, &st);
	CHECK_EQ(st.proto, ABISA_VERSION_1);
	CHECK_EQ(st.hashes_per_bis, 4);
	CHECK_EQ(st.frames_per_payload, 20);
	/* A fault's positions count frames of the version in use: no switch while one is armed. */
	CHECK_EQ(fault("freeze 0.3"), 0);
	CHECK_EQ(abisa_tx_set_proto(&w->tx, now_us(), ABISA_VERSION_2), -EBUSY);
	CHECK_EQ(fault("clear"), 0);
	run(20);
	n_v1 = w->n_pay;
	CHECK_EQ(abisa_tx_set_proto(&w->tx, now_us(), ABISA_VERSION_2), 0);
	CHECK_EQ(count_logs("T INF kind=proto v=2 n=2"), 1);
	run(110);
	CHECK(w->n_pay >= n_v1 + 4);
	for (uint32_t i = 0; i < w->n_pay; i++) {
		const uint8_t want = (i < n_v2 || i >= n_v1) ? ABISA_VERSION_2 : ABISA_VERSION_1;

		CHECK_EQ(pay_parse(i, &p), ABISA_WIRE_OK);
		CHECK_EQ(p.f.version, want);
		CHECK_EQ(p.f.hashes_per_bis, want == ABISA_VERSION_2 ? 2 : 4);
		CHECK_EQ(w->pa[w->pay[i].pa].len, 98);
		/* The counter carries on across switches; each payload starts after the last. */
		if (i > 0) {
			CHECK_EQ((uint8_t)w->pay[i].c, (uint8_t)(w->pay[i - 1].c + 1));
			CHECK(w->pay[i].f >= w->pay[i - 1].f + 20);
		}
	}
	/* The payloads being built at the 2 switches were dropped, not written. */
	CHECK(w->pay[n_v2].f > w->pay[n_v2 - 1].f + 20);
	CHECK(w->pay[n_v1].f > w->pay[n_v1 - 1].f + 20);
	CHECK_EQ(check_all_payloads(), (int)w->n_pay);
	CHECK_EQ(count_logs("T ERR"), 0);
	world_end();
}

static void test_v2_bad_config(void)
{
	struct abisa_tx tx;
	struct abisa_tx_status st;
	struct abisa_tx_port port = {.encode = p_encode, .send = p_send, .write_pa = p_write_pa,
				    .log = p_log};
	struct abisa_tx_cfg cfg = {.port = &port, .crypto = &c, .num_bis = 1,
				  .sdu_len = SDU, .sdu_interval_us = 10000, .queue_depth = 2};
	struct abisa_crypto no_sha = c;

	/* Left at 0: version 2 with N = 2, and version 1 with N = 4 for a switch. */
	CHECK_EQ(abisa_tx_init(&tx, &cfg), 0);
	abisa_tx_get_status(&tx, &st);
	CHECK_EQ(st.proto, ABISA_VERSION_2);
	CHECK_EQ(st.hashes_per_bis, 2);
	CHECK_EQ(st.frames_per_payload, 20);
	cfg.proto = 3;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), -1);
	cfg.proto = ABISA_VERSION_2;
	/* B x N <= 21, and N within what the builder buffers. */
	cfg.v2_windows_per_bis = 22;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), -1);
	cfg.v2_windows_per_bis = ABISA_V2_BUILD_WINDOWS + 1;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), -1);
	cfg.v2_windows_per_bis = ABISA_V2_BUILD_WINDOWS;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), 0);
	abisa_tx_get_status(&tx, &st);
	CHECK_EQ(st.frames_per_payload, 10 * ABISA_V2_BUILD_WINDOWS);
	/* Both hashes are needed, whichever version it starts with. */
	no_sha.sha256_8 = NULL;
	cfg.crypto = &no_sha;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), -1);
	cfg.proto = ABISA_VERSION_1;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), -1);
	cfg.crypto = &c;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), 0);
	/* A version 1 N that a later switch couldn't take is found at the switch. */
	cfg.proto = ABISA_VERSION_2;
	cfg.v2_windows_per_bis = 2;
	cfg.hashes_per_bis = 44;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), 0);
	CHECK_EQ(abisa_tx_set_proto(&tx, 0, ABISA_VERSION_1), -EINVAL);
	abisa_tx_get_status(&tx, &st);
	CHECK_EQ(st.proto, ABISA_VERSION_2);
}

static void test_bad_config(void)
{
	struct abisa_tx tx;
	struct abisa_tx_port port = {.encode = p_encode, .send = p_send, .write_pa = p_write_pa,
				    .log = p_log};
	struct abisa_tx_cfg cfg = {.port = &port, .crypto = &c, .num_bis = 1,
				  .proto = ABISA_VERSION_1, .hashes_per_bis = 4,
				  .sdu_len = SDU, .sdu_interval_us = 10000, .queue_depth = 2};

	CHECK_EQ(abisa_tx_init(&tx, &cfg), 0);
	cfg.queue_depth = 4;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), -1);
	cfg.queue_depth = 2;
	cfg.sent_lag = 2;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), -1);
	cfg.sent_lag = 1;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), 0);
	cfg.sent_lag = 0;
	cfg.slip_phase_us = -10000;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), -1);
	cfg.slip_phase_us = 9999;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), 0);
	cfg.slip_phase_us = 0;
	cfg.hashes_per_bis = 44;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), -1);
	cfg.hashes_per_bis = 4;
	cfg.sdu_len = ABISA_TX_MAX_SDU + 1;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), -1);
	cfg.sdu_len = SDU;
	port.send = NULL;
	CHECK_EQ(abisa_tx_init(&tx, &cfg), -1);
	CHECK_EQ(abisa_tx_start(&tx, 0), -EINVAL);
}

static void test_parse(void)
{
	struct abisa_tx_fault_req r;
	char err[80];
	char a0[] = "slip", a1[] = "pair", a2[] = "late", a3[] = "500", a4[] = "2";
	char *v1[] = {a0, a1, a2, a3, a4};
	char b0[] = "freeze", b1[] = "2.5";
	char *v2[] = {b0, b1};
	char c0[] = "malformed", c1[] = "trunc", c2[] = "3";
	char *v3[] = {c0, c1, c2};
	char d0[] = "bogus";
	char *v4[] = {d0};
	char e0[] = "suspend", e1[] = "1", e2[] = "7";
	char *v5[] = {e0, e1, e2};

	CHECK_EQ(abisa_tx_fault_parse(5, v1, &r, err, sizeof(err)), 0);
	CHECK_EQ(r.kind, ABISA_TXF_SLIP_PAIR);
	CHECK(!r.early);
	CHECK_EQ(r.ms, 500);
	CHECK_EQ(r.n, 2);
	CHECK_EQ(abisa_tx_fault_parse(2, v2, &r, err, sizeof(err)), 0);
	CHECK_EQ(r.kind, ABISA_TXF_FREEZE);
	CHECK_EQ(r.ms, 2500);
	CHECK_EQ(abisa_tx_fault_parse(3, v3, &r, err, sizeof(err)), 0);
	CHECK_EQ(r.mal, ABISA_TX_MAL_TRUNC);
	CHECK_EQ(r.n, 3);
	CHECK(abisa_tx_fault_parse(1, v4, &r, err, sizeof(err)) < 0);
	CHECK(strstr(err, "unknown fault") != NULL);
	CHECK_EQ(abisa_tx_fault_parse(3, v5, &r, err, sizeof(err)), 0);
	CHECK_EQ(r.pos, 7);
	CHECK_EQ(r.ms, 1000);
	CHECK(strlen(abisa_tx_fault_usage()) > 50);
	CHECK(strcmp(abisa_tx_fault_name(ABISA_TXF_SKIPPAY), "skippay") == 0);

	/* replay [age] [count] */
	{
		char q0[] = "replay", q20[] = "20", q15[] = "15", q32[] = "32", q26[] = "26";
		char q5[] = "5", q6[] = "6", qz[] = "0", q1[] = "1", q31[] = "31", q25[] = "25";
		char *u1[] = {q0};
		char *u2[] = {q0, q20, q15};
		char *u3[] = {q0, q32};
		char *u4[] = {q0, q20, q26};
		char *u5[] = {q0, q5, q6};
		char *u6[] = {q0, qz};
		char *u7[] = {q0, q20, qz};
		char *u8[] = {q0, q1, q1, q1};
		char *u9[] = {q0, q31, q25};
		struct abisa_tx_fault_req q = {.kind = ABISA_TXF_REPLAY};

		CHECK_EQ(abisa_tx_fault_parse(1, u1, &r, err, sizeof(err)), 0);
		CHECK_EQ(r.kind, ABISA_TXF_REPLAY);
		CHECK_EQ(abisa_tx_fault_check(&r, ABISA_VERSION_1, 1, 4), 0);
		CHECK_EQ(r.age, 10); /* defaults */
		CHECK_EQ(r.count, 1);
		CHECK_EQ(abisa_tx_fault_parse(3, u2, &r, err, sizeof(err)), 0);
		CHECK_EQ(r.age, 20);
		CHECK_EQ(r.count, 15);
		CHECK_EQ(abisa_tx_fault_check(&r, ABISA_VERSION_1, 1, 4), 0);
		CHECK_EQ(abisa_tx_fault_parse(3, u9, &r, err, sizeof(err)), 0); /* both maxima */
		CHECK_EQ(abisa_tx_fault_check(&r, ABISA_VERSION_1, 1, 4), 0);
		CHECK(abisa_tx_fault_parse(2, u3, &r, err, sizeof(err)) < 0);
		CHECK(strstr(err, "age") != NULL);
		CHECK(abisa_tx_fault_parse(3, u4, &r, err, sizeof(err)) < 0);
		CHECK(strstr(err, "count") != NULL);
		CHECK(abisa_tx_fault_parse(3, u5, &r, err, sizeof(err)) < 0); /* count > age */
		CHECK(abisa_tx_fault_parse(2, u6, &r, err, sizeof(err)) < 0);
		CHECK(abisa_tx_fault_parse(3, u7, &r, err, sizeof(err)) < 0);
		CHECK(abisa_tx_fault_parse(4, u8, &r, err, sizeof(err)) < 0);
		/* The checks behind abisa_tx_fault(), for callers that skip the parser. */
		q.age = 31;
		q.count = 25;
		CHECK_EQ(abisa_tx_fault_check(&q, ABISA_VERSION_1, 1, 4), 0);
		q.count = 26;
		CHECK_EQ(abisa_tx_fault_check(&q, ABISA_VERSION_1, 1, 4), -EINVAL);
		q.age = 32;
		q.count = 1;
		CHECK_EQ(abisa_tx_fault_check(&q, ABISA_VERSION_1, 1, 4), -EINVAL);
		q.age = 5;
		q.count = 6;
		CHECK_EQ(abisa_tx_fault_check(&q, ABISA_VERSION_1, 1, 4), -EINVAL);
	}
}

/* abisa pa: milliseconds to and from 1.25ms units. */
static void test_pa_interval(void)
{
	static const struct {
		const char *s;
		int units; /* -1: rejected */
	} cases[] = {
		{"100", 80},      {"55", 44},      {"102.5", 82},  {"102", 82},   {"101.25", 81},
		{"101.3", 81},    {"101.9", 82},   {"10", 8},      {"1000", 800}, {"1000.00", 800},
		{"100.", 80},     {"9.99", -1},    {"1000.01", -1}, {"0", -1},    {"", -1},
		{".", -1},        {".5", -1},      {"abc", -1},    {"-5", -1},    {"1e3", -1},
		{"12.345", -1},   {"1.2.3", -1},   {"99999", -1},  {" 100", -1},  {"100ms", -1},
	};
	char buf[16];
	uint16_t u;

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		u = 0xFFFF;
		if (cases[i].units < 0) {
			CHECK(abisa_tx_pa_parse(cases[i].s, &u) < 0);
			CHECK_EQ(u, 0xFFFF);
		} else {
			CHECK_EQ(abisa_tx_pa_parse(cases[i].s, &u), 0);
			CHECK_EQ(u, cases[i].units);
		}
	}
	CHECK(abisa_tx_pa_parse(NULL, &u) < 0);
	CHECK(abisa_tx_pa_parse("100", NULL) < 0);

	CHECK_EQ(abisa_tx_pa_units(100), 80);
	CHECK_EQ(abisa_tx_pa_units(102), 82);
	CHECK_EQ(abisa_tx_pa_units(10), 8);
	CHECK_EQ(abisa_tx_pa_units(5000), 800); /* clamped to the maximum */

	abisa_tx_pa_format(80, buf, sizeof(buf));
	CHECK(strcmp(buf, "100") == 0);
	abisa_tx_pa_format(82, buf, sizeof(buf));
	CHECK(strcmp(buf, "102.5") == 0);
	abisa_tx_pa_format(81, buf, sizeof(buf));
	CHECK(strcmp(buf, "101.25") == 0);
	abisa_tx_pa_format(44, buf, sizeof(buf));
	CHECK(strcmp(buf, "55") == 0);
	abisa_tx_pa_format(8, buf, sizeof(buf));
	CHECK(strcmp(buf, "10") == 0);
	for (uint16_t v = 8; v <= 800; v++) {
		/* Every unit survives a round trip through its text. */
		abisa_tx_pa_format(v, buf, sizeof(buf));
		CHECK_EQ(abisa_tx_pa_parse(buf, &u), 0);
		CHECK_EQ(u, v);
	}
	abisa_tx_pa_format(80, buf, 3);
	CHECK(strcmp(buf, "10") == 0); /* truncated, still terminated */
	abisa_tx_pa_format(80, NULL, 0);
}

static void test_uninitialized_guards(void)
{
	struct abisa_tx uninit = {0};
	struct abisa_tx_status st;
	struct abisa_tx_fault_req req = {.kind = ABISA_TXF_BADSIG, .n = 1};

	CHECK_EQ(abisa_tx_init(NULL, NULL), -1);
	CHECK_EQ(abisa_tx_init(&uninit, NULL), -1);
	CHECK_EQ(abisa_tx_start(&uninit, 1000), -EINVAL);
	abisa_tx_on_sent(&uninit, 1000);
	CHECK_EQ(abisa_tx_tick(&uninit, 1000), ABISA_TX_NO_DEADLINE);
	abisa_tx_tx_sync(&uninit, 1000, 5000);
	CHECK_EQ(abisa_tx_process(&uninit, 1000), ABISA_TX_NO_DEADLINE);
	abisa_tx_set_hash(&uninit, 1000, false);
	abisa_tx_set_lag(&uninit, 1000, false);
	CHECK_EQ(abisa_tx_set_spacing(&uninit, 1000, 100), -EINVAL);
	abisa_tx_set_log_frames(&uninit, true);
	CHECK_EQ(abisa_tx_fault(&uninit, 1000, &req), -EINVAL);
	abisa_tx_get_status(&uninit, &st);
	CHECK(!st.started);
}

static uint32_t resume_rnd(uint32_t *s)
{
	*s = *s * 1664525u + 1013904223u;
	return *s >> 8;
}

/*
 * The counter of the payload being built at t_ms in the restart model: one
 * payload per period from t0, early (0 or 1) payloads ahead of that once
 * streaming (frame production running up to a payload ahead after a refill:
 * the phase allowance in the limits), plus drift.
 */
static uint16_t rs_ctr(uint16_t ctr0, uint64_t t0_ms, uint64_t t_ms, uint32_t period_ms,
		       uint32_t early, uint32_t drift)
{
	return (uint16_t)(ctr0 + (t_ms > t0_ms ? (t_ms - t0_ms) / period_ms + early : 0u) + drift);
}

struct rs_result {
	int min_ts_margin;     /* over all restarts: ts limit - newest timestamp sent */
	int min_jump;          /* counter limit - newest counter sent */
	int max_jump;
	uint32_t time_saves;
	uint32_t drift_saves;  /* due for the counter only */
	uint32_t still_saves;  /* drift saves in boots without faults: must stay 0 */
	uint32_t failed_saves;
	uint32_t bad;
};

/*
 * Restarts with saved limits at one payload period. The engine starts
 * building at t0 with the resumed counter (rs_ctr()); the newest payload sent
 * is the one before the one being built. The boot save comes before t0, then
 * a check every 250ms plus jitter; each due check saves (with
 * abisa_tx_resume_gap() and abisa_tx_resume_keep_ahead(), as the firmware does)
 * in up to 1.5 s, and its limits count only once it ends. At a reset,
 * everything sent must be below the limits in force, which the next boot
 * starts from. Boots take turns:
 * 0: a random length, faults now and then, and saves that fail (1 or 2 in
 *    a row, retried within the margins);
 * 1: no faults, the most jitter and save time (the next save ends 5 s after
 *    the last check that wasn't due), the counter a payload ahead at a reset
 *    just before that save lands;
 * 2: shorter than the first gap;
 * 3: as 1, with up to ABISA_TX_RESUME_SLACK / 2 of drift in every check.
 */
static void resume_model(uint32_t period, uint32_t rng_seed, struct rs_result *r)
{
	const uint32_t period_ms = period / 1000u, max_s = 1800;
	uint32_t rng = rng_seed, ts_base = 0x40000000u, ts_lim, tl;
	uint16_t ctr0 = 0, ctr_lim, cl;

	r->min_ts_margin = INT32_MAX;
	r->min_jump = INT32_MAX;
	for (int boot = 0; boot < 1200 && r->bad == 0; boot++) {
		const int mode = boot % 4;
		const bool edge = mode == 1 || mode == 3;
		const uint64_t t0 = 600u + resume_rnd(&rng) % 400u;
		const uint32_t stop_at = 1u + resume_rnd(&rng) % (mode == 3 ? 8u : 4u);
		const uint32_t jit = mode == 0 ? 500u : 3250u; /* mode 0 retries failed saves */
		uint64_t chk = 400u + resume_rnd(&rng) % 200u;
		uint64_t up = edge ? UINT64_MAX
			      : mode == 2 ? 1u + resume_rnd(&rng) % 10000u
					  : 1u + resume_rnd(&rng) % 4000000u;
		uint32_t drift = 0, n = 0, n_edge = 0, fails = 0, last_ts;
		uint16_t last_ctr;
		int jump, margin;

		if (up <= chk) {
			continue; /* reset before the boot save: nothing saved or sent */
		}
		abisa_tx_resume_limits(ts_base + (uint32_t)(chk / 1000u), ctr0,
				      abisa_tx_resume_gap(n++, max_s), period, &tl, &cl);
		abisa_tx_resume_keep_ahead(&tl, &cl, ts_base, ctr0);
		ts_lim = tl;
		ctr_lim = cl;
		for (;;) {
			uint32_t d = mode == 3 ? (resume_rnd(&rng) % 2u == 0u
							  ? ABISA_TX_RESUME_SLACK / 2u
							  : resume_rnd(&rng) % (ABISA_TX_RESUME_SLACK / 2u))
				     : mode != 0 ? 0u
				     : resume_rnd(&rng) % 4u == 0u ? 1u + resume_rnd(&rng) % 11u
								   : 0u;
			uint64_t next = chk + 250u + (edge ? jit : resume_rnd(&rng) % jit);
			uint32_t ts_c;
			uint16_t ctr_c;
			uint64_t end;
			int due;

			drift += d;
			if (next >= up) {
				break;
			}
			chk = next;
			ts_c = ts_base + (uint32_t)(chk / 1000u);
			ctr_c = rs_ctr(ctr0, t0, chk, period_ms, edge ? 0u : resume_rnd(&rng) % 2u, drift);
			due = abisa_tx_resume_due(ts_c, ctr_c, ts_lim, ctr_lim, period);
			if (due == 0) {
				continue;
			}
			r->time_saves += (due & ABISA_TX_RESUME_DUE_TIME) != 0;
			if (due == ABISA_TX_RESUME_DUE_CTR) {
				r->drift_saves++;
				r->still_saves += mode == 1 || mode == 2;
			}
			if (mode == 0 && fails < 2u && resume_rnd(&rng) % 8u == 0u) {
				fails++; /* the limits in flash stand; the next check tries again */
				r->failed_saves++;
				continue;
			}
			fails = 0;
			end = chk + (edge ? 1500u : resume_rnd(&rng) % (mode == 0 ? 1000u : 1500u));
			abisa_tx_resume_limits(ts_c, ctr_c, abisa_tx_resume_gap(n++, max_s), period, &tl,
					      &cl);
			abisa_tx_resume_keep_ahead(&tl, &cl, ts_lim, ctr_lim);
			if (edge && ++n_edge == stop_at) {
				up = end - 1u; /* reset just before the save lands */
			}
			if (end > up) {
				break; /* reset during the save: the old limits stand */
			}
			ts_lim = tl;
			ctr_lim = cl;
			chk = end;
		}
		last_ts = ts_base + (uint32_t)(up / 1000u);
		last_ctr = (uint16_t)(rs_ctr(ctr0, t0, up, period_ms, edge ? 1u : resume_rnd(&rng) % 2u,
					     drift) -
				      1u);
		margin = (int32_t)(ts_lim - last_ts);
		jump = (uint16_t)(ctr_lim - last_ctr);
		r->min_ts_margin = margin < r->min_ts_margin ? margin : r->min_ts_margin;
		r->min_jump = jump < r->min_jump ? jump : r->min_jump;
		r->max_jump = jump > r->max_jump ? jump : r->max_jump;
		if (margin < 1 || jump < 1 || jump > (int)ABISA_TX_RESUME_MAX_JUMP + 2) {
			r->bad++;
		}
		/* A boot shorter than the first gap moves things on by little. */
		if (mode == 2 && (margin > 15 || (uint32_t)jump > 14000u / period_ms + 2u + 64u + 1u)) {
			r->bad++;
		}
		ts_base = ts_lim; /* the next boot starts at the limits in force */
		ctr0 = ctr_lim;
	}
}

static void test_resume(void)
{
	static const uint32_t periods[] = {100000, 200000, 1000000};
	uint32_t ts_lim;
	uint16_t ctr_lim;

	/* The limits and when to save, at 200ms. */
	abisa_tx_resume_limits(100, 65000, 1800, 200000, &ts_lim, &ctr_lim);
	CHECK_EQ(ts_lim, 100 + 1800 + 4 + 1);
	CHECK_EQ(ctr_lim, (uint16_t)(65000u + 9020u + 1u + 64u)); /* wraps */
	CHECK_EQ(abisa_tx_resume_due(1899, (uint16_t)(65000u + 9000u), ts_lim, ctr_lim, 200000), 0);
	CHECK_EQ(abisa_tx_resume_due(1900, (uint16_t)(65000u + 9000u), ts_lim, ctr_lim, 200000),
		 ABISA_TX_RESUME_DUE_TIME);
	CHECK_EQ(abisa_tx_resume_due(100, (uint16_t)(ctr_lim - 59), ts_lim, ctr_lim, 200000), 0);
	CHECK_EQ(abisa_tx_resume_due(100, (uint16_t)(ctr_lim - 58), ts_lim, ctr_lim, 200000),
		 ABISA_TX_RESUME_DUE_CTR);
	CHECK_EQ(abisa_tx_resume_max_gap_s(200000), 5983);
	CHECK_EQ(abisa_tx_resume_max_gap_s(100), 0);
	abisa_tx_resume_limits(0, 0, 100000, 200000, &ts_lim, &ctr_lim); /* gap cut to 5983 s */
	CHECK_EQ(ts_lim, 5983 + 4 + 1);
	CHECK_EQ(ctr_lim, ABISA_TX_RESUME_MAX_JUMP);

	for (unsigned int i = 0; i < sizeof(periods) / sizeof(periods[0]); i++) {
		struct rs_result r = {0};

		resume_model(periods[i], 4242u + i, &r);
		if (getenv("RS_VERBOSE") != NULL || r.bad != 0 || r.still_saves != 0 ||
		    r.min_ts_margin != 1 || r.min_jump != 2) {
			fprintf(stderr, "period %u: bad %u, drift saves without faults %u, ts margin %d, "
					"jump %d..%d\n",
				periods[i], r.bad, r.still_saves, r.min_ts_margin, r.min_jump,
				r.max_jump);
		}
		CHECK_EQ(r.bad, 0);
		CHECK_EQ(r.still_saves, 0);
		/* The edges are reached: 1 second of timestamp to spare, and 2 counter values (the
		 * one needed, and the one the margins keep because the payload being built is never
		 * sent). */
		CHECK_EQ(r.min_ts_margin, 1);
		CHECK_EQ(r.min_jump, 2);
		CHECK(r.time_saves > 500u);
		CHECK(r.drift_saves > 500u);
		CHECK(r.failed_saves > 50u);
		if (periods[i] == 200000) {
			CHECK(3 * r.max_jump < 32768); /* 3 long boots that nobody hears */
		}
	}
}

/* The record in flash, and the gap schedule. */
static void test_resume_record(void)
{
	uint8_t rec[16];
	uint32_t ts, seq, t2;
	uint16_t ctr, ver, c2;
	static const uint8_t v2[8] = {0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x02, 0x00};
	static const uint8_t v1[8] = {0x00, 0x10, 0x00, 0x40, 0xF0, 0xFF, 0x01, 0x00};

	abisa_tx_resume_encode(0x11223344u, 0x5566u, 0xA1B2C3D4u, rec);
	CHECK_MEM(rec, "\x44\x33\x22\x11\x66\x55\x03\x00\xD4\xC3\xB2\xA1", 12);
	CHECK_EQ(abisa_tx_resume_decode(rec, 12, &ts, &ctr, &ver, &seq), 0);
	CHECK_EQ(ts, 0x11223344u);
	CHECK_EQ(ctr, 0x5566u);
	CHECK_EQ(ver, 3);
	CHECK_EQ(seq, 0xA1B2C3D4u);
	CHECK_EQ(abisa_tx_resume_decode(rec, 8, &ts, &ctr, &ver, &seq), 0); /* cut short */
	CHECK_EQ(seq, 0);
	CHECK_EQ(abisa_tx_resume_decode(v2, 8, &ts, &ctr, &ver, &seq), 0);
	CHECK_EQ(ts, 0x11223344u);
	CHECK_EQ(ctr, 0x5566u);
	CHECK_EQ(ver, 2);
	CHECK_EQ(abisa_tx_resume_decode(v1, 8, &ts, &ctr, &ver, &seq), 0); /* values, not limits */
	CHECK_EQ(ts, 0x40001000u + 1804u);
	CHECK_EQ(ctr, (uint16_t)(0xFFF0u + 10016u));
	memcpy(rec, v2, 8);
	rec[6] = 9; /* a later version keeps the limits in front */
	memset(rec + 8, 0x77, 8);
	CHECK_EQ(abisa_tx_resume_decode(rec, 16, &ts, &ctr, &ver, &seq), 0);
	CHECK_EQ(ts, 0x11223344u);
	CHECK_EQ(ver, 9);
	CHECK_EQ(seq, 0x77777777u);
	rec[6] = 0;
	CHECK_EQ(abisa_tx_resume_decode(rec, 16, &ts, &ctr, &ver, &seq), -EINVAL);
	CHECK_EQ(abisa_tx_resume_decode(v2, 7, &ts, &ctr, &ver, &seq), -EINVAL);
	CHECK_EQ(abisa_tx_resume_decode(NULL, 8, &ts, &ctr, &ver, &seq), -EINVAL);

	CHECK_EQ(abisa_tx_resume_gap(0, 1800), 10);
	CHECK_EQ(abisa_tx_resume_gap(1, 1800), 60);
	CHECK_EQ(abisa_tx_resume_gap(2, 1800), 300);
	CHECK_EQ(abisa_tx_resume_gap(3, 1800), 1800);
	CHECK_EQ(abisa_tx_resume_gap(1000, 1800), 1800);
	CHECK_EQ(abisa_tx_resume_gap(2, 60), 60);
	CHECK_EQ(abisa_tx_resume_gap(0, 5), 5);

	t2 = 100;
	c2 = 5;
	abisa_tx_resume_keep_ahead(&t2, &c2, 200, 65530); /* ts behind: kept; ctr 5 is after 65530 */
	CHECK_EQ(t2, 200);
	CHECK_EQ(c2, 5);
	t2 = 300;
	c2 = 65530;
	abisa_tx_resume_keep_ahead(&t2, &c2, 200, 5); /* ctr 65530 is before 5 */
	CHECK_EQ(t2, 300);
	CHECK_EQ(c2, 5);
}

int main(void)
{
	if (abisa_openssl_init(&o, &c, (const uint8_t *)seed) != 0 ||
	    abisa_openssl_public_key((const uint8_t *)seed, pub) != 0) {
		fprintf(stderr, "crypto init failed\n");
		return 1;
	}
	(void)dump_logs;
	RUN(test_crc32);
	RUN(test_parse);
	RUN(test_pa_interval);
	RUN(test_clean_stream);
	RUN(test_two_bis);
	RUN(test_lag_and_spacing);
	RUN(test_hash_off_on);
	RUN(test_alter);
	RUN(test_alter45);
	RUN(test_extra);
	RUN(test_skip);
	RUN(test_skippay);
	RUN(test_freeze);
	RUN(test_replay);
	RUN(test_replay_burst);
	RUN(test_replay_burst_clear);
	RUN(test_replay_burst_short_history);
	RUN(test_pa_faults);
	RUN(test_malformed);
	RUN(test_suspend);
	RUN(test_slips);
	RUN(test_slips_sent_lag);
	RUN(test_slip_drain_timeout);
	RUN(test_slips_ctlr_pipeline);
	RUN(test_clear_and_busy);
	RUN(test_send_error_recovers);
	RUN(test_monitor_ignores_bad_anchors);
	RUN(test_start_hash_off);
	RUN(test_bad_config);
	RUN(test_v2_clean_stream);
	RUN(test_v2_shapes);
	RUN(test_v2_counter_wrap);
	RUN(test_v2_suspend);
	RUN(test_v2_frame_faults);
	RUN(test_v2_pa_faults);
	RUN(test_v2_hash_off_on);
	RUN(test_proto_switch);
	RUN(test_v2_bad_config);
	RUN(test_uninitialized_guards);
	RUN(test_resume);
	RUN(test_resume_record);
	abisa_openssl_deinit(&o);
	return harness_done();
}
