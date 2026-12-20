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
 * The BASS earbud gate against a fake BASS server per bud. The fake keeps the
 * bud's receive states and takes the gate's operations; each test decides
 * when an operation completes, fails or never completes, when the bud
 * reports the outcome, and when another client changes it.
 */
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>

#include "harness.h"
#include "abisa/abisa_gate.h"

#define BID 0xC0FFEEu
#define BID2 0x5A5A5Au
#define OTHER_BID 0x123456u
#define MASK 0x1u
#define NRS 3
#define NLOG 512

#define NONE ABISA_GATE_OP_NONE
#define ADD ABISA_GATE_OP_ADD
#define MOD ABISA_GATE_OP_MOD
#define PAST ABISA_GATE_OP_PAST

struct fake_rs {
	bool used;
	uint8_t src_id;
	uint32_t bid;
	uint8_t pa;
	uint32_t bis_req; /* BIS sync requested by the last Add or Modify Source */
	uint32_t bis;     /* BIS_Sync_State */
};

struct fake_bud {
	struct fake_rs rs[NRS];
	uint8_t next_src;
	bool wants_past;  /* new receive states ask for SyncInfo */
	uint8_t op;       /* the gate's operation in flight, as the server sees it */
	uint8_t op_src;
	uint32_t op_mask;
	int start_fails;  /* the next calls fail to start... */
	int start_err;    /* ...with this */
	int calls[4];     /* by enum abisa_gate_op */
};

static struct {
	struct abisa_gate g;
	struct fake_bud bud[ABISA_GATE_MAX_BUDS];
	int64_t now;
	uint32_t bid;          /* the broadcast the gate was given */
	bool complete_inside;  /* the binding completes operations inside the call */
	bool verbose;
	char log[NLOG][160];
	int nlog;
} E;

static void fake_log(void *ctx, const char *line)
{
	(void)ctx;
	CHECK(strlen(line) < 160);
	CHECK(strstr(line, "0x") == NULL);
	CHECK(strncmp(line, "act=", 4) == 0);
	if (E.verbose) {
		printf("  %lld R GATE %s\n", (long long)(E.now / 1000), line);
	}
	CHECK(E.nlog < NLOG);
	if (E.nlog < NLOG) {
		snprintf(E.log[E.nlog], sizeof(E.log[0]), "%s", line);
		E.nlog++;
	}
}

static int count_log(const char *s)
{
	int n = 0;

	for (int i = 0; i < E.nlog; i++) {
		if (strstr(E.log[i], s) != NULL) {
			n++;
		}
	}
	return n;
}

#define CHECK_LOG(s) CHECK(count_log(s) > 0)

/* "op=<op> err=<-ETIMEDOUT>" */
static const char *timed_out(const char *op)
{
	static char s[48];

	snprintf(s, sizeof(s), "op=%s err=%d", op, -ETIMEDOUT);
	return s;
}

static void fake_complete(uint8_t bud, int err);

static int fake_start(uint8_t bud, uint8_t op, uint8_t src, uint32_t mask)
{
	struct fake_bud *f;

	CHECK(bud < ABISA_GATE_MAX_BUDS);
	if (bud >= ABISA_GATE_MAX_BUDS) {
		return -EINVAL;
	}
	f = &E.bud[bud];
	CHECK_EQ(f->op, NONE); /* one operation in flight per bud */
	f->calls[op]++;
	if (f->start_fails > 0) {
		f->start_fails--;
		return f->start_err;
	}
	f->op = op;
	f->op_src = src;
	f->op_mask = mask;
	if (E.complete_inside) {
		fake_complete(bud, 0);
	}
	return 0;
}

static int fake_add(void *ctx, uint8_t bud, uint32_t bis_mask)
{
	CHECK(ctx == &E);
	return fake_start(bud, ADD, 0, bis_mask);
}

static int fake_mod(void *ctx, uint8_t bud, uint8_t src_id, uint32_t bis_mask)
{
	CHECK(ctx == &E);
	return fake_start(bud, MOD, src_id, bis_mask);
}

static int fake_past(void *ctx, uint8_t bud, uint8_t src_id)
{
	CHECK(ctx == &E);
	return fake_start(bud, PAST, src_id, 0);
}

static void env_init(const struct abisa_gate_cfg *cfg)
{
	const struct abisa_gate_ops ops = {
		.ctx = &E,
		.add_src = fake_add,
		.mod_src = fake_mod,
		.past = fake_past,
		.log = fake_log,
	};

	memset(&E, 0, sizeof(E));
	E.verbose = getenv("GATE_VERBOSE") != NULL;
	E.now = 1000000;
	for (int i = 0; i < ABISA_GATE_MAX_BUDS; i++) {
		E.bud[i].next_src = 1;
	}
	abisa_gate_init(&E.g, cfg, &ops);
}

static void step(int ms)
{
	while (ms > 0) {
		int d = ms < 100 ? ms : 100;

		E.now += (int64_t)d * 1000;
		ms -= d;
		abisa_gate_tick(&E.g, E.now);
	}
}

static int total(uint8_t bud)
{
	return E.bud[bud].calls[ADD] + E.bud[bud].calls[MOD] + E.bud[bud].calls[PAST];
}

static uint8_t pending(uint8_t bud)
{
	return E.bud[bud].op;
}

#define CHECK_PENDING(b_, o_, m_)                                                      \
	do {                                                                           \
		CHECK_EQ(pending(b_), (o_));                                           \
		CHECK_EQ(E.bud[b_].op_mask, (m_));                                     \
	} while (0)

static struct fake_rs *find_rs(uint8_t bud, uint8_t src)
{
	for (int i = 0; i < NRS; i++) {
		if (E.bud[bud].rs[i].used && E.bud[bud].rs[i].src_id == src) {
			return &E.bud[bud].rs[i];
		}
	}
	fprintf(stderr, "no receive state %u on bud %u\n", src, bud);
	abort();
}

/* A receive state the bud holds already. */
static struct fake_rs *preload(uint8_t bud, uint8_t src, uint32_t bid, uint8_t pa, uint32_t bis)
{
	for (int i = 0; i < NRS; i++) {
		struct fake_rs *rs = &E.bud[bud].rs[i];

		if (!rs->used) {
			rs->used = true;
			rs->src_id = src;
			rs->bid = bid;
			rs->pa = pa;
			rs->bis_req = bis;
			rs->bis = bis;
			return rs;
		}
	}
	fprintf(stderr, "fake bud %u full\n", bud);
	abort();
}

/* The bud notifies a receive state. */
static void notify(uint8_t bud, const struct fake_rs *rs)
{
	abisa_gate_recv_state(&E.g, bud, rs->src_id, rs->bid, rs->pa, rs->bis, E.now);
}

/* Another client sets the BIS sync, and the bud follows. */
static void other(uint8_t bud, struct fake_rs *rs, uint32_t bis)
{
	rs->bis_req = bis;
	rs->bis = bis;
	notify(bud, rs);
}

/* Someone removes a receive state. */
static void fake_remove(uint8_t bud, struct fake_rs *rs)
{
	rs->used = false;
	abisa_gate_recv_state_removed(&E.g, bud, rs->src_id, E.now);
}

/* Completion of the operation in flight, without any receive state change. */
static void fake_complete(uint8_t bud, int err)
{
	struct fake_bud *f = &E.bud[bud];
	uint8_t op = f->op;

	CHECK(op != NONE);
	f->op = NONE;
	abisa_gate_op_done(&E.g, bud, (enum abisa_gate_op)op, err, E.now);
}

/*
 * Success, then the bud reports the outcome: the receive state an Add Source
 * creates (PA syncing or asking for SyncInfo, then BIS synced), the BIS sync a
 * Modify Source asks for, the PA sync that PAST gives.
 */
static void fake_ok(uint8_t bud)
{
	struct fake_bud *f = &E.bud[bud];
	uint8_t op = f->op;
	struct fake_rs *rs;

	CHECK(op != NONE);
	if (op == NONE) {
		return;
	}
	if (op == ADD) {
		rs = preload(bud, f->next_src++, E.bid,
			     f->wants_past ? ABISA_GATE_PA_INFO_REQ : ABISA_GATE_PA_SYNCED, 0);
		rs->bis_req = f->op_mask;
	} else {
		rs = find_rs(bud, f->op_src);
		if (op == MOD) {
			rs->bis_req = f->op_mask;
		}
	}
	fake_complete(bud, 0);
	if (op == ADD) {
		notify(bud, rs);
	}
	if (op == PAST) {
		rs->pa = ABISA_GATE_PA_SYNCED;
	}
	if (rs->pa == ABISA_GATE_PA_SYNCED) {
		rs->bis = rs->bis_req;
		notify(bud, rs);
	}
}

/* BASS discovery delivers the receive states, then the bud counts as linked. */
static void link_bud(uint8_t bud)
{
	for (int i = 0; i < NRS; i++) {
		if (E.bud[bud].rs[i].used) {
			notify(bud, &E.bud[bud].rs[i]);
		}
	}
	abisa_gate_bud_link(&E.g, bud, true, E.now);
}

static void unlink_bud(uint8_t bud)
{
	E.bud[bud].op = NONE; /* the server forgets the request */
	abisa_gate_bud_link(&E.g, bud, false, E.now);
}

static void source(uint32_t bid)
{
	E.bid = bid;
	abisa_gate_source(&E.g, true, bid, MASK, E.now);
}

static void verified(int n)
{
	for (int i = 0; i < n; i++) {
		abisa_gate_payload(&E.g, true, false, E.now);
	}
}

static void cant_verify(void)
{
	abisa_gate_payload(&E.g, false, false, E.now);
}

static void alert(void)
{
	abisa_gate_alert(&E.g, E.now);
}

/* Source known, the bud linked, our source added and playing. */
static void setup_playing(uint8_t bud)
{
	if (!E.g.have_source) {
		source(BID);
	}
	link_bud(bud);
	CHECK_PENDING(bud, ADD, MASK);
	fake_ok(bud);
	CHECK_EQ(pending(bud), NONE);
	CHECK(E.g.bud[bud].have_src);
	CHECK_EQ(E.g.bud[bud].bis_reported, MASK);
}

static void test_add_and_adopt(void)
{
	struct fake_rs *rs;

	env_init(NULL);
	/* Bud 0 holds nothing: Add Source with our BIS mask. */
	source(BID);
	CHECK_EQ(total(0), 0);
	link_bud(0);
	CHECK_PENDING(0, ADD, MASK);
	CHECK_LOG("act=add bud=0 src=- bis=1");
	fake_ok(0);
	CHECK_EQ(pending(0), NONE);
	CHECK(E.g.bud[0].have_src);
	CHECK_EQ(E.g.bud[0].src_id, 1);
	CHECK_EQ(E.g.bud[0].bis_reported, MASK);
	CHECK_EQ(count_log("act=adopt"), 0); /* our own source */
	step(10000);
	notify(0, find_rs(0, 1));
	CHECK_EQ(total(0), 1);

	/* Bud 1 holds another broadcast and ours, read at discovery: adopt ours. */
	preload(1, 3, OTHER_BID, ABISA_GATE_PA_SYNCED, 0x3);
	preload(1, 7, BID, ABISA_GATE_PA_SYNCED, MASK);
	link_bud(1);
	CHECK_EQ(pending(1), NONE);
	CHECK(E.g.bud[1].have_src);
	CHECK_EQ(E.g.bud[1].src_id, 7);
	CHECK_LOG("act=adopt bud=1 src=7 bis=1 pa=2");
	step(10000);
	CHECK_EQ(total(1), 0);
	/* A second receive state with our broadcast on the same bud is ignored. */
	other(1, preload(1, 8, BID, ABISA_GATE_PA_SYNCED, 0), 0);
	CHECK_EQ(E.g.bud[1].src_id, 7);
	CHECK_EQ(E.g.bud[1].bis_reported, MASK);
	CHECK_EQ(total(1), 0);
	alert();
	CHECK_PENDING(1, MOD, 0);
	CHECK_EQ(E.bud[1].op_src, 7);

	/* An adopted source with BIS sync off is turned on: the default is authenticated. */
	env_init(NULL);
	rs = preload(0, 4, BID, ABISA_GATE_PA_SYNCED, 0);
	source(BID);
	link_bud(0);
	CHECK_LOG("act=adopt bud=0 src=4 bis=0 pa=2");
	CHECK_PENDING(0, MOD, MASK);
	CHECK_EQ(E.bud[0].op_src, 4);
	CHECK_LOG("act=reauth bud=0 src=4 bis=1");
	fake_ok(0);
	CHECK_EQ(rs->bis, MASK);
	CHECK_EQ(pending(0), NONE);
	CHECK_EQ(total(0), 1);
}

static void test_add_race(void)
{
	struct fake_rs *rs;

	env_init(NULL);
	/* Discovery before the gate knows our broadcast: nothing to match yet. */
	rs = preload(0, 9, BID, ABISA_GATE_PA_SYNCED, MASK);
	link_bud(0);
	CHECK(!E.g.bud[0].have_src);
	CHECK_EQ(total(0), 0);
	source(BID);
	CHECK_PENDING(0, ADD, MASK);
	/* The bud reports ours while our Add Source is in flight, then rejects it. */
	notify(0, rs);
	CHECK(E.g.bud[0].have_src);
	CHECK_EQ(E.g.bud[0].src_id, 9);
	fake_complete(0, -17);
	CHECK_LOG("act=retry bud=0 src=9 op=add err=-17");
	step(5000);
	CHECK_EQ(total(0), 1); /* no second Add Source */
	alert();
	CHECK_PENDING(0, MOD, 0);
	CHECK_EQ(E.bud[0].op_src, 9);
}

static void test_past(void)
{
	struct fake_rs *rs;

	env_init(NULL);
	E.bud[0].wants_past = true;
	source(BID);
	link_bud(0);
	fake_ok(0); /* the new receive state asks for SyncInfo */
	rs = find_rs(0, 1);
	CHECK_PENDING(0, PAST, 0);
	CHECK_EQ(E.bud[0].op_src, 1);
	CHECK_LOG("act=past bud=0 src=1 pa=1");
	/* Done, but the bud still waits: one PAST per request. */
	fake_complete(0, 0);
	notify(0, rs);
	step(10000);
	notify(0, rs);
	CHECK_EQ(E.bud[0].calls[PAST], 1);
	CHECK_EQ(pending(0), NONE);
	/* It synced, later asks again: another PAST. */
	rs->pa = ABISA_GATE_PA_SYNCED;
	rs->bis = MASK;
	notify(0, rs);
	rs->pa = ABISA_GATE_PA_INFO_REQ;
	rs->bis = 0;
	notify(0, rs);
	CHECK_PENDING(0, PAST, 0);
	CHECK_EQ(E.bud[0].calls[PAST], 2);
	/* A failed PAST is retried after retry_ms while the request stands. */
	fake_complete(0, -5);
	CHECK_LOG("act=retry bud=0 src=1 op=past err=-5 in=1000");
	step(900);
	CHECK_EQ(E.bud[0].calls[PAST], 2);
	step(100);
	CHECK_EQ(E.bud[0].calls[PAST], 3);
	fake_ok(0);
	CHECK_EQ(pending(0), NONE);
	CHECK_EQ(E.g.bud[0].pa_state, ABISA_GATE_PA_SYNCED);
	CHECK_EQ(E.g.bud[0].bis_reported, MASK);
	/* No PAST without our own PA sync; it goes out once we have it again. */
	abisa_gate_source(&E.g, false, 0, 0, E.now);
	rs->pa = ABISA_GATE_PA_INFO_REQ;
	rs->bis = 0;
	notify(0, rs);
	step(2000);
	CHECK_EQ(E.bud[0].calls[PAST], 3);
	source(BID);
	CHECK_PENDING(0, PAST, 0);
	CHECK_EQ(E.bud[0].calls[PAST], 4);
	CHECK_EQ(E.bud[0].calls[MOD], 0);
}

static void test_deauth(void)
{
	env_init(NULL);
	setup_playing(0);
	CHECK(E.g.authenticated);
	alert();
	CHECK(!E.g.authenticated);
	CHECK_EQ(E.g.deauths, 1);
	CHECK_LOG("act=deauth bud=- why=alert n=1");
	CHECK_LOG("act=deauth bud=0 src=1 bis=0");
	CHECK_PENDING(0, MOD, 0);
	CHECK_EQ(E.bud[0].op_src, 1);
	fake_ok(0);
	CHECK_EQ(E.g.bud[0].bis_reported, 0);
	/* More alerts and tampering: nothing more to do. */
	alert();
	abisa_gate_payload(&E.g, false, true, E.now);
	step(10000);
	CHECK_EQ(E.bud[0].calls[MOD], 1);
	CHECK_EQ(E.g.deauths, 1);

	/* A tampered payload, even one also flagged fully verified. */
	env_init(NULL);
	setup_playing(0);
	abisa_gate_payload(&E.g, true, true, E.now);
	CHECK(!E.g.authenticated);
	CHECK_LOG("act=deauth bud=- why=tamper n=1");
	CHECK_PENDING(0, MOD, 0);

	/* Without buds the desired state still changes; a bud linking later gets BIS sync 0. */
	env_init(NULL);
	source(BID);
	alert();
	CHECK(!E.g.authenticated);
	CHECK_LOG("act=deauth bud=- why=alert n=1");
	link_bud(0);
	CHECK_PENDING(0, ADD, 0);
	CHECK_LOG("act=add bud=0 src=- bis=0");
}

static void test_cant_verify_never_deauths(void)
{
	env_init(NULL);
	setup_playing(0);
	for (int i = 0; i < 1000; i++) {
		cant_verify();
		if (i % 7 == 0) {
			verified(1);
		}
		step(200);
	}
	CHECK(E.g.authenticated);
	CHECK_EQ(E.g.deauths, 0);
	CHECK_EQ(total(0), 1);
	CHECK_EQ(count_log("deauth"), 0);
}

static void test_reauth_streak(void)
{
	struct abisa_gate_cfg cfg = {.reauth_payloads = 5};

	env_init(NULL);
	setup_playing(0);
	alert();
	fake_ok(0);
	verified(2);
	CHECK(!E.g.authenticated);
	CHECK_EQ(E.bud[0].calls[MOD], 1);
	verified(1);
	CHECK(E.g.authenticated);
	CHECK_EQ(E.g.reauths, 1);
	CHECK_LOG("act=reauth bud=- why=verified n=1");
	CHECK_LOG("act=reauth bud=0 src=1 bis=1");
	CHECK_PENDING(0, MOD, MASK);
	fake_ok(0);
	CHECK_EQ(E.g.bud[0].bis_reported, MASK);

	/* V V C V never re-authenticates; 3 in a row after the C do. */
	alert();
	fake_ok(0);
	verified(2);
	cant_verify();
	verified(1);
	CHECK(!E.g.authenticated);
	verified(1);
	CHECK(!E.g.authenticated);
	verified(1);
	CHECK(E.g.authenticated);
	fake_ok(0);

	/* A tampered payload or an alert mid-streak resets it too. */
	alert();
	fake_ok(0);
	verified(2);
	abisa_gate_payload(&E.g, false, true, E.now);
	verified(2);
	alert();
	verified(2);
	CHECK(!E.g.authenticated);
	verified(1);
	CHECK(E.g.authenticated);
	CHECK_EQ(E.g.reauths, 3);
	CHECK_EQ(E.g.deauths, 3);
	fake_ok(0);

	/* reauth_payloads is configurable. */
	env_init(&cfg);
	setup_playing(0);
	alert();
	fake_ok(0);
	verified(4);
	CHECK(!E.g.authenticated);
	verified(1);
	CHECK(E.g.authenticated);
}

/*
 * The version 2 coverage credit: at 0 (1 s of audio played without a verified
 * hash) the buds are deauthenticated, and they stay so while it is 0.
 */
static void test_credit(void)
{
	int ops;

	env_init(NULL);
	setup_playing(0);
	ops = total(0);
	/* The credit going down is nothing. */
	for (uint8_t credit = 10; credit >= 1; credit--) {
		abisa_gate_credit(&E.g, credit, E.now);
		cant_verify();
	}
	CHECK(E.g.authenticated);
	CHECK_EQ(total(0), ops);
	CHECK_EQ(count_log("deauth"), 0);

	/* 0 deauthenticates, once. */
	abisa_gate_credit(&E.g, 0, E.now);
	CHECK(!E.g.authenticated);
	CHECK_EQ(E.g.deauths, 1);
	CHECK_LOG("act=deauth bud=- why=credit n=1");
	CHECK_LOG("act=deauth bud=0 src=1 bis=0");
	CHECK_PENDING(0, MOD, 0);
	fake_ok(0);
	CHECK_EQ(E.g.bud[0].bis_reported, 0);
	abisa_gate_credit(&E.g, 0, E.now);
	step(5000);
	CHECK_EQ(E.g.deauths, 1);
	CHECK_EQ(E.bud[0].calls[MOD], 1);

	/* Verified payloads while it is still 0 don't re-authenticate... */
	verified(5);
	CHECK(!E.g.authenticated);
	CHECK_EQ(E.bud[0].calls[MOD], 1);
	/* ...the credit coming back doesn't by itself... */
	abisa_gate_credit(&E.g, 1, E.now);
	CHECK(!E.g.authenticated);
	/* ...but the next verified payload does: the streak has been kept. */
	verified(1);
	CHECK(E.g.authenticated);
	CHECK_EQ(E.g.reauths, 1);
	CHECK_LOG("act=reauth bud=- why=verified n=1");
	CHECK_PENDING(0, MOD, MASK);
	fake_ok(0);
	CHECK_EQ(E.g.bud[0].bis_reported, MASK);

	/* Out again: a payload that can't verify resets the streak as ever. */
	abisa_gate_credit(&E.g, 0, E.now);
	CHECK(!E.g.authenticated);
	CHECK_LOG("act=deauth bud=- why=credit n=2");
	fake_ok(0);
	abisa_gate_credit(&E.g, 2, E.now);
	verified(2);
	cant_verify();
	verified(2);
	CHECK(!E.g.authenticated);
	verified(1);
	CHECK(E.g.authenticated);
	fake_ok(0);

	/* A tamper alert while the credit is out: no second deauthentication... */
	abisa_gate_credit(&E.g, 0, E.now);
	fake_ok(0);
	alert();
	abisa_gate_payload(&E.g, false, true, E.now);
	CHECK_EQ(E.g.deauths, 3);
	CHECK_EQ(pending(0), NONE);
	/* ...and with the credit back it still takes the usual 3 verified payloads. */
	abisa_gate_credit(&E.g, 4, E.now);
	verified(2);
	CHECK(!E.g.authenticated);
	verified(1);
	CHECK(E.g.authenticated);
	CHECK_EQ(E.g.reauths, 3);
	fake_ok(0);

	/* A tamper deauthentication is not held by the credit: 10 all along. */
	abisa_gate_credit(&E.g, 10, E.now);
	alert();
	CHECK_LOG("act=deauth bud=- why=alert n=4");
	fake_ok(0);
	verified(3);
	CHECK(E.g.authenticated);
	fake_ok(0);

	/* The same broadcast lost and regained: still out until the credit says otherwise. */
	abisa_gate_credit(&E.g, 0, E.now);
	fake_ok(0);
	abisa_gate_source(&E.g, false, 0, 0, E.now);
	source(BID);
	verified(4);
	CHECK(!E.g.authenticated);
	abisa_gate_credit(&E.g, 10, E.now);
	verified(1);
	CHECK(E.g.authenticated);
	fake_ok(0);

	/* A new broadcast starts authenticated, with nothing held over. */
	abisa_gate_credit(&E.g, 0, E.now);
	fake_ok(0);
	source(BID2);
	CHECK(E.g.authenticated);
	CHECK_LOG("act=reauth bud=- why=source");
	CHECK_PENDING(0, ADD, MASK);
	fake_ok(0);
	alert();
	fake_ok(0);
	verified(3);
	CHECK(E.g.authenticated);

	/* Without buds the desired state still changes; a bud linking later gets BIS sync 0. */
	env_init(NULL);
	source(BID);
	abisa_gate_credit(&E.g, 0, E.now);
	CHECK(!E.g.authenticated);
	CHECK_LOG("act=deauth bud=- why=credit n=1 en=1");
	link_bud(0);
	CHECK_PENDING(0, ADD, 0);

	/* A disabled gate keeps the state and writes nothing. */
	env_init(NULL);
	setup_playing(0);
	abisa_gate_enable(&E.g, false, E.now);
	ops = total(0);
	abisa_gate_credit(&E.g, 0, E.now);
	CHECK(!E.g.authenticated);
	CHECK_LOG("act=deauth bud=- why=credit n=1 en=0");
	CHECK_EQ(total(0), ops);
}

static void test_coalescing(void)
{
	env_init(NULL);
	setup_playing(0);
	/* deauth, reauth, deauth while the first Modify Source is in flight. */
	alert();
	CHECK_PENDING(0, MOD, 0);
	verified(3);
	CHECK(E.g.authenticated);
	alert();
	CHECK(!E.g.authenticated);
	CHECK_EQ(E.bud[0].calls[MOD], 1);
	fake_ok(0);
	CHECK_EQ(pending(0), NONE);
	step(10000);
	CHECK_EQ(E.bud[0].calls[MOD], 1);
	CHECK_EQ(E.g.bud[0].bis_reported, 0);

	/* deauth, reauth while in flight: the final state follows at completion. */
	verified(3);
	CHECK_PENDING(0, MOD, MASK);
	fake_ok(0);
	alert();
	CHECK_PENDING(0, MOD, 0);
	verified(3);
	CHECK_EQ(E.bud[0].calls[MOD], 3);
	fake_ok(0);
	CHECK_PENDING(0, MOD, MASK);
	CHECK_EQ(E.bud[0].calls[MOD], 4);
	fake_ok(0);
	CHECK_EQ(pending(0), NONE);
	CHECK_EQ(E.g.bud[0].bis_reported, MASK);

	/* Changes while an Add Source is in flight: one Modify Source after it. */
	env_init(NULL);
	source(BID);
	link_bud(0);
	CHECK_PENDING(0, ADD, MASK);
	alert();
	verified(3);
	alert();
	CHECK_EQ(total(0), 1);
	fake_ok(0);
	CHECK_PENDING(0, MOD, 0);
	CHECK_EQ(total(0), 2);
	fake_ok(0);
	CHECK_EQ(pending(0), NONE);
	CHECK_EQ(E.g.bud[0].bis_reported, 0);
}

static void test_errors_and_timeouts(void)
{
	env_init(NULL);
	setup_playing(0);
	/* An error completion is retried after retry_ms. */
	alert();
	fake_complete(0, -5);
	CHECK_EQ(E.g.bud[0].inflight, NONE);
	CHECK_LOG("act=retry bud=0 src=1 op=mod err=-5 in=1000");
	step(900);
	CHECK_EQ(E.bud[0].calls[MOD], 1);
	step(100);
	CHECK_EQ(E.bud[0].calls[MOD], 2);
	CHECK_PENDING(0, MOD, 0);
	/* No completion within op_timeout_ms: failed, then retried. */
	step(2900);
	CHECK_EQ(E.g.bud[0].inflight, MOD);
	step(100);
	CHECK_EQ(E.g.bud[0].inflight, NONE);
	CHECK_LOG(timed_out("mod"));
	/* Its late completion changes nothing. */
	E.bud[0].op = NONE;
	abisa_gate_op_done(&E.g, 0, ABISA_GATE_OP_MOD, 0, E.now);
	CHECK_EQ(E.g.bud[0].inflight, NONE);
	step(900);
	CHECK_EQ(E.bud[0].calls[MOD], 2);
	step(100);
	CHECK_EQ(E.bud[0].calls[MOD], 3);
	CHECK_PENDING(0, MOD, 0);
	fake_ok(0);
	CHECK_EQ(E.g.bud[0].bis_reported, 0);
	/* A call that fails to start is retried too. */
	E.bud[0].start_fails = 1;
	E.bud[0].start_err = -12;
	verified(3);
	CHECK_EQ(E.bud[0].calls[MOD], 4);
	CHECK_EQ(pending(0), NONE);
	CHECK_LOG("act=retry bud=0 src=1 op=mod err=-12");
	step(1000);
	CHECK_EQ(E.bud[0].calls[MOD], 5);
	CHECK_PENDING(0, MOD, MASK);
	fake_ok(0);
	CHECK_EQ(E.g.bud[0].bis_reported, MASK);

	/* A failed deauth whose retry is overtaken by a re-auth: nothing left to do. */
	alert();
	fake_complete(0, -5);
	verified(3);
	step(5000);
	CHECK_EQ(E.bud[0].calls[MOD], 6);
	CHECK_EQ(pending(0), NONE);

	/* An accepted Add Source whose receive state never comes is retried. */
	env_init(NULL);
	source(BID);
	link_bud(0);
	fake_complete(0, 0);
	step(2900);
	CHECK_EQ(E.bud[0].calls[ADD], 1);
	step(100);
	CHECK_LOG(timed_out("add"));
	step(1000);
	CHECK_EQ(E.bud[0].calls[ADD], 2);
	CHECK_PENDING(0, ADD, MASK);
	fake_ok(0);
	CHECK(E.g.bud[0].have_src);
	CHECK_EQ(pending(0), NONE);
}

static void test_relink_while_deauthenticated(void)
{
	struct fake_rs *rs;

	env_init(NULL);
	setup_playing(0);
	rs = find_rs(0, 1);
	alert();
	fake_ok(0);
	/* Gone: its state is cleared. */
	unlink_bud(0);
	CHECK(!E.g.bud[0].linked);
	CHECK(!E.g.bud[0].have_src);
	verified(2);
	/* Back with BIS sync still off: adopted, nothing to do, still deauthenticated. */
	link_bud(0);
	CHECK(!E.g.authenticated);
	CHECK_LOG("act=adopt bud=0 src=1 bis=0");
	CHECK_EQ(pending(0), NONE);
	CHECK_EQ(E.bud[0].calls[MOD], 1);
	/* Back after another client turned BIS sync on meanwhile: off again. */
	unlink_bud(0);
	rs->bis_req = MASK;
	rs->bis = MASK;
	link_bud(0);
	CHECK(!E.g.authenticated);
	CHECK_PENDING(0, MOD, 0);
	fake_ok(0);
	/* Back without our source: added with BIS sync 0. */
	unlink_bud(0);
	rs->used = false;
	link_bud(0);
	CHECK_PENDING(0, ADD, 0);
	fake_ok(0);
	CHECK(!E.g.authenticated);
	CHECK_EQ(E.g.bud[0].bis_reported, 0);
	CHECK_EQ(count_log("act=reauth"), 0);
	/* The streak counts payloads, not links: this is the third in a row. */
	verified(1);
	CHECK(E.g.authenticated);
	CHECK_PENDING(0, MOD, MASK);
	/* The link drops with that in flight; the late completion is ignored. */
	unlink_bud(0);
	abisa_gate_op_done(&E.g, 0, ABISA_GATE_OP_MOD, -128, E.now);
	CHECK_EQ(count_log("err=-128"), 0);
	alert();
	link_bud(0); /* it never applied BIS sync on */
	CHECK(!E.g.authenticated);
	CHECK_EQ(pending(0), NONE);
	CHECK_EQ(E.g.bud[0].src_id, 2);
}

static void test_two_buds(void)
{
	env_init(NULL);
	source(BID);
	link_bud(0);
	link_bud(1);
	CHECK_PENDING(0, ADD, MASK);
	CHECK_PENDING(1, ADD, MASK);
	fake_ok(0);
	fake_ok(1);
	alert();
	CHECK_PENDING(0, MOD, 0);
	CHECK_PENDING(1, MOD, 0);
	CHECK_LOG("act=deauth bud=0 src=1 bis=0");
	CHECK_LOG("act=deauth bud=1 src=1 bis=0");
	/* Bud 0 fails and retries alone. */
	fake_complete(0, -5);
	fake_ok(1);
	step(1000);
	CHECK_PENDING(0, MOD, 0);
	CHECK_EQ(E.bud[0].calls[MOD], 2);
	CHECK_EQ(E.bud[1].calls[MOD], 1);
	fake_ok(0);
	/* One bud's operation in flight doesn't hold up the other. */
	verified(3);
	CHECK_PENDING(0, MOD, MASK);
	CHECK_PENDING(1, MOD, MASK);
	fake_ok(1);
	alert();
	CHECK_PENDING(1, MOD, 0);
	CHECK_PENDING(0, MOD, MASK);
	fake_ok(0);
	CHECK_PENDING(0, MOD, 0);
	fake_ok(0);
	fake_ok(1);
	CHECK_EQ(E.g.bud[0].bis_reported, 0);
	CHECK_EQ(E.g.bud[1].bis_reported, 0);
	/* Unlinking one leaves the other alone. */
	unlink_bud(1);
	verified(3);
	CHECK_PENDING(0, MOD, MASK);
	CHECK_EQ(pending(1), NONE);
	CHECK_EQ(E.bud[1].calls[MOD], 3);
}

static void test_contention(void)
{
	struct abisa_gate_cfg cfg = {.max_contest = 2};
	struct fake_rs *rs;

	env_init(&cfg);
	setup_playing(0);
	rs = find_rs(0, 1);
	alert();
	fake_ok(0);
	CHECK_EQ(E.g.bud[0].bis_reported, 0);
	/* BIS_Sync_State 0xFFFFFFFF (failed to sync to the BIG) plays nothing: no contention. */
	other(0, rs, 0xFFFFFFFFu);
	step(5000);
	CHECK_EQ(pending(0), NONE);
	CHECK_EQ(count_log("act=contested"), 0);
	/* Another client turns BIS sync back on: re-assert and log it. */
	other(0, rs, MASK);
	CHECK_LOG("act=contested bud=0 src=1 bis=1 n=1");
	CHECK_PENDING(0, MOD, 0);
	fake_ok(0);
	other(0, rs, MASK);
	CHECK_LOG("act=contested bud=0 src=1 bis=1 n=2");
	CHECK_PENDING(0, MOD, 0);
	fake_ok(0);
	/* Past max_contest the gate yields, once. */
	other(0, rs, MASK);
	CHECK_EQ(pending(0), NONE);
	CHECK_LOG("act=yield bud=0 src=1 bis=1 n=2");
	step(10000);
	other(0, rs, 0);
	other(0, rs, MASK);
	step(5000);
	CHECK_EQ(pending(0), NONE);
	CHECK_EQ(E.bud[0].calls[MOD], 3);
	CHECK_EQ(count_log("act=contested"), 2);
	CHECK_EQ(count_log("act=yield"), 1);
	/* A new deauthentication episode has a new budget. */
	verified(3);
	CHECK_PENDING(0, MOD, MASK);
	fake_ok(0);
	alert();
	fake_ok(0);
	other(0, rs, MASK);
	CHECK_EQ(count_log("act=contested"), 3);
	CHECK_PENDING(0, MOD, 0);
	fake_ok(0);
	/* While authenticated, another client turning BIS sync off is left alone. */
	verified(3);
	fake_ok(0);
	other(0, rs, 0);
	step(10000);
	CHECK_EQ(pending(0), NONE);
	CHECK_EQ(E.bud[0].calls[MOD], 7);

	/*
	 * A receive state still showing BIS sync on right after our Modify Source
	 * is late, not contention; a bud that never applies it is, once the
	 * settle window (op_timeout_ms) is over.
	 */
	env_init(NULL);
	setup_playing(0);
	rs = find_rs(0, 1);
	alert();
	fake_complete(0, 0);
	notify(0, rs);
	CHECK_EQ(count_log("act=contested"), 0);
	step(2900);
	CHECK_EQ(E.bud[0].calls[MOD], 1);
	step(100);
	CHECK_LOG("act=contested bud=0 src=1 bis=1 n=1");
	CHECK_PENDING(0, MOD, 0);
	/* Nor while our operation is in flight. */
	notify(0, rs);
	CHECK_EQ(count_log("act=contested"), 1);
	fake_ok(0);
	CHECK_EQ(E.g.bud[0].bis_reported, 0);
	CHECK_EQ(pending(0), NONE);
}

static void test_disabled(void)
{
	struct fake_rs *rs;

	env_init(NULL);
	abisa_gate_enable(&E.g, false, E.now);
	source(BID);
	link_bud(0);
	alert();
	step(10000);
	CHECK_EQ(total(0), 0);
	CHECK(!E.g.authenticated); /* still tracked */
	abisa_gate_enable(&E.g, true, E.now);
	CHECK_PENDING(0, ADD, 0);
	fake_ok(0);
	/* Re-authenticated while disabled: applied when enabled. */
	abisa_gate_enable(&E.g, false, E.now);
	verified(3);
	CHECK(E.g.authenticated);
	CHECK_EQ(total(0), 1);
	/* Receive states are still followed. */
	rs = find_rs(0, 1);
	fake_remove(0, rs);
	CHECK(!E.g.bud[0].have_src);
	step(5000);
	CHECK_EQ(total(0), 1);
	abisa_gate_enable(&E.g, true, E.now);
	CHECK_PENDING(0, ADD, MASK);
	fake_ok(0);
	/* An operation in flight still completes; what follows waits for enabling. */
	alert();
	CHECK_PENDING(0, MOD, 0);
	abisa_gate_enable(&E.g, false, E.now);
	verified(3);
	fake_ok(0);
	CHECK_EQ(pending(0), NONE);
	CHECK_EQ(E.bud[0].calls[MOD], 1);
	/* Contention isn't answered while disabled either. */
	alert();
	other(0, find_rs(0, 2), MASK);
	step(5000);
	CHECK_EQ(E.bud[0].calls[MOD], 1);
	abisa_gate_enable(&E.g, true, E.now);
	CHECK_PENDING(0, MOD, 0);
}

static void test_removed_source(void)
{
	struct fake_rs *rs, *foreign;

	env_init(NULL);
	setup_playing(0);
	rs = find_rs(0, 1);
	fake_remove(0, rs);
	CHECK_LOG("act=removed bud=0 src=1");
	CHECK(!E.g.bud[0].have_src);
	CHECK_PENDING(0, ADD, MASK);
	fake_ok(0);
	CHECK_EQ(E.g.bud[0].src_id, 2);
	/* Other sources come and go: none of our business. */
	foreign = preload(0, 5, OTHER_BID, ABISA_GATE_PA_SYNCED, 0x2);
	notify(0, foreign);
	fake_remove(0, foreign);
	CHECK_EQ(pending(0), NONE);
	CHECK_EQ(E.g.bud[0].src_id, 2);
	/* Deauthenticated, then our receive state is reused for another broadcast. */
	alert();
	fake_ok(0);
	rs = find_rs(0, 2);
	rs->bid = OTHER_BID;
	notify(0, rs);
	CHECK_LOG("act=removed bud=0 src=2 bid=123456");
	CHECK_PENDING(0, ADD, 0);
	fake_ok(0);
	CHECK_EQ(E.g.bud[0].src_id, 3);
	CHECK(!E.g.authenticated);
	CHECK_EQ(E.bud[0].calls[ADD], 3);
}

static void test_source_lost_and_regained(void)
{
	struct fake_rs *old;

	env_init(NULL);
	setup_playing(0);
	old = find_rs(0, 1);
	alert();
	fake_ok(0);
	verified(2);
	/* Losing the broadcast breaks the streak but keeps the desired state. */
	abisa_gate_source(&E.g, false, 0, 0, E.now);
	CHECK(!E.g.authenticated);
	source(BID); /* the same broadcast again */
	CHECK(!E.g.authenticated);
	CHECK_EQ(pending(0), NONE);
	verified(2);
	CHECK(!E.g.authenticated);
	verified(1);
	CHECK(E.g.authenticated);
	CHECK_PENDING(0, MOD, MASK);
	fake_ok(0);
	/* A new broadcast starts authenticated and is added. */
	alert();
	fake_ok(0);
	source(BID2);
	CHECK(E.g.authenticated);
	CHECK_LOG("act=reauth bud=- why=source");
	CHECK_PENDING(0, ADD, MASK);
	fake_ok(0);
	CHECK(E.g.bud[0].have_src);
	CHECK_EQ(E.g.bud[0].src_id, 2);
	/* The old broadcast's receive state no longer counts. */
	other(0, old, MASK);
	CHECK_EQ(E.g.bud[0].src_id, 2);
	CHECK_EQ(pending(0), NONE);
}

static void test_reentrant_completion(void)
{
	struct fake_rs *rs;

	env_init(NULL);
	E.complete_inside = true;
	source(BID);
	link_bud(0); /* Add Source completes inside the call */
	CHECK_EQ(E.g.bud[0].inflight, NONE);
	CHECK_EQ(E.bud[0].calls[ADD], 1);
	rs = preload(0, 1, BID, ABISA_GATE_PA_SYNCED, MASK);
	notify(0, rs);
	CHECK(E.g.bud[0].have_src);
	CHECK_EQ(count_log("act=adopt"), 0);
	alert(); /* Modify Source completes inside the call */
	CHECK_EQ(E.bud[0].calls[MOD], 1);
	CHECK_EQ(E.g.bud[0].inflight, NONE);
	verified(3);
	CHECK_EQ(E.bud[0].calls[MOD], 2);
	CHECK_EQ(E.bud[0].op_mask, MASK);
	CHECK_EQ(E.g.bud[0].inflight, NONE);
	CHECK_EQ(total(0), 3);
}

static void test_defaults_and_bad_input(void)
{
	struct abisa_gate g;

	abisa_gate_init(&g, NULL, NULL);
	CHECK_EQ(g.cfg.reauth_payloads, 3);
	CHECK_EQ(g.cfg.op_timeout_ms, 3000);
	CHECK_EQ(g.cfg.retry_ms, 1000);
	CHECK_EQ(g.cfg.max_contest, 3);
	CHECK(g.enabled);
	CHECK(g.authenticated);
	/* No callbacks: operations fail to start and wait to retry, from time 0 too. */
	abisa_gate_source(&g, true, BID, MASK, 0);
	abisa_gate_bud_link(&g, 0, true, 0);
	CHECK_EQ(g.bud[0].inflight, NONE);
	CHECK_EQ(g.bud[0].retry_at_us, 1000000);
	abisa_gate_tick(&g, 999999);
	CHECK_EQ(g.bud[0].retry_at_us, 1000000);
	abisa_gate_tick(&g, 1000000);
	CHECK_EQ(g.bud[0].retry_at_us, 2000000);

	/* Buds out of range are ignored. */
	env_init(NULL);
	source(BID);
	abisa_gate_bud_link(&E.g, ABISA_GATE_MAX_BUDS, true, E.now);
	abisa_gate_recv_state(&E.g, ABISA_GATE_MAX_BUDS, 1, BID, ABISA_GATE_PA_SYNCED, MASK, E.now);
	abisa_gate_recv_state_removed(&E.g, ABISA_GATE_MAX_BUDS, 1, E.now);
	abisa_gate_op_done(&E.g, ABISA_GATE_MAX_BUDS, ABISA_GATE_OP_ADD, 0, E.now);
	alert();
	step(5000);
	CHECK_EQ(total(0) + total(1), 0);
	/* A completion for an operation that isn't in flight is ignored. */
	link_bud(0);
	abisa_gate_op_done(&E.g, 0, ABISA_GATE_OP_MOD, 0, E.now);
	CHECK_EQ(E.g.bud[0].inflight, ADD);
	/* Broadcast IDs are 24-bit. */
	fake_ok(0);
	abisa_gate_recv_state(&E.g, 0, 1, BID | 0xFF000000u, ABISA_GATE_PA_SYNCED, MASK, E.now);
	CHECK(E.g.bud[0].have_src);
	CHECK_EQ(E.g.bud[0].bis_reported, MASK);
}

int main(void)
{
	RUN(test_add_and_adopt);
	RUN(test_add_race);
	RUN(test_past);
	RUN(test_deauth);
	RUN(test_cant_verify_never_deauths);
	RUN(test_reauth_streak);
	RUN(test_credit);
	RUN(test_coalescing);
	RUN(test_errors_and_timeouts);
	RUN(test_relink_while_deauthenticated);
	RUN(test_two_buds);
	RUN(test_contention);
	RUN(test_disabled);
	RUN(test_removed_source);
	RUN(test_source_lost_and_regained);
	RUN(test_reentrant_completion);
	RUN(test_defaults_and_bad_input);
	return harness_done();
}
