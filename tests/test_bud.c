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
 * The earbud's controller (logic/src/abisa_bud.c), in 2 parts:
 * - against a fake stack that records the operations, each test deciding
 *   when PAST, the PA, the BASE, BIGInfo and the BIG arrive, fail or never
 *   come;
 * - end to end with the receiver's gate (logic/src/abisa_gate.c), through a
 *   fake BASS server that holds one receive state, the way the Zephyr Scan
 *   Delegator calls the earbud and notifies the gate.
 */
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>

#include "harness.h"
#include "abisa/abisa_bud.h"
#include "abisa/abisa_gate.h"

#define BID 0xA9D2D2u
#define BID2 0x5A5A5Au
#define NLOG 512

/* ---- the controller against a fake stack ---- */

static struct {
	struct abisa_bud b;
	int64_t now;
	int n_past_wait;
	int n_pa_scan;
	int n_pa_stop;
	int n_pa_state;
	int n_big_sync;
	int n_big_stop;
	int n_drop;
	uint8_t pa_state;
	uint8_t pa_state_src;
	uint32_t big_mask;
	uint8_t dropped;
	int past_wait_err;
	int pa_scan_err;
	int pa_state_err;
	int big_sync_err;
	bool verbose;
	char log[NLOG][160];
	int nlog;
} U;

static void check_line(const char *line)
{
	CHECK(strlen(line) < 160);
	CHECK(strstr(line, "0x") == NULL);
	CHECK(strncmp(line, "act=", 4) == 0);
	CHECK(line[strlen(line) - 1] != ' ');
}

static void u_log(void *ctx, const char *line)
{
	CHECK(ctx == &U);
	check_line(line);
	if (U.verbose) {
		printf("  %lld E BUD %s\n", (long long)(U.now / 1000), line);
	}
	CHECK(U.nlog < NLOG);
	if (U.nlog < NLOG) {
		snprintf(U.log[U.nlog], sizeof(U.log[0]), "%s", line);
		U.nlog++;
	}
}

static int u_count_log(const char *s)
{
	int n = 0;

	for (int i = 0; i < U.nlog; i++) {
		if (strstr(U.log[i], s) != NULL) {
			n++;
		}
	}
	return n;
}

#define CHECK_LOG(s) CHECK(u_count_log(s) > 0)

static int u_past_wait(void *ctx)
{
	CHECK(ctx == &U);
	U.n_past_wait++;
	return U.past_wait_err;
}

static int u_pa_scan(void *ctx)
{
	CHECK(ctx == &U);
	U.n_pa_scan++;
	return U.pa_scan_err;
}

static void u_pa_stop(void *ctx)
{
	CHECK(ctx == &U);
	U.n_pa_stop++;
}

static int u_pa_state(void *ctx, uint8_t src_id, uint8_t state)
{
	CHECK(ctx == &U);
	U.n_pa_state++;
	U.pa_state = state;
	U.pa_state_src = src_id;
	return U.pa_state_err;
}

static int u_big_sync(void *ctx, uint32_t bis_mask)
{
	CHECK(ctx == &U);
	CHECK(bis_mask != 0);
	U.n_big_sync++;
	U.big_mask = bis_mask;
	return U.big_sync_err;
}

static void u_big_stop(void *ctx)
{
	CHECK(ctx == &U);
	U.n_big_stop++;
}

static void u_drop(void *ctx, uint8_t src_id)
{
	CHECK(ctx == &U);
	U.n_drop++;
	U.dropped = src_id;
}

static void u_init(const struct abisa_bud_cfg *cfg)
{
	const struct abisa_bud_ops ops = {
		.ctx = &U,
		.past_wait = u_past_wait,
		.pa_scan = u_pa_scan,
		.pa_stop = u_pa_stop,
		.pa_state = u_pa_state,
		.big_sync = u_big_sync,
		.big_stop = u_big_stop,
		.drop_src = u_drop,
		.log = u_log,
	};

	memset(&U, 0, sizeof(U));
	U.verbose = getenv("BUD_VERBOSE") != NULL;
	U.now = 1000000;
	abisa_bud_init(&U.b, cfg, &ops);
}

static void u_step(int ms)
{
	while (ms > 0) {
		int d = ms < 100 ? ms : 100;

		U.now += (int64_t)d * 1000;
		ms -= d;
		abisa_bud_tick(&U.b, U.now);
	}
}

/* Source 1 requested with PAST and BIS 1, synced through PAST, the BIG joined. */
static void u_play(void)
{
	abisa_bud_assistant(&U.b, true, U.now);
	abisa_bud_pa_request(&U.b, 1, BID, true, true, U.now);
	abisa_bud_bis_request(&U.b, 1, 0x1, U.now);
	u_step(100);
	abisa_bud_pa_synced(&U.b, true, U.now);
	abisa_bud_base(&U.b, 0x1, 0x1, U.now);
	abisa_bud_biginfo(&U.b, false, U.now);
	u_step(30);
	abisa_bud_big_synced(&U.b, U.now);
	CHECK(abisa_bud_playing(&U.b));
}

static void test_pick(void)
{
	CHECK_EQ(abisa_bud_pick(0x1, 0x1, 0x1, 1), 0x1);
	CHECK_EQ(abisa_bud_pick(0x3, 0x3, 0x3, 1), 0x1);   /* the lowest */
	CHECK_EQ(abisa_bud_pick(0x3, 0x3, 0x3, 2), 0x3);
	CHECK_EQ(abisa_bud_pick(0x3, 0x3, 0x2, 1), 0x2);   /* its location first */
	CHECK_EQ(abisa_bud_pick(0x3, 0x3, 0x2, 2), 0x2);   /* only its location */
	CHECK_EQ(abisa_bud_pick(0x1, 0x3, 0x2, 1), 0x1);   /* asked for another: that one */
	CHECK_EQ(abisa_bud_pick(0x4, 0x3, 0x3, 2), 0);     /* nothing it can decode */
	CHECK_EQ(abisa_bud_pick(0, 0x3, 0x3, 2), 0);
	CHECK_EQ(abisa_bud_pick(ABISA_BUD_BIS_NO_PREF, 0x6, 0x4, 1), 0x4);
	CHECK_EQ(abisa_bud_pick(ABISA_BUD_BIS_NO_PREF, 0x6, 0, 1), 0x2);
	CHECK_EQ(abisa_bud_pick(ABISA_BUD_BIS_NO_PREF, 0, 0, 1), 0);
	CHECK_EQ(abisa_bud_pick(0x1, 0x1, 0x1, 0), 0);
	CHECK_EQ(abisa_bud_pick(0x40000000u, 0x7FFFFFFFu, 0, 1), 0x40000000u);
}

static void test_defaults(void)
{
	u_init(NULL);
	CHECK_EQ(U.b.cfg.past_ms, 3000);
	CHECK_EQ(U.b.cfg.scan_ms, 10000);
	CHECK_EQ(U.b.cfg.retry_ms, 2000);
	CHECK_EQ(U.b.cfg.big_retry_ms, 500);
	CHECK_EQ(U.b.cfg.big_ms, 5000);
	CHECK_EQ(U.b.cfg.max_bis, 1);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_IDLE);
	CHECK(!abisa_bud_playing(&U.b));
	CHECK(!abisa_bud_gated(&U.b));
	CHECK_EQ(abisa_bud_want(&U.b), 0);
	/* Nothing requested: no deadline ever starts anything. */
	u_step(30000);
	CHECK_EQ(U.n_past_wait + U.n_pa_scan + U.n_pa_stop + U.n_big_sync, 0);
}

static void test_past_flow(void)
{
	u_init(NULL);
	abisa_bud_assistant(&U.b, true, U.now);
	abisa_bud_pa_request(&U.b, 1, BID, true, true, U.now);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_PAST);
	CHECK_EQ(U.n_past_wait, 1);
	CHECK_EQ(U.n_pa_state, 1);
	CHECK_EQ(U.pa_state, ABISA_BUD_PAS_INFO_REQ);
	CHECK_EQ(U.pa_state_src, 1);
	CHECK_LOG("act=pa_req src=1 bid=a9d2d2 past=1 pa=idle");
	CHECK_LOG("act=past src=1 bid=a9d2d2");
	abisa_bud_bis_request(&U.b, 1, 0x1, U.now);
	CHECK_LOG("act=bis_req src=1 bis=1");
	CHECK_EQ(U.n_big_sync, 0);

	u_step(200);
	abisa_bud_pa_synced(&U.b, true, U.now);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_SYNCED);
	CHECK_LOG("act=pa_synced src=1 via=past");
	CHECK_EQ(U.n_big_sync, 0); /* no BASE yet */
	abisa_bud_biginfo(&U.b, false, U.now);
	CHECK_EQ(U.n_big_sync, 0); /* nor now */
	abisa_bud_base(&U.b, 0x1, 0x1, U.now);
	CHECK_LOG("act=base src=1 bis=1 pref=1");
	CHECK_EQ(U.n_big_sync, 1);
	CHECK_EQ(U.big_mask, 0x1);
	CHECK_EQ(U.b.big, ABISA_BUD_BIG_SYNCING);
	CHECK(!abisa_bud_playing(&U.b));

	u_step(40);
	abisa_bud_big_synced(&U.b, U.now);
	CHECK(abisa_bud_playing(&U.b));
	CHECK_LOG("act=big_synced src=1 bis=1 ms=40");

	/* The same BASE and BIGInfo again change nothing, and no deadline fires. */
	int lines = U.nlog;

	abisa_bud_base(&U.b, 0x1, 0x1, U.now);
	abisa_bud_biginfo(&U.b, false, U.now);
	CHECK_EQ(U.nlog, lines);
	u_step(30000);
	CHECK_EQ(U.n_pa_scan, 0);
	CHECK_EQ(U.n_pa_stop, 0);
	CHECK_EQ(U.n_big_sync, 1);
	CHECK_EQ(U.n_big_stop, 0);
	CHECK(abisa_bud_playing(&U.b));
}

static void test_gate_off_on(void)
{
	u_init(NULL);
	u_play();

	/* Deauthenticated: BIS sync 0 leaves the BIG at once. */
	abisa_bud_bis_request(&U.b, 1, 0, U.now);
	CHECK_EQ(U.n_big_stop, 1);
	CHECK(!abisa_bud_playing(&U.b));
	CHECK(abisa_bud_gated(&U.b));
	CHECK_LOG("act=big_stop src=1 bis=1 why=bis0");
	/* BIGInfo keeps coming; the earbud stays out. */
	for (int i = 0; i < 20; i++) {
		u_step(100);
		abisa_bud_biginfo(&U.b, false, U.now);
	}
	CHECK_EQ(U.n_big_sync, 1);

	/* Re-authenticated: it rejoins without waiting for another BIGInfo. */
	abisa_bud_bis_request(&U.b, 1, 0x1, U.now);
	CHECK_EQ(U.n_big_sync, 2);
	CHECK(!abisa_bud_gated(&U.b));
	u_step(20);
	abisa_bud_big_synced(&U.b, U.now);
	CHECK(abisa_bud_playing(&U.b));

	/* Quick changes while joining: each one acts, the last one holds. */
	abisa_bud_bis_request(&U.b, 1, 0, U.now);
	abisa_bud_bis_request(&U.b, 1, 0x1, U.now);
	abisa_bud_bis_request(&U.b, 1, 0, U.now);
	CHECK_EQ(U.n_big_sync, 3);
	CHECK_EQ(U.n_big_stop, 3);
	CHECK_EQ(U.b.big, ABISA_BUD_BIG_IDLE);
	/* A late report of the abandoned sync is ignored. */
	abisa_bud_big_synced(&U.b, U.now);
	abisa_bud_big_lost(&U.b, U.now);
	CHECK_EQ(U.b.big, ABISA_BUD_BIG_IDLE);
	CHECK_EQ(U.b.n_big_fail, 0);
	u_step(5000);
	CHECK_EQ(U.n_big_sync, 3);
}

static void test_past_timeout_then_scan(void)
{
	u_init(NULL);
	abisa_bud_assistant(&U.b, true, U.now);
	abisa_bud_pa_request(&U.b, 1, BID, true, true, U.now);
	u_step(2900);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_PAST);
	CHECK_EQ(U.n_pa_scan, 0);
	u_step(100);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_SCAN);
	CHECK_EQ(U.n_pa_stop, 1); /* stops waiting for PAST first */
	CHECK_EQ(U.n_pa_scan, 1);
	CHECK_EQ(U.pa_state, ABISA_BUD_PAS_NO_PAST);
	CHECK_LOG("act=no_past src=1 why=timeout");
	CHECK_LOG("act=scan src=1 bid=a9d2d2");
	abisa_bud_pa_synced(&U.b, false, U.now);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_SYNCED);
	CHECK_LOG("act=pa_synced src=1 via=scan");

	/* A PAST that comes late (now that the scan synced) changes nothing. */
	abisa_bud_pa_synced(&U.b, true, U.now);
	CHECK_EQ(U.b.n_pa_synced, 1);
}

static void test_scan_without_past(void)
{
	/* The request doesn't allow PAST. */
	u_init(NULL);
	abisa_bud_assistant(&U.b, true, U.now);
	abisa_bud_pa_request(&U.b, 1, BID, true, false, U.now);
	CHECK_EQ(U.n_past_wait, 0);
	CHECK_EQ(U.n_pa_scan, 1);
	CHECK_EQ(U.n_pa_state, 0); /* the stack reports Not synchronized */
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_SCAN);

	/* PAST allowed, but no assistant is connected to send it. */
	u_init(NULL);
	abisa_bud_pa_request(&U.b, 1, BID, true, true, U.now);
	CHECK_EQ(U.n_past_wait, 0);
	CHECK_EQ(U.n_pa_scan, 1);

	/* Waiting for PAST fails to start: scan. */
	u_init(NULL);
	U.past_wait_err = -EIO;
	abisa_bud_assistant(&U.b, true, U.now);
	abisa_bud_pa_request(&U.b, 1, BID, true, true, U.now);
	CHECK_EQ(U.n_past_wait, 1);
	CHECK_EQ(U.n_pa_scan, 1);
	CHECK_EQ(U.pa_state, ABISA_BUD_PAS_NO_PAST);
	CHECK_LOG("act=no_past src=1 err=-5");

	/* Reporting SyncInfo request fails: scan. */
	u_init(NULL);
	U.pa_state_err = -EINVAL;
	abisa_bud_assistant(&U.b, true, U.now);
	abisa_bud_pa_request(&U.b, 1, BID, true, true, U.now);
	CHECK_EQ(U.n_pa_scan, 1);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_SCAN);
}

static void test_scan_fails_and_retries(void)
{
	u_init(NULL);
	abisa_bud_pa_request(&U.b, 1, BID, true, false, U.now);
	CHECK_EQ(U.n_pa_scan, 1);

	/* The sync can't be created: scan again, within the same deadline. */
	u_step(3000);
	abisa_bud_pa_lost(&U.b, U.now);
	CHECK_EQ(U.n_pa_stop, 1);
	CHECK_EQ(U.n_pa_scan, 2);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_SCAN);
	CHECK_LOG("act=pa_retry src=1");

	/* No sync within 10 s of the first scan: Failed, then a retry after 2 s. */
	u_step(6900);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_SCAN);
	u_step(100);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_WAIT);
	CHECK_EQ(U.pa_state, ABISA_BUD_PAS_FAILED);
	CHECK_EQ(U.n_pa_stop, 2);
	CHECK_EQ(U.b.n_pa_fail, 1);
	CHECK_LOG("act=pa_fail src=1 what=timeout err=-110 in=2000");
	u_step(1900);
	CHECK_EQ(U.n_pa_scan, 2);
	u_step(100);
	CHECK_EQ(U.n_pa_scan, 3);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_SCAN);

	/* A scan that can't start fails at once. */
	U.pa_scan_err = -ENOMEM;
	u_step(10000);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_WAIT);
	u_step(2000);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_WAIT);
	CHECK_LOG("act=pa_fail src=1 what=scan err=-12 in=2000");

	/* A fresh request (the assistant writes again) doesn't wait for the retry. */
	U.pa_scan_err = 0;
	int scans = U.n_pa_scan;

	abisa_bud_pa_request(&U.b, 1, BID, true, false, U.now);
	CHECK_EQ(U.n_pa_scan, scans + 1);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_SCAN);
}

static void test_retry_uses_past(void)
{
	u_init(NULL);
	abisa_bud_assistant(&U.b, true, U.now);
	abisa_bud_pa_request(&U.b, 1, BID, true, true, U.now);
	u_step(3000);  /* no PAST: scan */
	u_step(10000); /* no sync: Failed */
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_WAIT);
	u_step(2000);  /* asks for SyncInfo again */
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_PAST);
	CHECK_EQ(U.n_past_wait, 2);
	CHECK_EQ(U.pa_state, ABISA_BUD_PAS_INFO_REQ);
}

static void test_assistant_leaves(void)
{
	u_init(NULL);
	abisa_bud_assistant(&U.b, true, U.now);
	abisa_bud_assistant(&U.b, true, U.now);
	abisa_bud_pa_request(&U.b, 1, BID, true, true, U.now);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_PAST);
	abisa_bud_assistant(&U.b, false, U.now); /* one is still there */
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_PAST);
	abisa_bud_assistant(&U.b, false, U.now);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_SCAN);
	CHECK_EQ(U.pa_state, ABISA_BUD_PAS_NO_PAST);
	CHECK_LOG("act=no_past src=1 why=disconnected");
	abisa_bud_assistant(&U.b, false, U.now); /* no underflow */
	CHECK_EQ(U.b.assistants, 0);

	/* Playing doesn't depend on the assistant. */
	u_init(NULL);
	u_play();
	abisa_bud_assistant(&U.b, false, U.now);
	u_step(10000);
	CHECK(abisa_bud_playing(&U.b));
}

static void test_pa_lost_reacquires(void)
{
	u_init(NULL);
	u_play();
	abisa_bud_pa_lost(&U.b, U.now);
	CHECK_LOG("act=pa_lost src=1");
	CHECK_LOG("act=big_stop src=1 bis=1 why=pa_lost");
	CHECK_EQ(U.n_big_stop, 1);
	CHECK_EQ(U.n_pa_stop, 1);
	CHECK_EQ(U.b.n_pa_lost, 1);
	/* Asks for SyncInfo again, so the assistant sends PAST again. */
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_PAST);
	CHECK_EQ(U.n_past_wait, 2);
	CHECK_EQ(U.pa_state, ABISA_BUD_PAS_INFO_REQ);
	/* The old BASE and BIGInfo don't count: it waits for new ones. */
	abisa_bud_pa_synced(&U.b, true, U.now);
	CHECK_EQ(U.n_big_sync, 1);
	abisa_bud_base(&U.b, 0x1, 0x1, U.now);
	CHECK_EQ(U.n_big_sync, 1);
	abisa_bud_biginfo(&U.b, false, U.now);
	CHECK_EQ(U.n_big_sync, 2);
	abisa_bud_big_synced(&U.b, U.now);
	CHECK(abisa_bud_playing(&U.b));

	/* Lost again with no assistant: it scans. */
	abisa_bud_assistant(&U.b, false, U.now);
	abisa_bud_pa_lost(&U.b, U.now);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_SCAN);
	CHECK_EQ(U.n_pa_scan, 1);
}

static void test_big_retries(void)
{
	/* The BIG sync fails: retried after 500ms. */
	u_init(NULL);
	abisa_bud_pa_request(&U.b, 1, BID, true, false, U.now);
	abisa_bud_bis_request(&U.b, 1, 0x1, U.now);
	abisa_bud_pa_synced(&U.b, false, U.now);
	abisa_bud_base(&U.b, 0x1, 0x1, U.now);
	abisa_bud_biginfo(&U.b, false, U.now);
	CHECK_EQ(U.n_big_sync, 1);
	abisa_bud_big_lost(&U.b, U.now);
	CHECK_LOG("act=big_fail src=1 bis=1 in=500");
	CHECK_EQ(U.b.n_big_fail, 1);
	CHECK_EQ(U.n_big_stop, 0);
	u_step(400);
	abisa_bud_biginfo(&U.b, false, U.now);
	CHECK_EQ(U.n_big_sync, 1);
	u_step(100);
	CHECK_EQ(U.n_big_sync, 2);
	abisa_bud_big_synced(&U.b, U.now);

	/* The BIG is lost: same. */
	abisa_bud_big_lost(&U.b, U.now);
	CHECK_LOG("act=big_lost src=1 bis=1 in=500");
	CHECK(!abisa_bud_playing(&U.b));
	u_step(500);
	CHECK_EQ(U.n_big_sync, 3);

	/* The sync can't start. */
	U.big_sync_err = -EIO;
	abisa_bud_big_lost(&U.b, U.now);
	u_step(500);
	CHECK_EQ(U.n_big_sync, 4);
	CHECK_EQ(U.b.big, ABISA_BUD_BIG_IDLE);
	CHECK_LOG("act=big_fail src=1 bis=1 err=-5 in=500");
	U.big_sync_err = 0;
	u_step(500);
	CHECK_EQ(U.n_big_sync, 5);
	CHECK_EQ(U.b.big, ABISA_BUD_BIG_SYNCING);

	/* A sync that neither syncs nor fails is abandoned after 5 s. */
	u_step(4900);
	CHECK_EQ(U.b.big, ABISA_BUD_BIG_SYNCING);
	u_step(100);
	CHECK_EQ(U.b.big, ABISA_BUD_BIG_IDLE);
	CHECK_EQ(U.n_big_stop, 1);
	CHECK_LOG("act=big_fail src=1 bis=1 why=timeout in=500");
	u_step(500);
	CHECK_EQ(U.n_big_sync, 6);
}

static void test_bis_selection(void)
{
	const struct abisa_bud_cfg two = {.max_bis = 2};

	/* A new mask restarts the BIG with it. */
	u_init(&two);
	abisa_bud_pa_request(&U.b, 1, BID, true, false, U.now);
	abisa_bud_bis_request(&U.b, 1, 0x1, U.now);
	abisa_bud_pa_synced(&U.b, false, U.now);
	abisa_bud_base(&U.b, 0x3, 0x3, U.now);
	abisa_bud_biginfo(&U.b, false, U.now);
	CHECK_EQ(U.big_mask, 0x1);
	abisa_bud_big_synced(&U.b, U.now);
	abisa_bud_bis_request(&U.b, 1, 0x3, U.now);
	CHECK_LOG("act=big_stop src=1 bis=1 why=mask");
	CHECK_EQ(U.n_big_sync, 2);
	CHECK_EQ(U.big_mask, 0x3);

	/* No preference: the BIS for its location. */
	u_init(NULL);
	abisa_bud_pa_request(&U.b, 1, BID, true, false, U.now);
	abisa_bud_bis_request(&U.b, 1, ABISA_BUD_BIS_NO_PREF, U.now);
	CHECK_LOG("act=bis_req src=1 bis=any");
	abisa_bud_pa_synced(&U.b, false, U.now);
	abisa_bud_base(&U.b, 0x3, 0x2, U.now);
	abisa_bud_biginfo(&U.b, false, U.now);
	CHECK_EQ(U.big_mask, 0x2);

	/* Asked for a BIS it can't decode: noted once, then it waits. */
	u_init(NULL);
	abisa_bud_pa_request(&U.b, 1, BID, true, false, U.now);
	abisa_bud_bis_request(&U.b, 1, 0x4, U.now);
	abisa_bud_pa_synced(&U.b, false, U.now);
	abisa_bud_base(&U.b, 0x3, 0x3, U.now);
	for (int i = 0; i < 5; i++) {
		abisa_bud_biginfo(&U.b, false, U.now);
		u_step(100);
	}
	CHECK_EQ(U.n_big_sync, 0);
	CHECK_EQ(u_count_log("act=no_bis src=1 req=4 base=3"), 1);
	/* The BASE changes and has it now. */
	abisa_bud_base(&U.b, 0x7, 0x7, U.now);
	CHECK_EQ(U.n_big_sync, 1);
	CHECK_EQ(U.big_mask, 0x4);
	abisa_bud_big_synced(&U.b, U.now);
	/* ...and loses it again: the BIG is left. */
	abisa_bud_base(&U.b, 0x3, 0x3, U.now);
	CHECK_LOG("act=big_stop src=1 bis=4 why=no_bis");
}

static void test_encrypted(void)
{
	u_init(NULL);
	abisa_bud_pa_request(&U.b, 1, BID, true, false, U.now);
	abisa_bud_bis_request(&U.b, 1, 0x1, U.now);
	abisa_bud_pa_synced(&U.b, false, U.now);
	abisa_bud_base(&U.b, 0x1, 0x1, U.now);
	abisa_bud_biginfo(&U.b, true, U.now);
	abisa_bud_biginfo(&U.b, true, U.now);
	CHECK_EQ(U.n_big_sync, 0);
	CHECK_EQ(u_count_log("act=need_code src=1 bis=1"), 1);
	CHECK_LOG("act=biginfo src=1 enc=1");
	abisa_bud_code(&U.b, U.now);
	CHECK_EQ(U.n_big_sync, 1);
}

static void test_pa_off_and_removed(void)
{
	u_init(NULL);
	u_play();
	abisa_bud_pa_request(&U.b, 2, BID, false, false, U.now); /* not ours */
	CHECK(abisa_bud_playing(&U.b));
	abisa_bud_pa_request(&U.b, 1, BID, false, false, U.now);
	CHECK_LOG("act=pa_off src=1");
	CHECK_LOG("act=big_stop src=1 bis=1 why=pa_off");
	CHECK_EQ(U.n_pa_stop, 1);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_IDLE);
	abisa_bud_base(&U.b, 0x1, 0x1, U.now);
	abisa_bud_biginfo(&U.b, false, U.now);
	u_step(30000);
	CHECK_EQ(U.n_pa_scan + U.n_big_sync, 1);
	CHECK(!abisa_bud_gated(&U.b));

	/* PA sync requested again: acquired again, with the BIS request kept. */
	abisa_bud_pa_request(&U.b, 1, BID, true, true, U.now);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_PAST);
	abisa_bud_pa_synced(&U.b, true, U.now);
	abisa_bud_base(&U.b, 0x1, 0x1, U.now);
	abisa_bud_biginfo(&U.b, false, U.now);
	CHECK_EQ(U.n_big_sync, 2);

	/* Removed. */
	abisa_bud_removed(&U.b, 2, U.now); /* not ours */
	CHECK_EQ(U.b.big, ABISA_BUD_BIG_SYNCING);
	abisa_bud_removed(&U.b, 1, U.now);
	CHECK_LOG("act=removed src=1");
	CHECK_LOG("act=big_stop src=- bis=1 why=removed");
	CHECK_EQ(U.n_pa_stop, 2);
	CHECK(!U.b.have_src);
	abisa_bud_bis_request(&U.b, 1, 0x1, U.now);
	u_step(30000);
	CHECK_EQ(U.n_big_sync, 2);
	CHECK_EQ(U.n_pa_scan, 0);
}

static void test_switch_source(void)
{
	u_init(NULL);
	u_play();
	abisa_bud_pa_request(&U.b, 2, BID2, true, true, U.now);
	CHECK_LOG("act=switch src=1 to=2 bid=5a5a5a");
	CHECK_LOG("act=big_stop src=- bis=1 why=removed");
	CHECK_EQ(U.n_pa_stop, 1);
	CHECK_EQ(U.n_drop, 1);
	CHECK_EQ(U.dropped, 1);
	CHECK_EQ(U.b.src_id, 2);
	CHECK_EQ(U.b.broadcast_id, BID2);
	CHECK_EQ(U.b.bis_req, 0); /* the new source's request comes next */
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_PAST);
	CHECK_EQ(U.pa_state_src, 2);
	/* The old source's requests no longer count. */
	abisa_bud_bis_request(&U.b, 1, 0x1, U.now);
	abisa_bud_removed(&U.b, 1, U.now);
	CHECK_EQ(U.b.bis_req, 0);
	CHECK(U.b.have_src);
	abisa_bud_bis_request(&U.b, 2, 0x1, U.now);
	abisa_bud_pa_synced(&U.b, true, U.now);
	abisa_bud_base(&U.b, 0x1, 0x1, U.now);
	abisa_bud_biginfo(&U.b, false, U.now);
	CHECK_EQ(U.n_big_sync, 2);
}

static void test_stale_events(void)
{
	u_init(NULL);
	abisa_bud_code(&U.b, U.now); /* no source: ignored */
	CHECK(!U.b.have_code);
	/* A sync nobody asked for is dropped. */
	abisa_bud_pa_synced(&U.b, true, U.now);
	CHECK_EQ(U.n_pa_stop, 1);
	CHECK_LOG("act=pa_unwanted src=- via=past");
	/* Nor after the request was withdrawn. */
	abisa_bud_pa_request(&U.b, 1, BID, true, false, U.now);
	abisa_bud_pa_request(&U.b, 1, BID, false, false, U.now);
	abisa_bud_pa_synced(&U.b, false, U.now);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_IDLE);
	CHECK_EQ(U.n_pa_stop, 3);
	/* Events of a PA or BIG it doesn't have. */
	abisa_bud_base(&U.b, 0x1, 0x1, U.now);
	abisa_bud_biginfo(&U.b, false, U.now);
	abisa_bud_big_synced(&U.b, U.now);
	abisa_bud_big_lost(&U.b, U.now);
	abisa_bud_pa_lost(&U.b, U.now);
	CHECK(!U.b.have_base);
	CHECK(!U.b.syncable);
	CHECK_EQ(U.b.big, ABISA_BUD_BIG_IDLE);
	CHECK_EQ(U.b.n_big_fail, 0);
	CHECK_EQ(U.b.n_pa_lost, 0);
	/* While waiting for PAST, a lost PA is nothing of ours. */
	u_init(NULL);
	abisa_bud_assistant(&U.b, true, U.now);
	abisa_bud_pa_request(&U.b, 1, BID, true, true, U.now);
	abisa_bud_pa_lost(&U.b, U.now);
	CHECK_EQ(U.b.pa, ABISA_BUD_PA_PAST);
	CHECK_EQ(U.n_pa_stop, 0);
}

static void test_status(void)
{
	char buf[320];

	u_init(NULL);
	u_play();
	abisa_bud_status(&U.b, buf, sizeof(buf));
	CHECK(strstr(buf, "src=1 bid=a9d2d2 pa_req=1 bis_req=1 pa=synced base=1 pref=1 big=synced "
			  "bis=1 assist=1") != NULL);
	CHECK(strlen(buf) < sizeof(buf) - 1);
	abisa_bud_bis_request(&U.b, 1, ABISA_BUD_BIS_NO_PREF, U.now);
	abisa_bud_status(&U.b, buf, sizeof(buf));
	CHECK(strstr(buf, "bis_req=any") != NULL);
	abisa_bud_status(&U.b, buf, 8);
	CHECK_EQ(strlen(buf), 7);
	CHECK_EQ(strcmp(abisa_bud_pa_str(ABISA_BUD_PA_WAIT), "wait"), 0);
	CHECK_EQ(strcmp(abisa_bud_pa_str(99), "?"), 0);
	CHECK_EQ(strcmp(abisa_bud_big_str(ABISA_BUD_BIG_SYNCING), "syncing"), 0);
	CHECK_EQ(strcmp(abisa_bud_big_str(99), "?"), 0);
}

/* ---- end to end: the receiver's gate, a BASS server, the earbud ---- */

enum { Q_NOTIFY = 1, Q_REMOVED, Q_DONE, Q_PAST_RX };

struct q_item {
	uint8_t kind;
	uint8_t op;
	int err;
	uint8_t src;
	uint32_t bid;
	uint8_t pa;
	uint32_t bis;
};

static struct {
	struct abisa_gate g;
	struct abisa_bud b;
	int64_t now;
	/* The earbud's one receive state, as the BASS server holds it. */
	bool used;
	uint8_t src;
	uint32_t bid;
	uint8_t pa;       /* PA_Sync_State */
	uint32_t bis_req; /* BIS sync requested by the last write */
	uint32_t bis;     /* BIS_Sync_State */
	uint8_t next_src;
	/* What the radio does. */
	bool tx_on;       /* the broadcaster is on air */
	bool past_wait;   /* the earbud accepts PAST */
	bool scanning;
	int n_ops[4];     /* the gate's, by enum abisa_gate_op */
	int n_scan;
	/* Notifications and completions on their way to the gate. */
	struct q_item q[64];
	int qn;
	bool verbose;
} X;

static void x_push(struct q_item it)
{
	CHECK(X.qn < 64);
	if (X.qn < 64) {
		X.q[X.qn++] = it;
	}
}

static void x_notify(void)
{
	x_push((struct q_item){.kind = Q_NOTIFY, .src = X.src, .bid = X.bid, .pa = X.pa,
			       .bis = X.bis});
}

static void x_log(void *ctx, const char *line)
{
	(void)ctx;
	check_line(line);
	if (X.verbose) {
		printf("  %lld %s\n", (long long)(X.now / 1000), line);
	}
}

/* The gate's operations, as the BASS server takes them. */
static int x_add(void *ctx, uint8_t bud, uint32_t bis_mask)
{
	(void)ctx;
	CHECK_EQ(bud, 0);
	X.n_ops[ABISA_GATE_OP_ADD]++;
	if (X.used) {
		x_push((struct q_item){.kind = Q_DONE, .op = ABISA_GATE_OP_ADD, .err = -EINVAL});
		return 0;
	}
	X.used = true;
	X.src = X.next_src++;
	X.bid = BID;
	X.pa = 0;
	X.bis = 0;
	X.bis_req = bis_mask;
	/* As the Scan Delegator: PA sync request, the notification, BIS sync request. */
	abisa_bud_pa_request(&X.b, X.src, X.bid, true, true, X.now);
	x_notify();
	if (bis_mask != 0) {
		abisa_bud_bis_request(&X.b, X.src, bis_mask, X.now);
	}
	x_push((struct q_item){.kind = Q_DONE, .op = ABISA_GATE_OP_ADD});
	return 0;
}

static int x_mod(void *ctx, uint8_t bud, uint8_t src_id, uint32_t bis_mask)
{
	uint32_t old = X.bis_req;

	(void)ctx;
	CHECK_EQ(bud, 0);
	X.n_ops[ABISA_GATE_OP_MOD]++;
	if (!X.used || src_id != X.src) {
		x_push((struct q_item){.kind = Q_DONE, .op = ABISA_GATE_OP_MOD, .err = -EINVAL});
		return 0;
	}
	X.bis_req = bis_mask;
	if (X.pa != 2) {
		abisa_bud_pa_request(&X.b, X.src, X.bid, true, true, X.now);
	}
	if (old != bis_mask) {
		abisa_bud_bis_request(&X.b, X.src, bis_mask, X.now);
	}
	x_push((struct q_item){.kind = Q_DONE, .op = ABISA_GATE_OP_MOD});
	return 0;
}

static int x_past(void *ctx, uint8_t bud, uint8_t src_id)
{
	(void)ctx;
	CHECK_EQ(bud, 0);
	CHECK_EQ(src_id, X.src);
	X.n_ops[ABISA_GATE_OP_PAST]++;
	x_push((struct q_item){.kind = Q_PAST_RX});
	x_push((struct q_item){.kind = Q_DONE, .op = ABISA_GATE_OP_PAST});
	return 0;
}

/* The earbud's operations. */
static int x_past_wait(void *ctx)
{
	(void)ctx;
	X.past_wait = true;
	return 0;
}

static int x_pa_scan(void *ctx)
{
	(void)ctx;
	X.scanning = true;
	X.n_scan++;
	return 0;
}

static void x_pa_stop(void *ctx)
{
	(void)ctx;
	X.past_wait = false;
	X.scanning = false;
	if (X.pa == 2) {
		X.pa = 0; /* the Scan Delegator sees the PA sync end */
		X.bis = 0;
		x_notify();
	}
}

static int x_pa_state(void *ctx, uint8_t src_id, uint8_t state)
{
	(void)ctx;
	if (!X.used || src_id != X.src) {
		return -EINVAL;
	}
	if (X.pa != state) {
		X.pa = state;
		x_notify();
	}
	return 0;
}

static int x_big_sync(void *ctx, uint32_t bis_mask)
{
	(void)ctx;
	(void)bis_mask;
	return 0; /* x_radio() establishes it */
}

static void x_big_stop(void *ctx)
{
	(void)ctx;
	if (X.bis != 0) {
		X.bis = 0; /* the Broadcast Sink updates the receive state */
		x_notify();
	}
}

static void x_drop(void *ctx, uint8_t src_id)
{
	(void)ctx;
	if (X.used && src_id == X.src) {
		X.used = false;
		x_push((struct q_item){.kind = Q_REMOVED, .src = src_id});
	}
}

static void x_pump(void)
{
	for (int i = 0; i < X.qn; i++) {
		struct q_item it = X.q[i];

		switch (it.kind) {
		case Q_NOTIFY:
			abisa_gate_recv_state(&X.g, 0, it.src, it.bid, it.pa, it.bis, X.now);
			break;
		case Q_REMOVED:
			abisa_gate_recv_state_removed(&X.g, 0, it.src, X.now);
			break;
		case Q_DONE:
			abisa_gate_op_done(&X.g, 0, (enum abisa_gate_op)it.op, it.err, X.now);
			break;
		case Q_PAST_RX:
			if (X.past_wait && X.tx_on && X.used) {
				X.pa = 2;
				x_notify();
				abisa_bud_pa_synced(&X.b, true, X.now);
			}
			break;
		default:
			break;
		}
	}
	X.qn = 0;
}

/* One PA interval on air: BASE and BIGInfo, a BIG that establishes. */
static void x_radio(void)
{
	if (!X.tx_on) {
		return;
	}
	if (X.scanning && X.used && X.b.pa == ABISA_BUD_PA_SCAN) {
		X.scanning = false;
		X.pa = 2;
		x_notify();
		abisa_bud_pa_synced(&X.b, false, X.now);
	}
	if (X.b.pa == ABISA_BUD_PA_SYNCED) {
		abisa_bud_base(&X.b, 0x1, 0x1, X.now);
		if (X.b.big == ABISA_BUD_BIG_SYNCING) {
			X.bis = X.b.big_mask;
			x_notify();
			abisa_bud_big_synced(&X.b, X.now);
		} else if (X.b.big == ABISA_BUD_BIG_IDLE) {
			abisa_bud_biginfo(&X.b, false, X.now);
		}
	}
}

static void x_run(int ms)
{
	while (ms > 0) {
		X.now += 100000;
		ms -= 100;
		abisa_gate_tick(&X.g, X.now);
		abisa_bud_tick(&X.b, X.now);
		x_pump();
		x_radio();
		x_pump();
	}
}

static void x_init(void)
{
	const struct abisa_gate_ops gops = {
		.add_src = x_add,
		.mod_src = x_mod,
		.past = x_past,
		.log = x_log,
	};
	const struct abisa_bud_ops bops = {
		.past_wait = x_past_wait,
		.pa_scan = x_pa_scan,
		.pa_stop = x_pa_stop,
		.pa_state = x_pa_state,
		.big_sync = x_big_sync,
		.big_stop = x_big_stop,
		.drop_src = x_drop,
		.log = x_log,
	};

	memset(&X, 0, sizeof(X));
	X.verbose = getenv("BUD_VERBOSE") != NULL;
	X.now = 1000000;
	X.next_src = 1;
	X.tx_on = true;
	abisa_gate_init(&X.g, NULL, &gops);
	abisa_bud_init(&X.b, NULL, &bops);
}

/* The receiver's view of the earbud and the earbud's own agree, and it plays. */
static void x_check_playing(bool playing)
{
	CHECK_EQ(abisa_bud_playing(&X.b), playing);
	CHECK_EQ(X.bis, playing ? 0x1 : 0);
	CHECK_EQ(X.g.bud[0].bis_reported, playing ? 0x1 : 0);
	CHECK_EQ(X.g.bud[0].inflight, ABISA_GATE_OP_NONE);
}

static void test_e2e_gate_drives_bud(void)
{
	x_init();
	/* The receiver syncs to the broadcast, then bonds the earbud and finds BASS. */
	abisa_gate_source(&X.g, true, BID, 0x1, X.now);
	abisa_bud_assistant(&X.b, true, X.now);
	abisa_gate_bud_link(&X.g, 0, true, X.now);
	CHECK_EQ(X.n_ops[ABISA_GATE_OP_ADD], 1);
	CHECK(X.used);
	CHECK_EQ(X.pa, 1); /* the earbud asks for SyncInfo */
	x_run(300);
	CHECK_EQ(X.n_ops[ABISA_GATE_OP_PAST], 1);
	CHECK_EQ(X.n_scan, 0);
	CHECK_EQ(X.pa, 2);
	x_check_playing(true);
	CHECK(X.g.authenticated);

	/* A tamper alert: the gate deauthenticates and the earbud leaves the BIG. */
	abisa_gate_alert(&X.g, X.now);
	x_pump();
	x_run(200);
	x_check_playing(false);
	CHECK(abisa_bud_gated(&X.b));
	CHECK_EQ(X.pa, 2); /* still synced to the PA, ready to come back */
	CHECK_EQ(X.n_ops[ABISA_GATE_OP_MOD], 1);
	/* It stays out; the gate sees no contention. */
	x_run(5000);
	x_check_playing(false);
	CHECK_EQ(X.n_ops[ABISA_GATE_OP_MOD], 1);
	CHECK_EQ(X.g.bud[0].contest, 0);

	/* Three verified payloads: re-authenticated, and the earbud plays again. */
	for (int i = 0; i < 3; i++) {
		abisa_gate_payload(&X.g, true, false, X.now);
		x_run(200);
	}
	x_run(200);
	CHECK(X.g.authenticated);
	CHECK_EQ(X.n_ops[ABISA_GATE_OP_MOD], 2);
	x_check_playing(true);
	CHECK_EQ(X.b.n_big_synced, 2);

	/* The earbud loses the PA: it asks for SyncInfo again and the gate sends PAST again. */
	X.pa = 0; /* the Scan Delegator sees the PA sync end */
	x_notify();
	abisa_bud_pa_lost(&X.b, X.now);
	CHECK_EQ(X.pa, 1);
	x_pump();
	x_run(500);
	CHECK_EQ(X.n_ops[ABISA_GATE_OP_PAST], 2);
	x_check_playing(true);

	/* Deauthenticated while the earbud has no PA: it rejoins nothing until re-authenticated. */
	X.tx_on = false;
	X.pa = 0;
	X.bis = 0;
	x_notify();
	abisa_bud_pa_lost(&X.b, X.now);
	abisa_gate_alert(&X.g, X.now);
	x_pump();
	x_run(1000);
	X.tx_on = true;
	x_run(4000); /* no PAST came while off air: the earbud scans */
	CHECK_EQ(X.pa, 2);
	CHECK_EQ(X.n_scan, 1);
	x_check_playing(false);
	for (int i = 0; i < 3; i++) {
		abisa_gate_payload(&X.g, true, false, X.now);
	}
	x_pump();
	x_run(300);
	x_check_playing(true);
	CHECK_EQ(X.g.deauths, 2);
	CHECK_EQ(X.g.reauths, 2);
}

static void test_e2e_scan_without_receiver_sync(void)
{
	/* The gate adds the source but has lost its own PA sync: no PAST, the earbud scans. */
	x_init();
	abisa_gate_source(&X.g, true, BID, 0x1, X.now);
	abisa_bud_assistant(&X.b, true, X.now);
	abisa_gate_bud_link(&X.g, 0, true, X.now);
	abisa_gate_source(&X.g, false, BID, 0x1, X.now);
	x_pump();
	x_run(2900);
	CHECK_EQ(X.n_ops[ABISA_GATE_OP_PAST], 0);
	CHECK_EQ(X.n_scan, 0);
	x_run(300);
	CHECK_EQ(X.n_scan, 1);
	x_check_playing(true);
}

int main(void)
{
	RUN(test_pick);
	RUN(test_defaults);
	RUN(test_past_flow);
	RUN(test_gate_off_on);
	RUN(test_past_timeout_then_scan);
	RUN(test_scan_without_past);
	RUN(test_scan_fails_and_retries);
	RUN(test_retry_uses_past);
	RUN(test_assistant_leaves);
	RUN(test_pa_lost_reacquires);
	RUN(test_big_retries);
	RUN(test_bis_selection);
	RUN(test_encrypted);
	RUN(test_pa_off_and_removed);
	RUN(test_switch_source);
	RUN(test_stale_events);
	RUN(test_status);
	RUN(test_e2e_gate_drives_bud);
	RUN(test_e2e_scan_without_receiver_sync);
	return harness_done();
}
