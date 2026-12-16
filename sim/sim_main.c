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
 * abisa_sim command line and scenarios. Run "abisa_sim --help".
 *
 * Scenarios:
 *   clean   one join, no injected events: A1, A2, A3, A6
 *   soak    benign events at raised rates (slips, loss bursts, suspends, hash
 *           and lag toggles, rejoins, unsupported versions): A1, A5, A6
 *   faults  every tamper fault, one at a time, at random times: A1, A4, A6, A9
 *   benign  every "can't verify" fault: A1, A5, A6
 *   join    repeated joins at random phases: A1, A3
 *   lossy   tamper faults over a lossy channel: A1 (detection is reported)
 */
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "sim.h"

#define SEC 1000000LL
#define MS 1000LL

enum scn_kind {
	SCN_CLEAN = 0,
	SCN_SOAK,
	SCN_FAULTS,
	SCN_BENIGN,
	SCN_JOIN,
	SCN_LOSSY,
};

static const char *const scn_names[] = {"clean", "soak", "faults", "benign", "join", "lossy"};

struct scn {
	enum scn_kind kind;
	int state;
	int64_t settle_until;
	int64_t join_at;
	int64_t until;      /* end of the current action */
	int pending;        /* soak: action to finish */
	uint32_t n_actions;
	uint32_t n_faults;
	uint32_t n_joins_done;
	uint32_t busy_skips;
};

enum pending {
	P_NONE = 0,
	P_HASH_ON,
	P_LAG_ON,
	P_JOIN,
};

static const char *const tamper_faults[] = {
	"alter 1", "alter 1 0", "alter 1 3", "alter 2", "alter45 1",
	"extra 1", "extra 2", "extra 3", "extra 5 mid", "extra 10",
	"skip 3", "skip 5", "skip 12", "skippay 1", "skippay 2",
	"freeze 1.5", "freeze 3", "replay", "replay 3", "badsig",
	"bcid", "malformed len+1", "malformed len-1", "malformed b0", "malformed n0",
	"malformed bn", "malformed trunc",
};

static const char *const benign_faults[] = {
	"version 2 3", "suspend 0.3", "suspend 1", "suspend 2", "slip late 1",
	"slip late 2", "slip early 1", "slip early 2", "slip pair late 300", "slip pair early 600",
	"slip pair late 1000",
};

#define N_TAMPER (sizeof(tamper_faults) / sizeof(tamper_faults[0]))
#define N_BENIGN (sizeof(benign_faults) / sizeof(benign_faults[0]))

static int64_t rnd(struct sim *s, int64_t lo, int64_t hi)
{
	return rng_range(sim_rng(s), lo, hi);
}

/* Join once, about 1.5-2 s in, so the broadcaster is in its steady state. */
static bool first_join(struct sim *s, struct scn *c)
{
	if (sim_rx_joined(s) || c->n_joins_done > 0) {
		return false;
	}
	if (c->join_at == 0) {
		c->join_at = sim_now(s) + rnd(s, 1500 * MS, 2000 * MS);
		sim_at(s, c->join_at);
		return true;
	}
	if (sim_now(s) >= c->join_at) {
		sim_rx_join(s);
		c->n_joins_done++;
		return false;
	}
	sim_at(s, c->join_at);
	return true;
}

/* Arm a fault and wait for it to finish, then settle; returns true while busy. */
static bool fault_cycle(struct sim *s, struct scn *c, const char *const *list, size_t n,
			int64_t settle_lo, int64_t settle_hi)
{
	int64_t now = sim_now(s);

	if (c->state == 1) {
		if (!sim_fault_idle(s)) {
			sim_at(s, now + 100 * MS);
			return true;
		}
		c->state = 0;
		c->settle_until = now + rnd(s, settle_lo, settle_hi);
	}
	if (now < c->settle_until) {
		sim_at(s, c->settle_until);
		return true;
	}
	if (!sim_fault_idle(s)) {
		sim_at(s, now + 100 * MS);
		return true;
	}
	const char *w = list[rng_range(sim_rng(s), 0, (int64_t)n - 1)];

	if (sim_fault(s, w) == 0) {
		c->n_faults++;
		c->state = 1;
	} else {
		c->busy_skips++;
	}
	sim_at(s, now + 100 * MS);
	return true;
}

static void soak_action(struct sim *s, struct scn *c)
{
	int64_t now = sim_now(s);
	uint32_t r = (uint32_t)rnd(s, 0, 99);

	c->n_actions++;
	if (r < 30) {
		static const char *const slips[] = {"slip late 1",  "slip late 2",
						    "slip early 1", "slip early 2",
						    "slip pair late 300", "slip pair early 500",
						    "slip pair late 800"};

		if (sim_fault_idle(s)) {
			sim_fault(s, slips[rnd(s, 0, 6)]);
		}
		c->until = now + 1000 * MS;
	} else if (r < 45) {
		uint32_t ms = (uint32_t)rnd(s, 200, 2000);

		sim_blackout(s, ms);
		c->until = now + ms * MS;
	} else if (r < 60) {
		static const char *const sus[] = {"suspend 0.2", "suspend 0.5", "suspend 1",
						  "suspend 2"};

		if (sim_fault_idle(s)) {
			sim_fault(s, sus[rnd(s, 0, 3)]);
		}
		c->until = now + 2500 * MS;
	} else if (r < 70) {
		sim_hash(s, false);
		c->pending = P_HASH_ON;
		c->until = now + rnd(s, 500 * MS, 3000 * MS);
	} else if (r < 75) {
		sim_lag(s, false);
		c->pending = P_LAG_ON;
		c->until = now + rnd(s, 2000 * MS, 6000 * MS);
	} else if (r < 85) {
		sim_rx_leave(s);
		c->pending = P_JOIN;
		c->until = now + rnd(s, 300 * MS, 2000 * MS);
	} else if (r < 90) {
		if (sim_fault_idle(s)) {
			sim_fault(s, "version 2 3");
		}
		c->until = now + 1000 * MS;
	} else {
		c->until = now; /* a quiet stretch */
	}
}

static void step(struct sim *s, void *ctx)
{
	struct scn *c = ctx;
	int64_t now = sim_now(s);

	if (c->kind != SCN_JOIN && first_join(s, c)) {
		return;
	}
	switch (c->kind) {
	case SCN_CLEAN:
		break;
	case SCN_SOAK:
		if (c->pending != P_NONE) {
			if (now < c->until) {
				sim_at(s, c->until);
				return;
			}
			if (c->pending == P_HASH_ON) {
				sim_hash(s, true);
			} else if (c->pending == P_LAG_ON) {
				sim_lag(s, true);
			} else if (c->pending == P_JOIN) {
				sim_rx_join(s);
			}
			c->pending = P_NONE;
			c->until = now;
		}
		if (c->state == 0) {
			/* The first action comes once the receiver verifies. */
			c->state = 1;
			sim_at(s, now + rnd(s, 3 * SEC, 5 * SEC));
			return;
		}
		if (now < c->until + 2500 * MS) {
			sim_at(s, c->until + rnd(s, 2500 * MS, 6000 * MS));
			return;
		}
		soak_action(s, c);
		sim_at(s, c->pending != P_NONE ? c->until : c->until + rnd(s, 2500 * MS, 6000 * MS));
		break;
	case SCN_FAULTS:
	case SCN_LOSSY:
		if (c->n_faults == 0 && c->state == 0 && c->settle_until == 0) {
			c->settle_until = now + 3 * SEC;
		}
		fault_cycle(s, c, tamper_faults, N_TAMPER, 2500 * MS, 3500 * MS);
		break;
	case SCN_BENIGN:
		if (c->n_faults == 0 && c->state == 0 && c->settle_until == 0) {
			c->settle_until = now + 3 * SEC;
		}
		fault_cycle(s, c, benign_faults, N_BENIGN, 2500 * MS, 3500 * MS);
		break;
	case SCN_JOIN:
		/* Join, wait for the first verified hash (or 4 s), leave, wait, again. */
		if (!sim_rx_joined(s)) {
			if (c->join_at == 0) {
				c->join_at = now + rnd(s, 1500 * MS, 2000 * MS);
			}
			if (now >= c->join_at) {
				sim_rx_join(s);
				c->n_joins_done++;
				c->until = now + 4 * SEC;
				c->state = (int)sim_rx_counts(s)->hashes_ok;
				sim_at(s, now + 50 * MS);
			} else {
				sim_at(s, c->join_at);
			}
			return;
		}
		if ((int)sim_rx_counts(s)->hashes_ok > c->state || now >= c->until) {
			sim_rx_leave(s);
			c->join_at = now + rnd(s, 200 * MS, 1500 * MS);
			sim_at(s, c->join_at);
			return;
		}
		sim_at(s, now + 50 * MS);
		break;
	}
}

static void usage(void)
{
	printf("usage: abisa_sim [options]\n"
	       "  --scenario clean|soak|faults|benign|join|lossy   (default clean)\n"
	       "  --signal varied|tone|silence|pattern             (default varied)\n"
	       "  --tone <hz>        tone frequency for tone and pattern\n"
	       "  --profile nrf|pa110  PA interval 100ms or 110ms (default nrf)\n"
	       "  --seed <n>         (default 1)\n"
	       "  --minutes <m>      simulated time (default 2)\n"
	       "  --loss <p>         SDU loss probability\n"
	       "  --pa-loss <p>      PA report loss probability\n"
	       "  --ge <enter,leave,loss>  Gilbert-Elliott bursts per ISO event\n"
	       "  --stall-hz <r>     broadcaster host stalls per second\n"
	       "  --stall-ms <lo,hi> their length\n"
	       "  --drop-hz <r>      controller drops (early slips) per second\n"
	       "  --ppm <n>          assistant clock error\n"
	       "  --sdc              model the 10-slot SoftDevice Controller pipeline\n"
	       "  --no-gate          without the gate\n"
	       "  --log-dir <dir>    write tx.log and asst.log there\n"
	       "  -v, -vv            print alerts and scenario actions (and every TX line)\n");
}

int main(int argc, char **argv)
{
	struct sim_cfg cfg;
	enum scn_kind kind = SCN_CLEAN;
	enum sim_profile profile = SIM_PROFILE_NRF;
	double minutes = 2;
	const char *opt_loss = NULL, *opt_pa = NULL, *opt_ge = NULL, *opt_stall = NULL;
	const char *opt_stall_ms = NULL, *opt_drop = NULL, *opt_ppm = NULL, *opt_tone = NULL;
	const char *opt_signal = NULL, *log_dir = NULL;
	uint64_t seed = 1;
	bool gate = true;
	bool sdc = false;
	int verbose = 0;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		const char *v = i + 1 < argc ? argv[i + 1] : NULL;
		bool takes = true;

		if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
			usage();
			return 0;
		} else if (strcmp(a, "-v") == 0) {
			verbose = verbose < 1 ? 1 : verbose;
			takes = false;
		} else if (strcmp(a, "-vv") == 0) {
			verbose = 2;
			takes = false;
		} else if (strcmp(a, "--no-gate") == 0) {
			gate = false;
			takes = false;
		} else if (strcmp(a, "--sdc") == 0) {
			sdc = true;
			takes = false;
		} else if (v == NULL) {
			fprintf(stderr, "abisa_sim: %s needs a value\n", a);
			return 2;
		} else if (strcmp(a, "--scenario") == 0) {
			size_t k;

			for (k = 0; k < sizeof(scn_names) / sizeof(scn_names[0]); k++) {
				if (strcmp(v, scn_names[k]) == 0) {
					break;
				}
			}
			if (k == sizeof(scn_names) / sizeof(scn_names[0])) {
				fprintf(stderr, "abisa_sim: unknown scenario %s\n", v);
				return 2;
			}
			kind = (enum scn_kind)k;
		} else if (strcmp(a, "--signal") == 0) {
			opt_signal = v;
		} else if (strcmp(a, "--tone") == 0) {
			opt_tone = v;
		} else if (strcmp(a, "--profile") == 0) {
			profile = strcmp(v, "pa110") == 0 ? SIM_PROFILE_PA110 : SIM_PROFILE_NRF;
		} else if (strcmp(a, "--seed") == 0) {
			seed = strtoull(v, NULL, 0);
		} else if (strcmp(a, "--minutes") == 0) {
			minutes = atof(v);
		} else if (strcmp(a, "--loss") == 0) {
			opt_loss = v;
		} else if (strcmp(a, "--pa-loss") == 0) {
			opt_pa = v;
		} else if (strcmp(a, "--ge") == 0) {
			opt_ge = v;
		} else if (strcmp(a, "--stall-hz") == 0) {
			opt_stall = v;
		} else if (strcmp(a, "--stall-ms") == 0) {
			opt_stall_ms = v;
		} else if (strcmp(a, "--drop-hz") == 0) {
			opt_drop = v;
		} else if (strcmp(a, "--ppm") == 0) {
			opt_ppm = v;
		} else if (strcmp(a, "--log-dir") == 0) {
			log_dir = v;
		} else {
			fprintf(stderr, "abisa_sim: unknown option %s\n", a);
			usage();
			return 2;
		}
		if (takes) {
			i++;
		}
	}

	sim_cfg_defaults(&cfg, profile);
	cfg.seed = seed;
	cfg.duration_us = (int64_t)(minutes * 60e6);
	cfg.gate = gate;
	if (sdc) {
		cfg.sent_lag = 1;
		cfg.ctlr_depth = 10;
	}
	cfg.verbose = verbose;
	cfg.log_dir = log_dir;
	if (opt_signal != NULL && abisa_signal_mode_parse(opt_signal, &cfg.signal) != 0) {
		fprintf(stderr, "abisa_sim: unknown signal %s\n", opt_signal);
		return 2;
	}
	if (opt_tone != NULL) {
		cfg.tone_hz = (uint32_t)atoi(opt_tone);
	}
	/* Scenario defaults, before explicit options. */
	switch (kind) {
	case SCN_SOAK:
		cfg.sdu_loss = 0.02;
		cfg.pa_loss = 0.05;
		cfg.stall_hz = 1.0 / 20;
		cfg.stall_lo_ms = 10;
		cfg.stall_hi_ms = 40;
		cfg.ctl_drop_hz = 1.0 / 60;
		break;
	case SCN_FAULTS:
		cfg.sdu_loss = 0;
		cfg.pa_loss = 0.01;
		break;
	case SCN_LOSSY:
		cfg.sdu_loss = 0.02;
		cfg.pa_loss = 0.05;
		break;
	default:
		break;
	}
	if (opt_loss != NULL) {
		cfg.sdu_loss = atof(opt_loss);
	}
	if (opt_pa != NULL) {
		cfg.pa_loss = atof(opt_pa);
	}
	if (opt_ge != NULL && sscanf(opt_ge, "%lf,%lf,%lf", &cfg.ge_enter, &cfg.ge_leave,
				     &cfg.ge_loss) != 3) {
		fprintf(stderr, "abisa_sim: --ge enter,leave,loss\n");
		return 2;
	}
	if (opt_stall != NULL) {
		cfg.stall_hz = atof(opt_stall);
	}
	if (opt_stall_ms != NULL &&
	    sscanf(opt_stall_ms, "%u,%u", &cfg.stall_lo_ms, &cfg.stall_hi_ms) != 2) {
		fprintf(stderr, "abisa_sim: --stall-ms lo,hi\n");
		return 2;
	}
	if (opt_drop != NULL) {
		cfg.ctl_drop_hz = atof(opt_drop);
	}
	if (opt_ppm != NULL) {
		cfg.rx_ppm = atoi(opt_ppm);
	}
	if (log_dir != NULL) {
		mkdir(log_dir, 0755);
	}

	struct sim_score *sc = score_new();
	struct sim *s = sc != NULL ? sim_new(&cfg, sc) : NULL;
	struct scn c = {.kind = kind};

	if (s == NULL) {
		score_free(sc);
		return 2;
	}
	sim_run(s, step, &c);

	struct score_req req = {0};
	bool varied = cfg.signal == ABISA_SIGNAL_VARIED;

	switch (kind) {
	case SCN_CLEAN:
		/* A2 is a target for real (varied) audio; repetitive audio keeps several
		 * alignments, and a hash is OK only if it is under all of them. */
		req.a1 = req.a3 = req.a6 = true;
		req.a2 = varied;
		break;
	case SCN_SOAK:
		req.a1 = req.a5 = req.a6 = true;
		break;
	case SCN_FAULTS:
		req.a1 = req.a4 = req.a6 = req.a9 = true;
		req.content_faults = varied;
		break;
	case SCN_BENIGN:
		req.a1 = req.a5 = req.a6 = true;
		break;
	case SCN_JOIN:
		req.a1 = req.a3 = true;
		break;
	case SCN_LOSSY:
		req.a1 = true;
		break;
	}
	req.a6 = req.a6 && cfg.gate;
	bool ok = score_report(sc, &cfg, sim_stats(s), &req, scn_names[kind], stdout);

	if (kind == SCN_FAULTS || kind == SCN_BENIGN || kind == SCN_LOSSY) {
		printf("  scenario: faults armed=%u busy=%u\n", c.n_faults, c.busy_skips);
	} else if (kind == SCN_SOAK) {
		printf("  scenario: actions=%u\n", c.n_actions);
	}
	sim_free(s);
	score_free(sc);
	return ok ? 0 : 1;
}
