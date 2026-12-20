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
 *   credit  version 2 only: the coverage credit and its deauthentication, a
 *           scripted run with its own checks (C1..)
 *   ber     version 2 only: a bit error rate on the PA and BIS PDUs; reports
 *           how many payloads arrive and how the coverage credit fares, to
 *           compare PA intervals (--pa-ms 100 against 50)
 */
#include <inttypes.h>
#include <stdarg.h>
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
	SCN_CREDIT,
	SCN_BER,
};

static const char *const scn_names[] = {"clean", "soak", "faults", "benign",
					"join",  "lossy", "credit", "ber"};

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
	/* credit: the phase under way */
	int64_t ph_t0;        /* when it started, 0 before */
	int64_t ph_t_deauth;  /* its first deauthentication, -1 if none */
	int64_t ph_t_reauth;  /* the first re-authentication after that, -1 if none */
	uint32_t ph_deauths0, ph_reauths0, ph_credit0;
	uint8_t ph_cr_min;    /* lowest credit seen in it */
	bool ph_acted;        /* its second action was taken */
	int ph_blackouts;     /* duty phases: blackouts started */
};

/* The credit scenario's own checks (C1..), printed with the report. */
struct check {
	const char *name;
	bool pass;
	char detail[120];
};

static struct check checks[16];
static unsigned int n_checks;

static void check(const char *name, bool pass, const char *fmt, ...)
{
	va_list ap;

	if (n_checks >= sizeof(checks) / sizeof(checks[0])) {
		return;
	}
	checks[n_checks].name = name;
	checks[n_checks].pass = pass;
	va_start(ap, fmt);
	vsnprintf(checks[n_checks].detail, sizeof(checks[n_checks].detail), fmt, ap);
	va_end(ap);
	n_checks++;
}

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
	"version 3 3", "suspend 0.3", "suspend 1", "suspend 2", "slip late 1",
	"slip late 2", "slip early 1", "slip early 2", "slip pair late 300", "slip pair early 600",
	"slip pair late 1000",
};

/*
 * Version 2 (N = 2: windows 0 and 1): frames hashed but never sent are audio
 * taken out, so early slips are tamper faults; and the reserved octet can be
 * malformed.
 */
static const char *const tamper_faults_v2[] = {
	"alter 1", "alter 1 0", "alter 1 1", "alter 2", "alter45 1",
	"extra 1", "extra 2", "extra 3", "extra 5 mid", "extra 10",
	"skip 3", "skip 5", "skip 12", "skippay 1", "skippay 2",
	"freeze 1.5", "freeze 3", "replay", "replay 3", "badsig",
	"bcid", "malformed len+1", "malformed len-1", "malformed b0", "malformed n0",
	"malformed bn", "malformed trunc", "malformed rsv", "slip early 1", "slip early 2",
	"slip pair early 600",
};

static const char *const benign_faults_v2[] = {
	"version 3 3", "suspend 0.3", "suspend 1", "suspend 2", "slip late 1",
	"slip late 2", "slip pair late 300", "slip pair late 1000",
};

#define N_TAMPER (sizeof(tamper_faults) / sizeof(tamper_faults[0]))
#define N_BENIGN (sizeof(benign_faults) / sizeof(benign_faults[0]))
#define N_TAMPER_V2 (sizeof(tamper_faults_v2) / sizeof(tamper_faults_v2[0]))
#define N_BENIGN_V2 (sizeof(benign_faults_v2) / sizeof(benign_faults_v2[0]))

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
			sim_fault(s, "version 3 3");
		}
		c->until = now + 1000 * MS;
	} else {
		c->until = now; /* a quiet stretch */
	}
}

/* ---- the credit scenario ---- */

enum credit_phase {
	CP_SETTLE = 0,
	CP_BLACKOUT_SHORT, /* 0.4 s without frames and PA: the credit dips, no deauthentication */
	CP_BLACKOUT_LONG,  /* 2.5 s: the credit runs out, then comes back */
	CP_PA_OUT,         /* 2.5 s without PA reports while the frames play on */
	CP_HASH_OFF,       /* 3 s of placeholder: frames without hashes */
	CP_SUSPEND_EMPTY,  /* a 3 s pause received as empty events: costs nothing */
	CP_SUSPEND_LOST,   /* the same pause received as lost events (SoftDevice Controller) */
	CP_DUTY_LIGHT,     /* 0.1 s out of every 0.6 s lost: more verified than not */
	CP_DUTY_HEAVY,     /* 0.25 s out of every 0.4 s lost: more unverified than verified */
	CP_DONE,
};

static double sec(int64_t us)
{
	return (double)us / 1e6;
}

static void credit_next(struct sim *s, struct scn *c)
{
	const struct sim_stats *st = sim_stats(s);

	c->state++;
	c->ph_t0 = sim_now(s);
	c->ph_t_deauth = -1;
	c->ph_t_reauth = -1;
	c->ph_deauths0 = st->gate_deauths;
	c->ph_reauths0 = st->gate_reauths;
	c->ph_credit0 = st->credit_deauths;
	c->ph_cr_min = sim_rx_credit(s);
	c->ph_acted = false;
	c->ph_blackouts = 0;
}

/*
 * An outage that ends `len` after the phase's start ran the credit out: the
 * gate deauthenticated for that reason between lo and hi after the start,
 * and re-authenticated within 1.5 s of the outage's end. The credit is 1 s
 * of audio: it runs out about 1 s after the outage begins plus the 0.5 s to
 * 0.6 s a frame waits for its hash, less up to 0.4 s for the windows before
 * the outage whose payload was lost in it.
 */
static void credit_check_out(struct sim *s, struct scn *c, const char *name, int64_t len,
			     int64_t lo, int64_t hi)
{
	const struct sim_stats *st = sim_stats(s);
	const int64_t d = c->ph_t_deauth - c->ph_t0;
	const int64_t r = c->ph_t_reauth - (c->ph_t0 + len);
	const bool by_credit = st->credit_deauths > c->ph_credit0;

	check(name,
	      c->ph_t_deauth >= 0 && by_credit && d >= lo && d <= hi && c->ph_t_reauth >= 0 &&
		      r <= 1500 * MS && sim_gate_authenticated(s) && sim_rx_credit(s) >= 3,
	      "deauth %s at +%.2f s (want %.1f..%.1f), reauth %.2f s after its end, credit %u",
	      c->ph_t_deauth < 0 ? "never" : (by_credit ? "by credit" : "not by credit"), sec(d),
	      sec(lo), sec(hi), sec(r), (unsigned int)sim_rx_credit(s));
}

/* The phase caused no deauthentication; the credit stayed at min or above and is full again. */
static void credit_check_kept(struct sim *s, struct scn *c, const char *name, uint8_t min,
			      uint8_t max)
{
	check(name,
	      c->ph_t_deauth < 0 && c->ph_cr_min >= min && c->ph_cr_min <= max &&
		      sim_gate_authenticated(s) && sim_rx_credit(s) == ABISA_V2_CREDIT_MAX,
	      "deauth %s, lowest credit %u (want %u..%u), credit now %u",
	      c->ph_t_deauth < 0 ? "none" : "yes", (unsigned int)c->ph_cr_min, (unsigned int)min,
	      (unsigned int)max, (unsigned int)sim_rx_credit(s));
}

static void credit_step(struct sim *s, struct scn *c)
{
	const struct sim_stats *st = sim_stats(s);
	const int64_t now = sim_now(s);
	const uint8_t cr = sim_rx_credit(s);

	if (c->ph_t0 == 0) {
		c->state = CP_SETTLE - 1;
		credit_next(s, c);
	}
	const int64_t t = now - c->ph_t0;

	/* What the phase sees: polled every 10ms. */
	if (st->gate_deauths > c->ph_deauths0 && c->ph_t_deauth < 0) {
		c->ph_t_deauth = now;
	}
	if (c->ph_t_deauth >= 0 && st->gate_reauths > c->ph_reauths0 && c->ph_t_reauth < 0) {
		c->ph_t_reauth = now;
	}
	if (cr < c->ph_cr_min) {
		c->ph_cr_min = cr;
	}
	sim_at(s, now + 10 * MS);
	switch (c->state) {
	case CP_SETTLE:
		if (t >= 3500 * MS) {
			check("C1 steady: credit full, authenticated",
			      cr == ABISA_V2_CREDIT_MAX && sim_gate_authenticated(s) &&
				      st->gate_deauths == 0,
			      "credit %u, deauths %u", (unsigned int)cr, st->gate_deauths);
			credit_next(s, c);
			sim_blackout(s, 400);
		}
		break;
	case CP_BLACKOUT_SHORT:
		if (t >= 2500 * MS) {
			credit_check_kept(s, c, "C2 0.4 s blackout: the credit dips, no deauth", 2,
					  7);
			credit_next(s, c);
			sim_blackout(s, 2500);
		}
		break;
	case CP_BLACKOUT_LONG:
		if (t >= 4500 * MS) {
			credit_check_out(s, c, "C3 2.5 s blackout: deauth by credit, then reauth",
					 2500 * MS, 1000 * MS, 1900 * MS);
			credit_next(s, c);
			sim_pa_blackout(s, 2500);
		}
		break;
	case CP_PA_OUT:
		if (t >= 4500 * MS) {
			credit_check_out(s, c, "C4 2.5 s without PA: deauth by credit, then reauth",
					 2500 * MS, 1000 * MS, 1900 * MS);
			credit_next(s, c);
			sim_hash(s, false);
		}
		break;
	case CP_HASH_OFF:
		if (!c->ph_acted && t >= 3000 * MS) {
			c->ph_acted = true;
			sim_hash(s, true);
		}
		if (t >= 5000 * MS) {
			credit_check_out(s, c, "C5 3 s hashing off: deauth by credit, then reauth",
					 3000 * MS, 1000 * MS, 1900 * MS);
			credit_next(s, c);
			sim_fault(s, "suspend 3");
		}
		break;
	case CP_SUSPEND_EMPTY:
		if (t >= 6000 * MS) {
			credit_check_kept(s, c, "C6 3 s pause as empty events: costs no credit", 7,
					  10);
			credit_next(s, c);
			sim_null_lost(s, true);
			sim_fault(s, "suspend 3");
		}
		break;
	case CP_SUSPEND_LOST:
		if (t >= 6000 * MS) {
			/* The pause starts up to 0.3 s after the command (payload position). */
			credit_check_out(s, c, "C7 3 s pause as lost events: deauth by credit",
					 3600 * MS, 1000 * MS, 2200 * MS);
			sim_null_lost(s, false);
			credit_next(s, c);
		}
		break;
	case CP_DUTY_LIGHT:
		if (c->ph_blackouts < 10 && t >= (int64_t)c->ph_blackouts * 600 * MS) {
			c->ph_blackouts++;
			sim_blackout(s, 100);
		}
		if (t >= 7500 * MS) {
			credit_check_kept(s, c, "C8 0.1 s of every 0.6 s lost: no deauth", 5, 9);
			credit_next(s, c);
		}
		break;
	case CP_DUTY_HEAVY:
		if (c->ph_blackouts < 15 && t >= (int64_t)c->ph_blackouts * 400 * MS) {
			c->ph_blackouts++;
			sim_blackout(s, 250);
		}
		if (t >= 8000 * MS) {
			credit_check_out(s, c, "C9 0.25 s of every 0.4 s lost: deauth by credit",
					 6000 * MS, 1000 * MS, 4500 * MS);
			credit_next(s, c);
		}
		break;
	default:
		break;
	}
}

static void step(struct sim *s, void *ctx)
{
	struct scn *c = ctx;
	int64_t now = sim_now(s);
	const bool v2 = sim_cfg(s)->proto == ABISA_VERSION_2;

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
		if (v2) {
			fault_cycle(s, c, tamper_faults_v2, N_TAMPER_V2, 2500 * MS, 3500 * MS);
		} else {
			fault_cycle(s, c, tamper_faults, N_TAMPER, 2500 * MS, 3500 * MS);
		}
		break;
	case SCN_BENIGN:
		if (c->n_faults == 0 && c->state == 0 && c->settle_until == 0) {
			c->settle_until = now + 3 * SEC;
		}
		if (v2) {
			fault_cycle(s, c, benign_faults_v2, N_BENIGN_V2, 2500 * MS, 3500 * MS);
		} else {
			fault_cycle(s, c, benign_faults, N_BENIGN, 2500 * MS, 3500 * MS);
		}
		break;
	case SCN_CREDIT:
		credit_step(s, c);
		break;
	case SCN_BER:
		break; /* the channel does the work */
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
	       "  --scenario clean|soak|faults|benign|join|lossy|credit|ber   (default clean)\n"
	       "  --proto 1|2        payload version: 1 (AES-CMAC, 5-frame windows, N = 4) or\n"
	       "                     2 (salted SHA-256, 10-frame windows, N = 2; the default)\n"
	       "  --accept 1|2|both  payload versions the assistant takes (default both)\n"
	       "  --signal varied|tone|silence|pattern             (default varied)\n"
	       "  --tone <hz>        tone frequency for tone and pattern\n"
	       "  --profile nrf|pa110  PA interval 100ms or 110ms (default nrf)\n"
	       "  --pa-ms <ms>       PA interval, e.g. 50 (4 copies of a 200ms payload), 100 (2)\n"
	       "  --ber <p>          bit error rate on PA and BIS PDUs (an errored PDU is lost)\n"
	       "  --bis-tx <n>       times each BIS PDU is sent (default 3)\n"
	       "  --null-lost        events without a frame arrive as lost, not as empty SDUs\n"
	       "                     (as from the SoftDevice Controller)\n"
	       "  --credit-deauths <lo,hi>  ber: the credit deauthentications it must count\n"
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
	       "  -v, -vv            print alerts and scenario actions (-vv: also every log\n"
	       "                     line and the reference credit, in simulator time)\n");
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
	const char *opt_pa_ms = NULL, *opt_ber = NULL, *opt_bis_tx = NULL, *opt_cd = NULL;
	uint64_t seed = 1;
	bool gate = true;
	bool sdc = false;
	bool null_lost = false;
	int verbose = 0;
	int proto = ABISA_VERSION_2;
	uint8_t accept = 0;
	unsigned int cd_lo = 0, cd_hi = UINT32_MAX;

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
		} else if (strcmp(a, "--null-lost") == 0) {
			null_lost = true;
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
		} else if (strcmp(a, "--proto") == 0) {
			proto = atoi(v);
			if (proto != ABISA_VERSION_1 && proto != ABISA_VERSION_2) {
				fprintf(stderr, "abisa_sim: --proto 1|2\n");
				return 2;
			}
		} else if (strcmp(a, "--accept") == 0) {
			if (strcmp(v, "1") == 0) {
				accept = ABISA_ACCEPT_V1;
			} else if (strcmp(v, "2") == 0) {
				accept = ABISA_ACCEPT_V2;
			} else if (strcmp(v, "both") == 0) {
				accept = 0;
			} else {
				fprintf(stderr, "abisa_sim: --accept 1|2|both\n");
				return 2;
			}
		} else if (strcmp(a, "--pa-ms") == 0) {
			opt_pa_ms = v;
		} else if (strcmp(a, "--ber") == 0) {
			opt_ber = v;
		} else if (strcmp(a, "--bis-tx") == 0) {
			opt_bis_tx = v;
		} else if (strcmp(a, "--credit-deauths") == 0) {
			opt_cd = v;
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
	cfg.proto = (uint8_t)proto;
	cfg.rx_versions = accept;
	cfg.null_lost = null_lost;
	if ((kind == SCN_CREDIT || kind == SCN_BER) && proto != ABISA_VERSION_2) {
		fprintf(stderr, "abisa_sim: the %s scenario needs --proto 2\n", scn_names[kind]);
		return 2;
	}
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
	case SCN_CREDIT:
		/* A scripted run: no chance events, so that every check is exact. */
		cfg.sdu_loss = 0;
		cfg.pa_loss = 0;
		cfg.stall_hz = 0;
		break;
	case SCN_BER:
		/* Losses come from the bit error rate alone. */
		cfg.sdu_loss = 0;
		cfg.pa_loss = 0;
		cfg.ber = 5e-4;
		break;
	default:
		break;
	}
	if (opt_pa_ms != NULL) {
		cfg.pa_interval_us = (uint32_t)(atof(opt_pa_ms) * 1000.0);
		if (cfg.pa_interval_us < 10000 || cfg.pa_interval_us > 1000000) {
			fprintf(stderr, "abisa_sim: --pa-ms 10..1000\n");
			return 2;
		}
	}
	if (opt_ber != NULL) {
		cfg.ber = atof(opt_ber);
	}
	if (opt_bis_tx != NULL) {
		cfg.bis_tx = (uint8_t)atoi(opt_bis_tx);
	}
	if (opt_cd != NULL && sscanf(opt_cd, "%u,%u", &cd_lo, &cd_hi) != 2) {
		fprintf(stderr, "abisa_sim: --credit-deauths lo,hi\n");
		return 2;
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

	struct sim_score *sc = score_new(cfg.proto);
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
	case SCN_CREDIT:
	case SCN_BER:
		/*
		 * Outages and losses, however long, are never a tamper alert, and
		 * the gate closes for them exactly when the reference credit says so.
		 */
		req.a1 = req.a6 = true;
		break;
	}
	req.a6 = req.a6 && cfg.gate;
	bool ok = score_report(sc, &cfg, sim_stats(s), &req, scn_names[kind], stdout);

	if (kind == SCN_FAULTS || kind == SCN_BENIGN || kind == SCN_LOSSY) {
		printf("  scenario: faults armed=%u busy=%u\n", c.n_faults, c.busy_skips);
	} else if (kind == SCN_SOAK) {
		printf("  scenario: actions=%u\n", c.n_actions);
	}
	if (cfg.proto == ABISA_VERSION_2) {
		const struct abisa_counts *n = sim_rx_counts(s);

		printf("  credit: windows_verified=%u frames_unverified=%u lowest=%u ran_out=%u "
		       "deauths_by_credit=%u\n",
		       n->windows_ok, n->frames_unverified, (unsigned int)n->credit_min,
		       n->credit_out, sim_stats(s)->credit_deauths);
		const struct oracle_stats *r = sim_ref_stats(s);

		if (r != NULL) {
			printf("  credit reference: windows_verified=%u frames_unverified=%u "
			       "lowest=%u ran_out=%u\n",
			       r->frames_verified / ABISA_V2_FRAMES_PER_WINDOW,
			       r->frames_unverified, (unsigned int)r->lowest, r->ran_out);
		}
	}
	if (kind == SCN_CREDIT) {
		bool all = n_checks == 9;

		for (unsigned int i = 0; i < n_checks; i++) {
			printf("  %s: %s %s\n", checks[i].name, checks[i].detail,
			       checks[i].pass ? "PASS" : "FAIL");
			all = all && checks[i].pass;
		}
		if (n_checks != 9) {
			printf("  only %u of 9 checks ran: needs --minutes 1 or more\n", n_checks);
		}
		printf("CREDIT %s\n", all ? "PASS" : "FAIL");
		ok = ok && all;
	} else if (kind == SCN_BER) {
		/*
		 * A payload is on air for (payload period / PA interval) PA events and
		 * arrives unless every one of them takes a bit error.
		 */
		const struct abisa_tx_status *tst = NULL;
		struct abisa_tx_status tx_st;
		uint32_t written, received;
		const uint32_t cd = sim_stats(s)->credit_deauths;
		const bool cd_ok = cd >= cd_lo && cd <= cd_hi;

		sim_tx_status(s, &tx_st);
		tst = &tx_st;
		score_payloads_rx(sc, &written, &received);
		printf("  ber=%g pa_ms=%.2f payload_ms=%u: payloads written=%u received=%u "
		       "(%.2f%% lost)\n",
		       cfg.ber, (double)cfg.pa_interval_us / 1000.0, tst->frames_per_payload * 10u,
		       written, received,
		       written > 0 ? 100.0 * (double)(written - received) / (double)written : 0.0);
		if (opt_cd != NULL) {
			printf("  credit deauths: %u (want %u..%u) %s\n", cd, cd_lo, cd_hi,
			       cd_ok ? "PASS" : "FAIL");
			ok = ok && cd_ok;
		}
		printf("BER %s\n", ok ? "PASS" : "FAIL");
	}
	sim_free(s);
	score_free(sc);
	return ok ? 0 : 1;
}
