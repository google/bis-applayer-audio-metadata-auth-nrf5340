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
 * Scoring for abisa_sim: ground truth from the broadcaster's own log lines
 * (T PAY, T FLT; see docs/log_format.md) and the scenario, compared with the
 * receiver's events.
 */
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "sim.h"

#define NONE_C INT64_MIN
#define ALERT_WINDOW_BEFORE_US 100000
#define ALERT_WINDOW_AFTER_US 2000000
#define A3_LIMIT_US 2000000
#define A5_LIMIT_US 1000000
#define A9_LIMIT_US 600000
#define A9_FROZEN_LIMIT_US 1000000
#define TAIL_US 1500000
/*
 * The version 2 coverage credit against its reference (sim_oracle.c). Both
 * account for a frame the same time after it arrived, so they move together;
 * the slack is for the verifier judging a payload a little later than the
 * reference knows it.
 */
#define CREDIT_REF_BEFORE_US 1000000
#define CREDIT_REF_AFTER_US 300000
#define CREDIT_REF_LOW 1    /* the credit may run out when the reference is this low */
#define CREDIT_GATE_US 1000000

struct pay {
	bool written;
	bool rx;            /* a received PA report carried it */
	bool pa_fault;      /* a PA fault changed a write of it (flt=) */
	uint8_t nh;
	int64_t t_write;
	bool result;
	uint8_t ok;
	uint8_t tamper;
	uint8_t cant;
	int64_t t_result;
};

struct alert {
	int64_t t;
	int kind;
	int64_t c;
	int fault;          /* attributed instance, -1 none */
};

struct arrival {
	int64_t t;
	int64_t c;
};

struct fault {
	char words[64];
	char kind[16];
	bool pseudo;           /* not armed: a controller drop the world reported */
	int64_t t_arm;
	int64_t t_apply;
	int64_t t_last_apply;
	int64_t t_end;
	int64_t c0, c1;
	int expect1, expect2;  /* enum abisa_alert, NONE for benign faults */
	bool content;          /* frame fault: detection depends on the audio */
	char exp_tok[64];
	/* results */
	int n_right, n_other;
	int first_kind;
	int64_t t_first;
	int64_t latency;
	bool deauth;
};

struct join {
	int64_t t;
	bool lag_on;
	int64_t t_ok;
	int64_t t_leave;
};

struct mark {
	int kind;
	int64_t t;
	int64_t t_ok;
	bool censored;
};

struct gate_ev {
	int64_t t;
	bool deauth;
	bool credit;        /* deauthenticated because the coverage credit ran out */
};

/* A stretch in which the receiver hears nothing. */
struct blackout {
	int64_t t0, t1;
};

/* A coverage credit (the reference's, or the verifier's) from t on. */
struct cred {
	int64_t t;
	uint8_t v;
};

struct sim_score {
	uint8_t proto;      /* payload version: its counters have 16 or 8 bits */
	/* counters, unwrapped */
	bool have_ref;
	int64_t ref;
	int64_t base;       /* index 0 of pays */
	struct pay *pays;
	size_t n_pays;

	struct alert *alerts;
	size_t n_alerts, cap_alerts;
	struct arrival *arr;
	size_t n_arr, cap_arr;
	struct fault *faults;
	size_t n_faults, cap_faults;
	struct join *joins;
	size_t n_joins, cap_joins;
	struct mark *marks;
	size_t n_marks, cap_marks;
	struct gate_ev *gates;
	size_t n_gates, cap_gates;
	struct blackout *blackouts;
	size_t n_blackouts, cap_blackouts;
	int64_t *lost;      /* when the receiver got a lost event */
	size_t n_lost, cap_lost;
	struct cred *cref;  /* the reference coverage credit */
	size_t n_cref, cap_cref;
	struct cred *cver;  /* the verifier's */
	size_t n_cver, cap_cver;

	uint32_t tx_lines;
	uint32_t tx_pay_lines;
	uint32_t tx_nowr;
	uint32_t tx_slips;
	uint32_t tx_err_lines;
	uint32_t exp_mismatch;
	int64_t t_last_tx;
	uint32_t rx_payloads;
	uint32_t rx_info[ABISA_INFO_COUNT];
	int64_t first_ok_t;
};

#define GROW(arr, n, cap)                                                        \
	do {                                                                     \
		if ((n) == (cap)) {                                              \
			size_t nc = (cap) ? 2 * (cap) : 64;                      \
			void *np = realloc((arr), nc * sizeof(*(arr)));          \
			if (np == NULL) {                                        \
				abort();                                         \
			}                                                        \
			(arr) = np;                                              \
			(cap) = nc;                                              \
		}                                                                \
	} while (0)

struct sim_score *score_new(uint8_t proto)
{
	struct sim_score *sc = calloc(1, sizeof(*sc));

	if (sc != NULL) {
		sc->first_ok_t = -1;
		sc->proto = proto;
	}
	return sc;
}

void score_free(struct sim_score *sc)
{
	if (sc == NULL) {
		return;
	}
	free(sc->pays);
	free(sc->alerts);
	free(sc->arr);
	free(sc->faults);
	free(sc->joins);
	free(sc->marks);
	free(sc->gates);
	free(sc->blackouts);
	free(sc->lost);
	free(sc->cref);
	free(sc->cver);
	free(sc);
}

/* ---- counters ---- */

/* A counter as sent (16 bits in version 1, 8 in version 2), next to the newest one written. */
static int64_t unwrap(struct sim_score *sc, uint16_t c)
{
	if (sc->proto == ABISA_VERSION_2) {
		c &= 0xFFu;
		if (!sc->have_ref) {
			return c;
		}
		return sc->ref + (int8_t)(uint8_t)(c - (uint8_t)sc->ref);
	}
	if (!sc->have_ref) {
		return c;
	}
	return sc->ref + (int16_t)(uint16_t)(c - (uint16_t)sc->ref);
}

static struct pay *pay_at(struct sim_score *sc, int64_t c, bool create)
{
	if (sc->pays == NULL) {
		if (!create) {
			return NULL;
		}
		sc->base = c - 256;
		sc->n_pays = 4096;
		sc->pays = calloc(sc->n_pays, sizeof(*sc->pays));
		if (sc->pays == NULL) {
			abort();
		}
	}
	if (c < sc->base) {
		return NULL;
	}
	size_t i = (size_t)(c - sc->base);

	if (i >= sc->n_pays) {
		if (!create) {
			return NULL;
		}
		size_t n = sc->n_pays;

		while (n <= i) {
			n *= 2;
		}
		struct pay *p = realloc(sc->pays, n * sizeof(*p));

		if (p == NULL) {
			abort();
		}
		memset(p + sc->n_pays, 0, (n - sc->n_pays) * sizeof(*p));
		sc->pays = p;
		sc->n_pays = n;
	}
	return &sc->pays[i];
}

/* ---- parsing the broadcaster's lines ---- */

/* The value of "key=" in a line, copied into out; false if absent. */
static bool field(const char *line, const char *key, char *out, size_t size)
{
	size_t kl = strlen(key);

	for (const char *p = line; (p = strstr(p, key)) != NULL; p++) {
		if ((p == line || p[-1] == ' ') && p[kl] == '=') {
			const char *v = p + kl + 1;
			size_t n = strcspn(v, " ");

			if (n >= size) {
				n = size - 1;
			}
			memcpy(out, v, n);
			out[n] = '\0';
			return true;
		}
	}
	return false;
}

/* "c=12" or "c=12-15" (counters as sent); false for "-" or absent. */
static bool counter_range(struct sim_score *sc, const char *line, int64_t *c0, int64_t *c1)
{
	char v[40];
	char *end;

	if (!field(line, "c", v, sizeof(v)) || v[0] < '0' || v[0] > '9') {
		return false;
	}
	unsigned long a = strtoul(v, &end, 10), b = a;

	if (*end == '-' || *end == '.') {
		while (*end == '-' || *end == '.') {
			end++;
		}
		b = strtoul(end, NULL, 10);
	}
	*c0 = unwrap(sc, (uint16_t)a);
	*c1 = unwrap(sc, (uint16_t)b);
	if (*c1 < *c0) {
		int64_t t = *c0;

		*c0 = *c1;
		*c1 = t;
	}
	return true;
}

/* The fault armed last: the broadcaster's T FLT lines are about it. */
static struct fault *current_fault(struct sim_score *sc)
{
	for (size_t i = sc->n_faults; i-- > 0;) {
		if (!sc->faults[i].pseudo) {
			return &sc->faults[i];
		}
	}
	return NULL;
}

void score_tx_line(struct sim_score *sc, int64_t t, const char *line)
{
	char v[128];

	sc->tx_lines++;
	sc->t_last_tx = t;
	if (strncmp(line, "T PAY ", 6) == 0) {
		if (!field(line, "c", v, sizeof(v))) {
			return;
		}
		uint16_t c16 = (uint16_t)strtoul(v, NULL, 10);
		int64_t c = unwrap(sc, c16);

		if (!sc->have_ref || c > sc->ref) {
			sc->ref = c;
			sc->have_ref = true;
		}
		struct pay *p = pay_at(sc, c, true);

		if (p == NULL) {
			return;
		}
		sc->tx_pay_lines++;
		if (!p->written) {
			p->written = true;
			p->t_write = t;
			p->nh = 0;
			if (field(line, "h", v, sizeof(v)) && strcmp(v, "-") != 0) {
				p->nh = 1;
				for (const char *q = v; *q; q++) {
					if (*q == ',') {
						p->nh++;
					}
				}
			}
		}
		if (field(line, "flt", v, sizeof(v)) && strcmp(v, "replay") != 0) {
			p->pa_fault = true;
		}
	} else if (strncmp(line, "T PAYH ", 7) == 0) {
		char iv[16];

		if (!field(line, "c", v, sizeof(v))) {
			return;
		}
		uint16_t c16 = (uint16_t)strtoul(v, NULL, 10);
		int64_t c = unwrap(sc, c16);
		struct pay *p = pay_at(sc, c, true);

		if (p == NULL || !field(line, "h", v, sizeof(v)) || strcmp(v, "-") == 0) {
			return;
		}
		int cnt = 1;

		for (const char *q = v; *q; q++) {
			if (*q == ',') {
				cnt++;
			}
		}
		if (field(line, "i", iv, sizeof(iv))) {
			int idx = (int)strtoul(iv, NULL, 10);

			if (idx + cnt > p->nh) {
				p->nh = idx + cnt;
			}
		} else {
			p->nh += cnt;
		}
	} else if (strncmp(line, "T FLT ", 6) == 0) {
		struct fault *f = current_fault(sc);
		char ev[16];
		int64_t c0, c1;

		if (f == NULL || !field(line, "ev", ev, sizeof(ev))) {
			return;
		}
		if (strcmp(ev, "apply") == 0) {
			if (f->t_apply < 0) {
				f->t_apply = t;
			}
			f->t_last_apply = t;
			score_disrupt(sc, t);
		} else if (strcmp(ev, "end") == 0) {
			f->t_end = t;
			if (field(line, "kind", v, sizeof(v)) && strcmp(v, "suspend") == 0) {
				score_mark(sc, SIM_MARK_RESUME, t); /* A5: audio resumed */
			}
		}
		if (strcmp(ev, "arm") != 0 && counter_range(sc, line, &c0, &c1)) {
			if (f->c0 == NONE_C || c0 < f->c0) {
				f->c0 = c0;
			}
			if (f->c1 == NONE_C || c1 > f->c1) {
				f->c1 = c1;
			}
		}
		(void)field(line, "exp", f->exp_tok, sizeof(f->exp_tok));
	} else if (strncmp(line, "T NOWR ", 7) == 0) {
		sc->tx_nowr++;
	} else if (strncmp(line, "T SLIP ", 7) == 0) {
		sc->tx_slips++;
	} else if (strncmp(line, "T ERR ", 6) == 0) {
		sc->tx_err_lines++;
	}
}

void score_rx_lost(struct sim_score *sc, int64_t t)
{
	GROW(sc->lost, sc->n_lost, sc->cap_lost);
	sc->lost[sc->n_lost++] = t;
}

void score_blackout(struct sim_score *sc, int64_t t0, int64_t t1)
{
	GROW(sc->blackouts, sc->n_blackouts, sc->cap_blackouts);
	sc->blackouts[sc->n_blackouts].t0 = t0;
	sc->blackouts[sc->n_blackouts].t1 = t1;
	sc->n_blackouts++;
}

/* ---- the coverage credit ---- */

void score_ref_credit(struct sim_score *sc, int64_t t, uint8_t credit)
{
	GROW(sc->cref, sc->n_cref, sc->cap_cref);
	sc->cref[sc->n_cref].t = t;
	sc->cref[sc->n_cref].v = credit;
	sc->n_cref++;
}

static void ver_credit(struct sim_score *sc, int64_t t, uint8_t credit)
{
	if (sc->n_cver > 0 && sc->cver[sc->n_cver - 1].v == credit) {
		return;
	}
	GROW(sc->cver, sc->n_cver, sc->cap_cver);
	sc->cver[sc->n_cver].t = t;
	sc->cver[sc->n_cver].v = credit;
	sc->n_cver++;
}

/*
 * The lowest (or with `high`, the highest) a credit was between t0 and t1; 10 before
 * its first entry.
 */
static int cred_range(const struct cred *c, size_t n, int64_t t0, int64_t t1, bool high)
{
	int v = ABISA_V2_CREDIT_MAX;
	size_t i = 0;

	while (i < n && c[i].t <= t0) {
		v = c[i].v;
		i++;
	}
	for (; i < n && c[i].t <= t1; i++) {
		if (high ? c[i].v > v : c[i].v < v) {
			v = c[i].v;
		}
	}
	return v;
}

/* ---- the receiver ---- */

void score_rx_pa(struct sim_score *sc, int64_t t, int32_t counter)
{
	if (counter < 0 || !sc->have_ref) {
		return;
	}
	GROW(sc->arr, sc->n_arr, sc->cap_arr);
	sc->arr[sc->n_arr].t = t;
	sc->arr[sc->n_arr].c = unwrap(sc, (uint16_t)counter);
	sc->n_arr++;
	struct pay *p = pay_at(sc, sc->arr[sc->n_arr - 1].c, false);

	if (p != NULL) {
		p->rx = true;
	}
}

void score_payloads_rx(const struct sim_score *sc, uint32_t *written, uint32_t *received)
{
	*written = 0;
	*received = 0;
	for (size_t i = 0; i < sc->n_pays; i++) {
		const struct pay *p = &sc->pays[i];
		bool joined = false;

		if (!p->written || p->pa_fault) {
			continue;
		}
		/* Written at least 0.5 s after a join and 0.5 s before its end. */
		for (size_t j = 0; j < sc->n_joins && !joined; j++) {
			joined = p->t_write >= sc->joins[j].t + 500000 &&
				 (sc->joins[j].t_leave < 0 ||
				  p->t_write <= sc->joins[j].t_leave - 500000);
		}
		if (joined && p->t_write <= sc->t_last_tx - 500000) {
			(*written)++;
			*received += p->rx;
		}
	}
}

size_t score_alerts(const struct sim_score *sc)
{
	return sc->n_alerts;
}

void score_rx_event(struct sim_score *sc, int64_t t, const struct abisa_event *ev)
{
	switch (ev->type) {
	case ABISA_EV_PAYLOAD: {
		int64_t c = unwrap(sc, ev->counter);
		struct pay *p = pay_at(sc, c, false);
		int nh = ev->num_bis * ev->hashes_per_bis;
		uint8_t ok = 0, tam = 0, cant = 0;

		sc->rx_payloads++;
		if (ev->version == ABISA_VERSION_2) {
			ver_credit(sc, t, ev->credit);
		}
		for (int i = 0; i < nh && i < (int)ABISA_MAX_HASHES; i++) {
			if (ev->results[i] == ABISA_H_OK) {
				ok++;
			} else if (ev->results[i] == ABISA_H_TAMPER) {
				tam++;
			} else {
				cant++;
			}
		}
		if (p != NULL) {
			if (!p->result || ok > p->ok) {
				p->ok = ok;
				p->cant = cant;
				p->t_result = t;
			}
			if (tam > p->tamper) {
				p->tamper = tam;
			}
			p->result = true;
		}
		if (ok > 0) {
			if (sc->first_ok_t < 0) {
				sc->first_ok_t = t;
			}
			if (sc->n_joins > 0) {
				struct join *j = &sc->joins[sc->n_joins - 1];

				if (j->t_ok < 0 && j->t_leave < 0) {
					j->t_ok = t;
				}
			}
			for (size_t i = 0; i < sc->n_marks; i++) {
				struct mark *m = &sc->marks[i];

				if (m->t_ok < 0 && !m->censored && t >= m->t && p != NULL &&
				    p->written && p->t_write >= m->t) {
					m->t_ok = t;
				}
			}
		}
		break;
	}
	case ABISA_EV_ALERT:
		GROW(sc->alerts, sc->n_alerts, sc->cap_alerts);
		sc->alerts[sc->n_alerts].t = t;
		sc->alerts[sc->n_alerts].kind = ev->alert;
		sc->alerts[sc->n_alerts].c = unwrap(sc, ev->counter);
		sc->alerts[sc->n_alerts].fault = -1;
		sc->n_alerts++;
		break;
	case ABISA_EV_INFO:
		if (ev->info < ABISA_INFO_COUNT) {
			sc->rx_info[ev->info]++;
		}
		if (ev->info == ABISA_INFO_CREDIT) {
			ver_credit(sc, t, (uint8_t)ev->value);
		}
		break;
	}
}

void score_join(struct sim_score *sc, int64_t t, bool lag_on)
{
	GROW(sc->joins, sc->n_joins, sc->cap_joins);
	sc->joins[sc->n_joins].t = t;
	sc->joins[sc->n_joins].lag_on = lag_on;
	sc->joins[sc->n_joins].t_ok = -1;
	sc->joins[sc->n_joins].t_leave = -1;
	sc->n_joins++;
}

void score_leave(struct sim_score *sc, int64_t t)
{
	if (sc->n_joins > 0 && sc->joins[sc->n_joins - 1].t_leave < 0) {
		sc->joins[sc->n_joins - 1].t_leave = t;
	}
}

void score_gate(struct sim_score *sc, int64_t t, bool deauth, bool credit)
{
	GROW(sc->gates, sc->n_gates, sc->cap_gates);
	sc->gates[sc->n_gates].t = t;
	sc->gates[sc->n_gates].deauth = deauth;
	sc->gates[sc->n_gates].credit = credit;
	sc->n_gates++;
}

void score_bud_bis(struct sim_score *sc, int64_t t, uint32_t bis_sync)
{
	(void)sc;
	(void)t;
	(void)bis_sync;
}

/* ---- the scenario ---- */

struct expect {
	const char *kind;
	int a1, a2;
	bool content;
};

static const struct expect expect_tab[] = {
	{"alter", ABISA_ALERT_ALTERED, ABISA_ALERT_NONE, true},
	{"alter45", ABISA_ALERT_ALTERED, ABISA_ALERT_UNPLACEABLE, true},
	{"extra", ABISA_ALERT_EXTRA_FRAMES, ABISA_ALERT_NONE, true},
	{"skip", ABISA_ALERT_MISSING_FRAMES, ABISA_ALERT_NONE, true},
	{"skippay", ABISA_ALERT_MISSING_FRAMES, ABISA_ALERT_NONE, true},
	{"freeze", ABISA_ALERT_FROZEN_PA, ABISA_ALERT_NONE, false},
	{"replay", ABISA_ALERT_REPLAY, ABISA_ALERT_NONE, false},
	{"badsig", ABISA_ALERT_SIGNATURE, ABISA_ALERT_NONE, false},
	{"bcid", ABISA_ALERT_BROADCAST_ID, ABISA_ALERT_NONE, false},
	{"malformed", ABISA_ALERT_MALFORMED, ABISA_ALERT_NONE, false},
};

/*
 * Version 2: frames put in or taken out inside a payload break the window
 * that holds them (altered) before a later window shows the shift; and
 * frames hashed but never sent (early slips, controller drops) are audio
 * taken out, not a benign slip.
 */
static const struct expect expect_tab_v2[] = {
	{"alter", ABISA_ALERT_ALTERED, ABISA_ALERT_NONE, true},
	{"alter45", ABISA_ALERT_ALTERED, ABISA_ALERT_UNPLACEABLE, true},
	{"extra", ABISA_ALERT_EXTRA_FRAMES, ABISA_ALERT_ALTERED, true},
	{"skip", ABISA_ALERT_MISSING_FRAMES, ABISA_ALERT_ALTERED, true},
	{"skippay", ABISA_ALERT_MISSING_FRAMES, ABISA_ALERT_NONE, true},
	{"slip_early", ABISA_ALERT_MISSING_FRAMES, ABISA_ALERT_ALTERED, true},
	{"ctl_drop", ABISA_ALERT_MISSING_FRAMES, ABISA_ALERT_ALTERED, true},
	{"freeze", ABISA_ALERT_FROZEN_PA, ABISA_ALERT_NONE, false},
	{"replay", ABISA_ALERT_REPLAY, ABISA_ALERT_NONE, false},
	{"badsig", ABISA_ALERT_SIGNATURE, ABISA_ALERT_NONE, false},
	{"bcid", ABISA_ALERT_BROADCAST_ID, ABISA_ALERT_NONE, false},
	{"malformed", ABISA_ALERT_MALFORMED, ABISA_ALERT_NONE, false},
};

static struct fault *new_fault(struct sim_score *sc, int64_t t, const char *words,
			       const char *kind)
{
	const struct expect *tab = sc->proto == ABISA_VERSION_2 ? expect_tab_v2 : expect_tab;
	const size_t n_tab = sc->proto == ABISA_VERSION_2
				     ? sizeof(expect_tab_v2) / sizeof(expect_tab_v2[0])
				     : sizeof(expect_tab) / sizeof(expect_tab[0]);

	GROW(sc->faults, sc->n_faults, sc->cap_faults);
	struct fault *f = &sc->faults[sc->n_faults++];

	memset(f, 0, sizeof(*f));
	snprintf(f->words, sizeof(f->words), "%s", words);
	snprintf(f->kind, sizeof(f->kind), "%s", kind);
	f->t_arm = t;
	f->t_apply = -1;
	f->t_last_apply = -1;
	f->t_end = -1;
	f->c0 = NONE_C;
	f->c1 = NONE_C;
	f->expect1 = ABISA_ALERT_NONE;
	f->expect2 = ABISA_ALERT_NONE;
	f->first_kind = ABISA_ALERT_NONE;
	f->t_first = -1;
	f->latency = -1;
	for (size_t i = 0; i < n_tab; i++) {
		if (strcmp(tab[i].kind, f->kind) == 0) {
			f->expect1 = tab[i].a1;
			f->expect2 = tab[i].a2;
			f->content = tab[i].content;
		}
	}
	return f;
}

void score_fault_armed(struct sim_score *sc, int64_t t, const char *words)
{
	char kind[16];
	size_t n = strcspn(words, " ");

	if (n >= sizeof(kind)) {
		n = sizeof(kind) - 1;
	}
	memcpy(kind, words, n);
	kind[n] = '\0';
	/* "slip early ..." and "slip pair early ...": their own kind, apart from late slips. */
	if (strcmp(kind, "slip") == 0) {
		snprintf(kind, sizeof(kind), "%s",
			 strncmp(words, "slip early", 10) == 0 ||
					 strncmp(words, "slip pair early", 15) == 0
				 ? "slip_early"
				 : "slip_late");
	}
	(void)new_fault(sc, t, words, kind);
}

void score_ctl_drop(struct sim_score *sc, int64_t t)
{
	/* To a version 1 receiver a benign early slip; to version 2, audio taken out. */
	if (sc->proto != ABISA_VERSION_2) {
		return;
	}
	struct fault *f = new_fault(sc, t, "(controller drop)", "ctl_drop");

	f->pseudo = true;
	f->t_apply = t;
	f->t_last_apply = t;
	f->t_end = t;
	score_disrupt(sc, t);
}

void score_mark(struct sim_score *sc, enum sim_mark m, int64_t t)
{
	GROW(sc->marks, sc->n_marks, sc->cap_marks);
	sc->marks[sc->n_marks].kind = m;
	sc->marks[sc->n_marks].t = t;
	sc->marks[sc->n_marks].t_ok = -1;
	sc->marks[sc->n_marks].censored = false;
	sc->n_marks++;
}

void score_disrupt(struct sim_score *sc, int64_t t)
{
	for (size_t i = 0; i < sc->n_marks; i++) {
		struct mark *m = &sc->marks[i];

		if (m->t_ok < 0 && !m->censored && m->t <= t) {
			m->censored = true;
		}
	}
}

/* ---- the report ---- */

static const char *pass_str(bool ok)
{
	return ok ? "PASS" : "FAIL";
}

static int cmp_i64(const void *a, const void *b)
{
	int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;

	return (x > y) - (x < y);
}

static void dist(const char *what, int64_t *v, size_t n, FILE *out)
{
	if (n == 0) {
		fprintf(out, "    %s: none\n", what);
		return;
	}
	qsort(v, n, sizeof(*v), cmp_i64);
	fprintf(out, "    %s: n=%zu min=%.3f p50=%.3f p95=%.3f max=%.3f s\n", what, n,
		(double)v[0] / 1e6, (double)v[n / 2] / 1e6, (double)v[(n * 95) / 100] / 1e6,
		(double)v[n - 1] / 1e6);
}

static bool tamper_fault(const struct fault *f)
{
	return f->expect1 != ABISA_ALERT_NONE;
}

/*
 * When a fault stopped acting: its end line, else its last application. A
 * receiver sees what a fault did with the payloads that follow it, up to
 * 0.7 s later. If it hears nothing by then (a blackout), it sees it only
 * when it hears again, so the fault lasts until then.
 */
static int64_t fault_end(const struct sim_score *sc, size_t i)
{
	const struct fault *f = &sc->faults[i];
	const int64_t start = f->t_apply >= 0 ? f->t_apply : f->t_arm;
	int64_t end = f->t_end >= 0 ? f->t_end
				    : (f->t_last_apply >= 0 ? f->t_last_apply : f->t_arm);

	for (size_t k = 0; k < sc->n_blackouts; k++) {
		const struct blackout *b = &sc->blackouts[k];

		if (b->t0 <= end + 700000 && b->t1 >= start - 300000 && b->t1 > end) {
			end = b->t1;
		}
	}
	return end;
}

bool score_report(struct sim_score *sc, const struct sim_cfg *cfg, const struct sim_stats *st,
		  const struct score_req *req, const char *scenario, FILE *out)
{
	bool all = true;
	int64_t t_stop = cfg->duration_us - TAIL_US;

	/* Attribute alerts to tamper fault windows. */
	for (size_t a = 0; a < sc->n_alerts; a++) {
		struct alert *al = &sc->alerts[a];

		for (size_t i = sc->n_faults; i-- > 0;) {
			struct fault *f = &sc->faults[i];
			int64_t start = f->t_apply >= 0 ? f->t_apply : f->t_arm;

			if (!tamper_fault(f) || f->t_apply < 0) {
				continue;
			}
			if (al->t >= start - ALERT_WINDOW_BEFORE_US &&
			    al->t <= fault_end(sc, i) + ALERT_WINDOW_AFTER_US) {
				al->fault = (int)i;
				if (f->t_first < 0) {
					f->t_first = al->t;
					f->first_kind = al->kind;
				}
				if (al->kind == f->expect1 || al->kind == f->expect2) {
					f->n_right++;
				} else {
					f->n_other++;
				}
				break;
			}
		}
	}

	fprintf(out,
		"abisa_sim scenario=%s proto=%u signal=%s profile=%s pa_ms=%.2f seed=%" PRIu64
		" minutes=%.1f\n",
		scenario, (unsigned int)cfg->proto, abisa_signal_mode_name(cfg->signal),
		cfg->profile == SIM_PROFILE_PA110 ? "pa110" : "nrf",
		(double)cfg->pa_interval_us / 1000.0, cfg->seed, (double)cfg->duration_us / 60e6);
	fprintf(out,
		"  tx: iso=%" PRIu64 " null=%" PRIu64 " pa_writes=%" PRIu64 " nowrite=%u "
		"slip_lines=%u stalls=%" PRIu64 " ctl_drops=%" PRIu64 " send_err=%" PRIu64
		" err_lines=%u\n",
		st->iso_events, st->null_events, st->pa_writes, sc->tx_nowr, sc->tx_slips,
		st->stalls, st->ctl_drops, st->send_errors, sc->tx_err_lines);
	fprintf(out,
		"  air: sdu_lost=%" PRIu64 " pa_events=%" PRIu64 " pa_lost=%" PRIu64
		" pa_too_long=%" PRIu64 "\n",
		st->sdu_lost, st->pa_events, st->pa_lost, st->pa_too_long);
	fprintf(out, "  rx: joins=%u payload_events=%u alerts=%zu slips=%u gaps=%u jumps=%u\n",
		st->joins, sc->rx_payloads, sc->n_alerts, sc->rx_info[ABISA_INFO_SLIP],
		sc->rx_info[ABISA_INFO_GAP], sc->rx_info[ABISA_INFO_COUNTER_JUMP]);

	/* A1: no false alarm. */
	{
		size_t false_alerts = 0, false_tamper = 0;

		for (size_t a = 0; a < sc->n_alerts; a++) {
			if (sc->alerts[a].fault < 0) {
				false_alerts++;
				if (false_alerts <= 5) {
					fprintf(out, "    false alert: t=%.3f kind=%s c=%" PRId64 "\n",
						(double)sc->alerts[a].t / 1e6,
						abisa_alert_str(sc->alerts[a].kind), sc->alerts[a].c);
				}
			}
		}
		for (size_t i = 0; i < sc->n_pays; i++) {
			const struct pay *p = &sc->pays[i];
			int64_t c = sc->base + (int64_t)i;
			bool covered = false;

			if (p->tamper == 0) {
				continue;
			}
			for (size_t k = 0; k < sc->n_faults && !covered; k++) {
				const struct fault *f = &sc->faults[k];

				if (!tamper_fault(f) || f->t_apply < 0) {
					continue;
				}
				if ((f->c0 != NONE_C && c >= f->c0 - 1 && c <= f->c1 + 2) ||
				    (p->t_result >= f->t_apply - ALERT_WINDOW_BEFORE_US &&
				     p->t_result <= fault_end(sc, k) + ALERT_WINDOW_AFTER_US)) {
					covered = true;
				}
			}
			if (!covered) {
				false_tamper++;
				if (false_tamper <= 5) {
					fprintf(out, "    false tamper verdict: c=%" PRId64 " t=%.3f\n", c,
						(double)p->t_result / 1e6);
				}
			}
		}
		bool ok = false_alerts == 0 && false_tamper == 0;

		fprintf(out, "  A1 false alarms: alerts=%zu tamper_verdicts=%zu %s\n", false_alerts,
			false_tamper, req->a1 ? pass_str(ok) : "(info)");
		all = all && (!req->a1 || ok);
	}

	/* A2: verified share of every hash broadcast after the first verified one. */
	{
		uint64_t total = 0, okn = 0;
		int64_t c_first = NONE_C;

		for (size_t i = 0; i < sc->n_pays && c_first == NONE_C; i++) {
			if (sc->pays[i].written && sc->pays[i].ok > 0) {
				c_first = sc->base + (int64_t)i;
			}
		}
		for (size_t i = 0; c_first != NONE_C && i < sc->n_pays; i++) {
			const struct pay *p = &sc->pays[i];
			int64_t c = sc->base + (int64_t)i;
			bool affected = p->pa_fault;

			if (!p->written || c <= c_first || p->t_write > t_stop) {
				continue;
			}
			for (size_t k = 0; k < sc->n_faults && !affected; k++) {
				const struct fault *f = &sc->faults[k];

				if (f->t_apply >= 0 && p->t_write >= f->t_arm &&
				    p->t_write <= fault_end(sc, k) + ALERT_WINDOW_AFTER_US) {
					affected = true;
				}
			}
			if (affected) {
				continue;
			}
			total += p->nh;
			okn += p->result ? p->ok : 0;
		}
		/*
		 * One lost frame costs its window: 5 frames in version 1, 10 in
		 * version 2, so the same channel leaves twice the share unverified.
		 */
		const double want = cfg->proto == ABISA_VERSION_2 ? 0.96 : 0.98;
		double r = total > 0 ? (double)okn / (double)total : 0;
		bool ok = total > 0 && r >= want;

		fprintf(out, "  A2 verified after first: %" PRIu64 "/%" PRIu64 " = %.2f%% %s\n", okn,
			total, 100 * r, req->a2 ? pass_str(ok) : "(info)");
		all = all && (!req->a2 || ok);
	}

	/* A3: first verified hash within 2 s of PA sync. */
	{
		int64_t *v = calloc(sc->n_joins + 1, sizeof(*v));
		size_t n = 0, fails = 0, nolag = 0;

		for (size_t i = 0; i < sc->n_joins; i++) {
			const struct join *j = &sc->joins[i];
			int64_t end = j->t_leave >= 0 ? j->t_leave : cfg->duration_us;

			if (!j->lag_on) {
				nolag++;
				continue;
			}
			if (j->t_ok >= 0) {
				v[n++] = j->t_ok - j->t;
				if (j->t_ok - j->t > A3_LIMIT_US) {
					fails++;
				}
			} else if (end - j->t > A3_LIMIT_US) {
				fails++;
				v[n++] = end - j->t;
			}
		}
		bool ok = fails == 0 && n > 0;

		fprintf(out, "  A3 join to first verified: joins=%zu over_2s=%zu (lag off: %zu) %s\n", n,
			fails, nolag, req->a3 ? pass_str(ok) : "(info)");
		dist("join latency", v, n, out);
		free(v);
		all = all && (!req->a3 || ok);
	}

	/* A4 and A9: tamper faults. */
	{
		static const char *kinds[] = {"alter", "alter45", "extra", "skip", "skippay",
					      "slip_early", "ctl_drop", "freeze", "replay",
					      "badsig", "bcid", "malformed"};
		size_t total = 0, missed_req = 0, wrong_req = 0, late = 0, not_applied = 0, unseen = 0;
		size_t unprovable = 0;
		int64_t *lat = calloc(sc->n_faults + 1, sizeof(*lat));
		size_t n_lat = 0;

		for (size_t k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++) {
			size_t n = 0, det = 0, right = 0, napp = 0;
			int64_t worst = -1;

			for (size_t i = 0; i < sc->n_faults; i++) {
				struct fault *f = &sc->faults[i];

				if (strcmp(f->kind, kinds[k]) != 0 || !tamper_fault(f)) {
					continue;
				}
				if (f->t_apply < 0) {
					napp++;
					continue;
				}
				if (f->t_apply > cfg->duration_us - 3 * TAIL_US) {
					continue; /* too close to the end to judge */
				}
				if ((!f->content || f->expect1 == ABISA_ALERT_ALTERED) &&
				    f->expect1 != ABISA_ALERT_FROZEN_PA && f->c0 != NONE_C) {
					/* A faulty PA write that no received PA report carried
					 * (overwritten before a PA event, or the report lost).
					 * The same for altered frames: only the hashes of their
					 * own payloads tell, and without them the frames just
					 * play unverified (in version 2, against the credit). */
					bool seen = false;

					for (size_t a = 0; a < sc->n_arr && !seen; a++) {
						seen = sc->arr[a].t >= f->t_apply &&
						       sc->arr[a].t <= fault_end(sc, i) + 1000000 &&
						       sc->arr[a].c >= f->c0 && sc->arr[a].c <= f->c1;
					}
					if (!seen) {
						unseen++;
						continue;
					}
				}
				if (f->expect1 == ABISA_ALERT_ALTERED && f->t_first < 0) {
					/*
					 * Altered frames next to a lost event (within the
					 * 100ms window, sent up to 110ms after it was queued):
					 * 10 received frames that differ prove an alteration, 9
					 * and a loss don't. They play unverified.
					 */
					bool lossy = false;

					for (size_t a = 0; a < sc->n_lost && !lossy; a++) {
						lossy = sc->lost[a] >= f->t_apply - 100000 &&
							sc->lost[a] <= fault_end(sc, i) + 250000;
					}
					if (lossy) {
						unprovable++;
						continue;
					}
				}
				n++;
				bool required = !f->content || req->content_faults;
				bool detected = f->t_first >= 0;
				bool right_class = detected && (f->first_kind == f->expect1 ||
								f->first_kind == f->expect2);

				det += detected;
				right += right_class;
				if (required && !detected) {
					missed_req++;
					if (missed_req <= 8) {
						fprintf(out,
							"    missed: \"%s\" armed=%.3f applied=%.3f c=%" PRId64
							"..%" PRId64 "\n",
							f->words, (double)f->t_arm / 1e6,
							(double)f->t_apply / 1e6, f->c0, f->c1);
					}
				} else if (required && !right_class) {
					wrong_req++;
					if (wrong_req <= 8) {
						fprintf(out, "    wrong class: \"%s\" first=%s at %.3f\n",
							f->words, abisa_alert_str(f->first_kind),
							(double)f->t_first / 1e6);
					}
				}
				if (right_class) {
					/*
					 * A9: from the arrival of the affected payload. Frame faults:
					 * the first payload at or after the affected counters (skippay's
					 * own payloads are never written). PA faults: the next PA report
					 * after the faulty write. Frozen PA: from the freeze.
					 */
					int64_t ref = f->t_apply;

					if (f->expect1 != ABISA_ALERT_FROZEN_PA) {
						for (size_t a = 0; a < sc->n_arr; a++) {
							const struct arrival *ar = &sc->arr[a];

							if (ar->t < f->t_apply) {
								continue;
							}
							if (!f->content || (f->c0 != NONE_C && ar->c >= f->c0 &&
									    ar->c <= f->c1 + 1)) {
								ref = ar->t;
								break;
							}
						}
					}
					int64_t l = f->t_first - ref;
					int64_t limit = f->expect1 == ABISA_ALERT_FROZEN_PA
								? A9_FROZEN_LIMIT_US
								: A9_LIMIT_US;

					f->latency = l;
					lat[n_lat++] = l;
					if (l > worst) {
						worst = l;
					}
					if (l > limit && required) {
						late++;
						if (late <= 8) {
							fprintf(out,
								"    late alarm: \"%s\" %.3f s after %s\n",
								f->words, (double)l / 1e6,
								f->expect1 == ABISA_ALERT_FROZEN_PA
									? "the freeze"
									: "the payload");
						}
					}
				}
			}
			total += n;
			not_applied += napp;
			if (n > 0 || napp > 0) {
				fprintf(out,
					"    %-9s n=%zu detected=%zu right_class=%zu worst_latency=%.3f s%s\n",
					kinds[k], n, det, right, worst < 0 ? 0.0 : (double)worst / 1e6,
					napp ? " (some never applied)" : "");
			}
		}
		if (total > 0 || req->a4) {
			bool ok = missed_req == 0 && wrong_req == 0 && total > 0;

			fprintf(out,
				"  A4 detection: faults=%zu missed=%zu wrong_class=%zu "
				"(never received: %zu, altered next to a loss: %zu) %s\n",
				total, missed_req, wrong_req, unseen, unprovable,
				req->a4 ? pass_str(ok) : "(info)");
			all = all && (!req->a4 || ok);
			bool ok9 = late == 0;

			fprintf(out, "  A9 alarm latency: late=%zu %s\n", late,
				req->a9 ? pass_str(ok9) : "(info)");
			dist("alarm latency", lat, n_lat, out);
			all = all && (!req->a9 || ok9);
		}
		free(lat);
	}

	/* A5: verifying again within 1 s. */
	{
		static const char *names[] = {"resume", "burst_end", "hash_on"};
		size_t fails = 0, n = 0, cens = 0;
		int64_t *v = calloc(sc->n_marks + 1, sizeof(*v));

		for (size_t i = 0; i < sc->n_marks; i++) {
			const struct mark *m = &sc->marks[i];

			if (m->censored || m->t > t_stop) {
				cens++;
				continue;
			}
			if (m->t_ok < 0 || m->t_ok - m->t > A5_LIMIT_US) {
				fails++;
				if (fails <= 8) {
					fprintf(out, "    slow recovery: %s at %.3f: %s\n",
						names[m->kind], (double)m->t / 1e6,
						m->t_ok < 0 ? "never" : "late");
				}
			}
			if (m->t_ok >= 0) {
				v[n++] = m->t_ok - m->t;
			}
		}
		if (sc->n_marks > 0 || req->a5) {
			bool ok = fails == 0;

			fprintf(out, "  A5 verifying again: events=%zu slow=%zu censored=%zu %s\n",
				n + fails, fails, cens, req->a5 ? pass_str(ok) : "(info)");
			dist("recovery", v, n, out);
			all = all && (!req->a5 || ok);
		}
		free(v);
	}

	/* A6: the gate. */
	if (cfg->gate) {
		size_t false_deauth = 0, missed = 0, n_tamper = 0, reauths = 0;
		size_t credit_deauth = 0, credit_backed = 0;
		bool deauthed = false;
		size_t g = 0;

		for (size_t i = 0; i < sc->n_gates; i++) {
			const struct gate_ev *e = &sc->gates[i];
			bool inside = false;

			if (!e->deauth) {
				reauths++;
				continue;
			}
			credit_deauth += e->credit;
			for (size_t k = 0; k < sc->n_faults && !inside; k++) {
				const struct fault *f = &sc->faults[k];

				if (tamper_fault(f) && f->t_apply >= 0 &&
				    e->t >= f->t_apply - ALERT_WINDOW_BEFORE_US &&
				    e->t <= fault_end(sc, k) + ALERT_WINDOW_AFTER_US) {
					inside = true;
				}
			}
			/*
			 * The coverage credit running out is the right answer when
			 * about 1 s of audio played that nothing could verify (a
			 * blackout, hashing off, payloads lost): the reference, which
			 * knows where every window sits, must be about out as well.
			 */
			if (e->credit && !inside &&
			    cred_range(sc->cref, sc->n_cref, e->t - CREDIT_REF_BEFORE_US,
				       e->t + CREDIT_REF_AFTER_US, false) <= CREDIT_REF_LOW) {
				inside = true;
				credit_backed++;
			}
			if (!inside) {
				false_deauth++;
				if (false_deauth <= 5) {
					fprintf(out,
						"    deauth outside any tamper fault%s: t=%.3f\n",
						e->credit ? " (credit)" : "", (double)e->t / 1e6);
				}
			}
		}
		/* Every detected tamper fault leaves the buds deauthenticated at some point. */
		for (size_t k = 0; k < sc->n_faults; k++) {
			const struct fault *f = &sc->faults[k];
			int64_t end = fault_end(sc, k) + ALERT_WINDOW_AFTER_US;

			if (!tamper_fault(f) || f->t_apply < 0 || f->t_first < 0) {
				continue;
			}
			n_tamper++;
			while (g < sc->n_gates && sc->gates[g].t < f->t_apply - ALERT_WINDOW_BEFORE_US) {
				deauthed = sc->gates[g].deauth;
				g++;
			}
			bool any = deauthed;

			for (size_t i = g; i < sc->n_gates && sc->gates[i].t <= end; i++) {
				any = any || sc->gates[i].deauth;
			}
			if (!any) {
				missed++;
			}
		}
		bool ok = false_deauth == 0 && missed == 0;

		fprintf(out,
			"  A6 gate: deauths=%u reauths=%zu false_deauths=%zu tamper_faults_without_"
			"deauth=%zu/%zu bass_writes=%u %s\n",
			st->gate_deauths, reauths, false_deauth, missed, n_tamper, st->bass_writes,
			req->a6 ? pass_str(ok) : "(info)");
		all = all && (!req->a6 || ok);
		if (cfg->proto == ABISA_VERSION_2 && sc->n_cref > 0) {
			/*
			 * When the reference runs out the gate must close (it may be
			 * closed already, for an alert). In repetitive audio the
			 * verifier may verify a little more than the reference: a
			 * window with a lost frame can match the same frames a slot
			 * off. So this half is required for varied audio only.
			 */
			const bool strict = cfg->signal == ABISA_SIGNAL_VARIED;
			size_t ref_out = 0, left_open = 0;
			int shortfall = 0;
			int64_t t_short = 0;

			for (size_t i = 0; i < sc->n_cref; i++) {
				const int64_t t = sc->cref[i].t;
				bool closed = false, known = false;

				if (sc->cref[i].v != 0) {
					continue;
				}
				ref_out++;
				for (size_t k = 0; k < sc->n_gates; k++) {
					const struct gate_ev *e = &sc->gates[k];

					if (e->t <= t - CREDIT_GATE_US) {
						closed = e->deauth;
						known = true;
					} else if (e->t <= t + CREDIT_GATE_US) {
						closed = closed || e->deauth;
						known = true;
					}
				}
				if (known && !closed && t + CREDIT_GATE_US <= sc->t_last_tx) {
					left_open++;
					if (left_open <= 5) {
						fprintf(out,
							"    reference credit out, gate open: "
							"t=%.3f\n",
							(double)t / 1e6);
					}
				}
			}
			/* How far the verifier's credit fell below all the reference showed. */
			for (size_t i = 0; i < sc->n_cver; i++) {
				const int lo =
					cred_range(sc->cref, sc->n_cref, sc->cver[i].t - 500000,
						   sc->cver[i].t + 500000, false);

				if (lo - (int)sc->cver[i].v > shortfall) {
					shortfall = lo - (int)sc->cver[i].v;
					t_short = sc->cver[i].t;
				}
			}
			/*
			 * And where nothing is tampered with, the verifier finds
			 * (nearly) every window the reference knows to be verifiable.
			 */
			const bool found = st->windows_ok * 100ull >= st->ref_windows * 99ull;

			ok = (!strict || left_open == 0) && (!req->a2 || found);
			fprintf(out,
				"  A10 coverage credit: deauths=%zu backed_by_reference=%zu "
				"reference_ran_out=%zu gate_left_open=%zu windows=%u/%u %s\n",
				credit_deauth, credit_backed, ref_out, left_open, st->windows_ok,
				st->ref_windows,
				req->a6 && (strict || req->a2) ? pass_str(ok) : "(info)");
			if (shortfall > 0) {
				fprintf(out,
					"    worst shortfall against the reference: %d at t=%.3f\n",
					shortfall, (double)t_short / 1e6);
			}
			all = all && (!req->a6 || ok);
		}
	}

	if (sc->exp_mismatch > 0) {
		fprintf(out, "  note: %u fault expectations differ from the engine's\n",
			sc->exp_mismatch);
	}
	fprintf(out, "RESULT %s\n", all ? "PASS" : "FAIL");
	return all;
}
