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
 * Verifier tests on a small deterministic scenario model: a controller-
 * clocked broadcaster (queue of 2 frames, payload written at completion with
 * a minimum spacing, lag stamped at write time), a channel with losses, and
 * the receiver's timing (SDUs every 10ms, PA reports every 100ms). The
 * full simulator (sim/) generalizes this with the broadcaster's own engine.
 */
#include <stdlib.h>

#include "harness.h"
#include "abisa/abisa_builder.h"
#include "abisa/abisa_verifier.h"
#include "abisa_crypto_openssl.h"

/* The ABISA test key pair, for interoperability in test builds. */
static const char seed[] = "BMR hash PA test key, NOT SECRET";
static uint8_t pub[1][ABISA_KEY_LEN];
static struct abisa_openssl ossl;
static struct abisa_crypto crypto;

#define MAXS 16384
#define SDU 40
#define Q 2
#define BID 0x5A5A5Au

enum { AUDIO_VARIED, AUDIO_TONE, AUDIO_PATTERN };
enum { AIR_EMPTY = 0, AIR_FRAME, AIR_EXTRA };
enum { FX_NONE = 0, FX_ALTER, FX_ALTER45, FX_EXTRA, FX_SKIP, FX_SKIPPAY, FX_FREEZE, FX_REPLAY,
       FX_BADSIG, FX_BCID, FX_MALFORMED, FX_VERSION, FX_SUSPEND, FX_LATE, FX_EARLY, FX_HASHOFF };

struct fault {
	int kind;
	int at;     /* slot (generation time) */
	int arg;    /* frames, slots, payloads, window... */
	bool used;  /* write-time faults apply once, at the first write from "at" */
};

struct item {
	int type;
	uint32_t ord;
	uint8_t data[ABISA_MAX_BIS][SDU];
};

struct scen {
	/* configuration */
	uint8_t nb, n;
	int audio;
	bool lag_on;
	int pa_phase;
	int join;        /* slot the receiver starts */
	int end;
	double sdu_loss; /* per SDU */
	double pa_loss;  /* per report */
	int burst_at, burst_len; /* slots of total loss */
	bool empty_as_lost;      /* the controller reports empty events as lost */
	int nosdu_at, nosdu_len; /* slots without SDU deliveries (PA reports continue) */
	int mute_at, mute_len;   /* slots airing empty events for queued, hashed frames */
	int pa_iv_x100;          /* PA interval in hundredths of a slot (0: 10 slots) */
	struct fault faults[64];
	int nfaults;
	unsigned int rng;
	/* results */
	int alerts[ABISA_ALERT_COUNT];
	int first_alert_slot[ABISA_ALERT_COUNT];
	int results[ABISA_H_COUNT];
	int payload_events;
	int64_t first_ok_us;
	int infos[ABISA_INFO_COUNT];
	int ok_after_slot;      /* count OK hashes in payloads finalized after this slot */
	int ok_late, total_late;
	int cur_slot;
	bool verbose;
	uint32_t trellis_runs; /* the verifier's cost over the run */
};

static unsigned int rnd(struct scen *sc)
{
	sc->rng ^= sc->rng << 13;
	sc->rng ^= sc->rng >> 17;
	sc->rng ^= sc->rng << 5;
	return sc->rng;
}

static bool chance(struct scen *sc, double p)
{
	return p > 0 && (rnd(sc) % 1000000u) < (unsigned int)(p * 1000000.0);
}

static void frame_data(const struct scen *sc, uint32_t ord, uint8_t bis, uint8_t *out)
{
	uint32_t x;

	switch (sc->audio) {
	case AUDIO_TONE:
		x = 0x1234567u + bis;
		break;
	case AUDIO_PATTERN:
		x = (ord % 50u) * 2654435761u + bis * 977u + 3u;
		break;
	default:
		x = ord * 2654435761u + bis * 40503u + 1u;
		break;
	}
	for (int i = 0; i < SDU; i++) {
		x ^= x << 13;
		x ^= x >> 17;
		x ^= x << 5;
		out[i] = (uint8_t)x;
	}
}

static void on_event(void *user, const struct abisa_event *ev)
{
	struct scen *sc = user;

	switch (ev->type) {
	case ABISA_EV_ALERT:
		if (sc->alerts[ev->alert]++ == 0) {
			sc->first_alert_slot[ev->alert] = sc->cur_slot;
		}
		if (sc->verbose) {
			printf("  slot %d ALERT %s c=%u w=%u n=%d\n", sc->cur_slot,
			       abisa_alert_str(ev->alert), ev->counter, ev->window, ev->frames);
		}
		break;
	case ABISA_EV_INFO:
		sc->infos[ev->info]++;
		if (sc->verbose) {
			printf("  slot %d INFO %s %d\n", sc->cur_slot, abisa_info_str(ev->info),
			       ev->value);
		}
		break;
	case ABISA_EV_PAYLOAD:
		sc->payload_events++;
		if (sc->verbose) {
			char s[ABISA_MAX_HASHES + 1];
			int nh = ev->num_bis * ev->hashes_per_bis;

			for (int i = 0; i < nh; i++) {
				s[i] = abisa_hash_result_char(ev->results[i]);
			}
			s[nh] = 0;
			printf("  slot %d PAY c=%u %s s0=%lld d=%d\n", sc->cur_slot, ev->counter, s,
			       (long long)(ev->placed ? ev->start_slot : -1), ev->shift);
		}
		for (int i = 0; i < ev->num_bis * ev->hashes_per_bis; i++) {
			sc->results[ev->results[i]]++;
			if (sc->cur_slot >= sc->ok_after_slot) {
				sc->total_late++;
				sc->ok_late += ev->results[i] == ABISA_H_OK;
			}
		}
		break;
	}
}

static const struct fault *fault_at(const struct scen *sc, int kind, int slot)
{
	for (int i = 0; i < sc->nfaults; i++) {
		if (sc->faults[i].kind == kind && sc->faults[i].at == slot) {
			return &sc->faults[i];
		}
	}
	return NULL;
}

static bool take_fault(struct scen *sc, int kind, int slot)
{
	for (int i = 0; i < sc->nfaults; i++) {
		struct fault *f = &sc->faults[i];

		if (f->kind == kind && slot >= f->at && !f->used) {
			f->used = true;
			return true;
		}
	}
	return false;
}

static const struct fault *fault_active(const struct scen *sc, int kind, int slot)
{
	for (int i = 0; i < sc->nfaults; i++) {
		const struct fault *f = &sc->faults[i];

		if (f->kind == kind && slot >= f->at && slot < f->at + f->arg) {
			return f;
		}
	}
	return NULL;
}

static size_t put_base(uint8_t *out)
{
	static const uint8_t base[] = {0x0C, 0x16, 0x51, 0x18, 0x28, 0x00, 0x00, 0x01,
				       0x01, 0x06, 0x00, 0x00, 0x00};
	memcpy(out, base, sizeof(base));
	return sizeof(base);
}

static void run(struct scen *sc)
{
	static struct abisa_verifier v;
	static struct item queue[64];
	static int air_type[MAXS];
	static uint8_t air_data[MAXS][ABISA_MAX_BIS][SDU];
	static int air_slot_of[MAXS]; /* frame ordinal -> air slot, -1 if not aired */
	static int aired_cum[MAXS];
	static uint8_t old_ads[64][ABISA_MAX_AD_SIZE];
	static size_t old_len[64];
	struct abisa_builder b;
	struct abisa_builder_cfg bcfg = {.version = ABISA_VERSION_1,
					 .broadcast_id = BID,
					 .num_bis = sc->nb,
					 .hashes_per_bis = sc->n};
	struct abisa_verifier_cfg vcfg = {.crypto = &crypto, .keys = (const uint8_t(*)[32])pub,
					 .num_keys = 1, .on_event = on_event, .user = sc};
	struct abisa_stream st = {.broadcast_id = BID, .num_bis = sc->nb, .base_bis_count = sc->nb,
				 .sdu_interval_us = 10000, .pa_interval_us = 100000};
	uint8_t pa[300];
	size_t pa_len;
	int qn = 0;
	uint32_t ord = 0;
	int pending_write = -1, last_write = -1000;
	struct abisa_unsigned pend;
	int n_old = 0, skip_left = 0, skippay_left = 0, extra_left = 0, suspend_left = 0;
	int early_left = 0;
	int freeze_until = -1, late_left = 0;
	bool hash_off = false;

	for (int i = 0; i < ABISA_ALERT_COUNT; i++) {
		sc->first_alert_slot[i] = -1;
	}
	memset(air_slot_of, 0xFF, sizeof(air_slot_of));
	abisa_builder_init(&b, &bcfg, &crypto, 1000);
	abisa_verifier_init(&v, &vcfg);
	pa_len = put_base(pa);
	if (sc->end > MAXS - 10) {
		sc->end = MAXS - 10;
	}
	for (int s = 0; s < sc->end; s++) {
		const struct fault *f;

		sc->cur_slot = s;
		/* ---- broadcaster: generate up to Q items ahead ---- */
		if ((f = fault_at(sc, FX_SUSPEND, s)) != NULL) {
			suspend_left = f->arg;
			abisa_builder_drop_partial(&b);
		}
		if ((f = fault_at(sc, FX_HASHOFF, s)) != NULL) {
			hash_off = !hash_off;
			abisa_builder_drop_partial(&b);
			pending_write = -1;
		}
		if ((f = fault_at(sc, FX_EXTRA, s)) != NULL) {
			extra_left = f->arg;
		}
		if ((f = fault_at(sc, FX_SKIP, s)) != NULL) {
			skip_left = f->arg;
		}
		if ((f = fault_at(sc, FX_SKIPPAY, s)) != NULL) {
			skippay_left = f->arg * (int)ABISA_V1_FRAMES_PER_WINDOW * sc->n;
		}
		if ((f = fault_at(sc, FX_EARLY, s)) != NULL) {
			early_left += f->arg; /* the controller drops the next arg hashed frames */
		}
		if ((f = fault_at(sc, FX_FREEZE, s)) != NULL) {
			freeze_until = s + f->arg;
		}
		while (suspend_left == 0 && qn < Q) {
			struct item *it = &queue[qn];
			bool boundary = b.window == 0 && b.frame_in_window == 0;

			if (extra_left > 0 && boundary) {
				it->type = AIR_EXTRA;
				it->ord = 0xFFFFFFu;
				for (uint8_t i = 0; i < sc->nb; i++) {
					frame_data(sc, 900000u + (uint32_t)extra_left, i, it->data[i]);
				}
				extra_left--;
				qn++;
				continue;
			}
			struct abisa_buf bufs[ABISA_MAX_BIS];

			it->type = AIR_FRAME;
			it->ord = ord;
			for (uint8_t i = 0; i < sc->nb; i++) {
				frame_data(sc, ord, i, it->data[i]);
				bufs[i].p = it->data[i];
				bufs[i].len = SDU;
			}
			int done = hash_off ? 0 : abisa_builder_push(&b, ord, bufs);

			ord++;
			if (done == 1) {
				abisa_builder_take(&b, &pend);
				if (skippay_left == 0) {
					pending_write = s + 1;
				}
			}
			/* faults on this frame, after hashing */
			if ((f = fault_at(sc, FX_ALTER, s)) != NULL ||
			    fault_active(sc, FX_ALTER45, s) != NULL) {
				if (f != NULL || (it->ord % 5u) != 0) {
					it->data[0][7] ^= 0x5A;
				}
			}
			if (skippay_left > 0) {
				skippay_left--;
				continue; /* hashed, never sent */
			}
			if (skip_left > 0) {
				skip_left--;
				continue; /* hashed, never sent */
			}
			if (early_left > 0) {
				early_left--;
				continue; /* an early slip: hashed, dropped by the controller */
			}
			qn++;
		}
		/* ---- PA write ---- */
		if (pending_write >= 0 && s >= pending_write && s - last_write >= 10 &&
		    (freeze_until < 0 || s >= freeze_until)) {
			uint8_t ad[ABISA_MAX_AD_SIZE];
			uint16_t lag = 0;
			int as = air_slot_of[pend.newest_frame % MAXS];

			if (as >= 0 && as < s) {
				lag = (uint16_t)(aired_cum[s - 1] - aired_cum[as]);
			}
			size_t len = abisa_builder_finalize(
				&b, &pend, take_fault(sc, FX_BCID, s) ? BID ^ 1u : BID, 5000u + (uint32_t)s / 100u,
				sc->lag_on ? (uint16_t)(ABISA_LAG_PRESENT | lag) : lag & 0x7FFF, ad,
				sizeof(ad));
			if (!sc->lag_on) {
				/* re-sign without the present bit */
				ad[ABISA_OFF_LAG + 1] &= 0x7F;
				abisa_sign_ad(&crypto, ad, len);
			}
			if (take_fault(sc, FX_BADSIG, s)) {
				ad[len - 5] ^= 0x01;
			}
			if (take_fault(sc, FX_MALFORMED, s)) {
				ad[ABISA_OFF_NUM_HASH] = 0;
			}
			if (take_fault(sc, FX_VERSION, s)) {
				ad[ABISA_OFF_VERSION] = 3; /* neither 1 nor 2: unsupported */
			}
			if (n_old > 10 && take_fault(sc, FX_REPLAY, s)) {
				memcpy(ad, old_ads[(n_old - 10) % 64], old_len[(n_old - 10) % 64]);
				len = old_len[(n_old - 10) % 64];
			} else {
				memcpy(old_ads[n_old % 64], ad, len);
				old_len[n_old % 64] = len;
				n_old++;
			}
			pa_len = put_base(pa);
			memcpy(pa + pa_len, ad, len);
			pa_len += len;
			last_write = s;
			pending_write = -1;
		} else if (pending_write >= 0 && freeze_until >= 0 && s < freeze_until) {
			pending_write = -1; /* completed during the freeze: never written */
		}
		if (hash_off) {
			pa_len = put_base(pa);
			pa_len += abisa_wire_placeholder(ABISA_VERSION_1, sc->nb, sc->n,
							 pa + pa_len, sizeof(pa) - pa_len);
		}
		/* ---- air ---- */
		if (late_left == 0 && (f = fault_at(sc, FX_LATE, s)) != NULL) {
			late_left = f->arg;
		}
		if (s >= sc->mute_at && s < sc->mute_at + sc->mute_len && qn > 0) {
			/* the frame was hashed, but its event goes out empty */
			air_type[s] = AIR_EMPTY;
			memmove(queue, queue + 1, (size_t)(qn - 1) * sizeof(queue[0]));
			qn--;
		} else if (suspend_left > 0 && qn == 0) {
			air_type[s] = AIR_EMPTY;
			suspend_left--;
		} else if (late_left > 0) {
			air_type[s] = AIR_EMPTY;
			late_left--;
		} else if (qn == 0) {
			air_type[s] = AIR_EMPTY;
		} else {
			air_type[s] = queue[0].type;
			memcpy(air_data[s], queue[0].data, sizeof(air_data[s]));
			if (queue[0].type == AIR_FRAME) {
				air_slot_of[queue[0].ord % MAXS] = s;
			}
			memmove(queue, queue + 1, (size_t)(qn - 1) * sizeof(queue[0]));
			qn--;
		}
		aired_cum[s] = (s > 0 ? aired_cum[s - 1] : 0) + (air_type[s] != AIR_EMPTY);

		/* ---- receiver ---- */
		if (s == sc->join) {
			abisa_verifier_start(&v, &st, (int64_t)s * 10000);
		}
		if (s >= sc->join) {
			int64_t t = (int64_t)s * 10000;
			bool burst = s >= sc->burst_at && s < sc->burst_at + sc->burst_len;
			bool nosdu = s >= sc->nosdu_at && s < sc->nosdu_at + sc->nosdu_len;
			int piv = sc->pa_iv_x100 != 0 ? sc->pa_iv_x100 : 1000;
			bool pa_event = ((s - sc->pa_phase) * 100) / piv != ((s - 1 - sc->pa_phase) * 100) / piv;

			for (uint8_t i = 0; i < sc->nb && !nosdu; i++) {
				enum abisa_sdu_status ss = air_type[s] == AIR_EMPTY
								  ? (sc->empty_as_lost ? ABISA_SDU_LOST
										       : ABISA_SDU_EMPTY)
								  : ABISA_SDU_VALID;
				if (burst || chance(sc, sc->sdu_loss)) {
					ss = ABISA_SDU_LOST;
				}
				abisa_rx_sdu(&v, i, (uint16_t)s, true, (uint32_t)(s * 10000), ss,
					    air_data[s][i], SDU, t + 3000);
			}
			if (pa_event && !burst && !chance(sc, sc->pa_loss)) {
				abisa_rx_pa(&v, pa, pa_len, t + 6000);
			}
			abisa_rx_tick(&v, t + 9000);
		}
	}
	abisa_verifier_stop(&v, (int64_t)sc->end * 10000);
	sc->first_ok_us = abisa_verifier_counts(&v)->first_ok_us;
	sc->trellis_runs = v.trellis_runs;
}

static void scen_init(struct scen *sc)
{
	memset(sc, 0, sizeof(*sc));
	sc->nb = 1;
	sc->n = 4;
	sc->lag_on = true;
	sc->pa_phase = 3;
	sc->join = 50;
	sc->end = 3000;
	sc->rng = 12345;
	sc->burst_at = -1;
	sc->nosdu_at = -1;
	sc->mute_at = -1;
	sc->ok_after_slot = 400;
}

static int total_alerts(const struct scen *sc)
{
	int n = 0;

	for (int i = 1; i < ABISA_ALERT_COUNT; i++) {
		n += sc->alerts[i];
	}
	return n;
}

static void add_fault(struct scen *sc, int kind, int at, int arg)
{
	if (sc->nfaults >= (int)(sizeof(sc->faults) / sizeof(sc->faults[0]))) {
		return;
	}
	sc->faults[sc->nfaults].kind = kind;
	sc->faults[sc->nfaults].at = at;
	sc->faults[sc->nfaults].arg = arg;
	sc->nfaults++;
}

/* ---- clean streams ---- */

static void test_clean(void)
{
	struct scen sc;

	scen_init(&sc);
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);
	CHECK(sc.total_late > 0);
	CHECK(sc.ok_late * 100 >= sc.total_late * 98);
	CHECK(sc.first_ok_us >= 0);
	CHECK(sc.first_ok_us - (int64_t)sc.join * 10000 <= 2000000);
	CHECK_EQ(sc.infos[ABISA_INFO_LOCKED], 1);
}

static void test_join_phases(void)
{
	for (int j = 0; j < 40; j += 3) {
		struct scen sc;

		scen_init(&sc);
		sc.join = 200 + j;
		sc.end = 900;
		sc.pa_phase = j % 10;
		run(&sc);
		CHECK_EQ(total_alerts(&sc), 0);
		CHECK(sc.first_ok_us >= 0 && sc.first_ok_us - (int64_t)sc.join * 10000 <= 2000000);
	}
}

static void test_no_lag_and_two_bis(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.lag_on = false;
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);
	CHECK(sc.ok_late * 100 >= sc.total_late * 98);

	scen_init(&sc);
	sc.nb = 2;
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);
	CHECK(sc.ok_late * 100 >= sc.total_late * 98);
}

static void test_losses(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.sdu_loss = 0.02;
	sc.pa_loss = 0.2;
	sc.end = 6000;
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);
	CHECK(sc.results[ABISA_H_OK] > 0);

	scen_init(&sc);
	sc.burst_at = 1000;
	sc.burst_len = 200; /* 2 s of nothing */
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);
}

static void test_slips(void)
{
	/* Single late and early slips at every phase of a payload, and pairs. */
	for (int ph = 0; ph < 20; ph++) {
		struct scen sc;

		scen_init(&sc);
		sc.end = 1500;
		add_fault(&sc, FX_LATE, 600 + ph, ph % 2 + 1);
		add_fault(&sc, FX_EARLY, 1000 + ph, (ph / 2) % 2 + 1);
		run(&sc);
		CHECK_EQ(total_alerts(&sc), 0);
		CHECK(sc.ok_late * 100 >= sc.total_late * 95);
	}
	struct scen sc;

	scen_init(&sc);
	add_fault(&sc, FX_EARLY, 700, 1);
	add_fault(&sc, FX_EARLY, 730, 2); /* 2 slips 300ms apart */
	add_fault(&sc, FX_LATE, 1500, 1);
	add_fault(&sc, FX_EARLY, 1520, 1);
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);
}

static void test_slips_with_loss(void)
{
	for (unsigned int sd = 1; sd <= 6; sd++) {
		struct scen sc;

		scen_init(&sc);
		sc.rng = sd * 7919u;
		sc.sdu_loss = 0.02;
		sc.pa_loss = 0.1;
		sc.empty_as_lost = (sd % 2) == 0;
		for (int i = 0; i < 6; i++) {
			add_fault(&sc, (i % 2) ? FX_LATE : FX_EARLY, 500 + 400 * i + (int)sd, 1 + i % 2);
		}
		run(&sc);
		CHECK_EQ(total_alerts(&sc), 0);
	}
}

static void soak_setup(struct scen *scp, unsigned int sd)
{
	struct scen sc;

	scen_init(&sc);
	sc.rng = sd * 104729u;
	sc.end = 16000;
	sc.sdu_loss = 0.01;
	sc.pa_loss = 0.1;
	sc.empty_as_lost = sd > 2;
	sc.audio = sd == 4 ? AUDIO_PATTERN : AUDIO_VARIED;
	sc.burst_at = 9000;
	sc.burst_len = 150;
	for (int at = 600; at < 15000 && sc.nfaults < 56; at += 317) {
		add_fault(&sc, (at / 317) % 2 ? FX_LATE : FX_EARLY, at + (int)sd, 1 + (at / 634) % 2);
	}
	add_fault(&sc, FX_SUSPEND, 5003, 120);
	add_fault(&sc, FX_HASHOFF, 12001, 0);
	add_fault(&sc, FX_HASHOFF, 12301, 0);
	*scp = sc;
}

/* 2.6 minutes per seed with benign events at raised rates: no false alarm. */
static void test_soak_benign(void)
{
	for (unsigned int sd = 1; sd <= 4; sd++) {
		struct scen sc;

		soak_setup(&sc, sd);
		run(&sc);
		CHECK_EQ(total_alerts(&sc), 0);
		CHECK(sc.ok_late * 100 >= sc.total_late * 90);
	}
}

static void test_suspend_and_hash_off(void)
{
	struct scen sc;

	scen_init(&sc);
	add_fault(&sc, FX_SUSPEND, 1000, 200);
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);
	CHECK(sc.ok_late * 100 >= sc.total_late * 90);

	scen_init(&sc);
	sc.empty_as_lost = true;
	add_fault(&sc, FX_SUSPEND, 1000, 200);
	add_fault(&sc, FX_SUSPEND, 2000, 7);
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);

	scen_init(&sc);
	add_fault(&sc, FX_HASHOFF, 1000, 0);
	add_fault(&sc, FX_HASHOFF, 1300, 0);
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);
	CHECK(sc.infos[ABISA_INFO_HASH_OFF] >= 1);
}

static void test_repetitive_audio(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.audio = AUDIO_TONE;
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);

	scen_init(&sc);
	sc.audio = AUDIO_PATTERN;
	add_fault(&sc, FX_EARLY, 1000, 1);
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);
}

/* ---- faults ---- */

static void expect_alert(int kind, int at, int arg, enum abisa_alert a)
{
	struct scen sc;

	scen_init(&sc);
	add_fault(&sc, kind, at, arg);
	run(&sc);
	if (sc.alerts[a] == 0) {
		fprintf(stderr, "fault %d at %d: expected alert %s, got none (total %d)\n", kind, at,
			abisa_alert_str(a), total_alerts(&sc));
	}
	CHECK(sc.alerts[a] > 0);
}

static void test_faults(void)
{
	for (int ph = 0; ph < 20; ph++) {
		expect_alert(FX_ALTER, 1000 + ph, 0, ABISA_ALERT_ALTERED);
	}
	expect_alert(FX_EXTRA, 1000, 1, ABISA_ALERT_EXTRA_FRAMES);
	expect_alert(FX_EXTRA, 1000, 2, ABISA_ALERT_EXTRA_FRAMES);
	for (int ph = 0; ph < 20; ph += 4) {
		expect_alert(FX_SKIP, 1000 + ph, 3, ABISA_ALERT_MISSING_FRAMES);
		expect_alert(FX_SKIP, 1000 + ph, 4, ABISA_ALERT_MISSING_FRAMES);
	}
	expect_alert(FX_ALTER45, 1000, 200, ABISA_ALERT_ALTERED);
	expect_alert(FX_EXTRA, 1000, 3, ABISA_ALERT_EXTRA_FRAMES);
	expect_alert(FX_EXTRA, 1000, 12, ABISA_ALERT_EXTRA_FRAMES);
	expect_alert(FX_SKIP, 1003, 5, ABISA_ALERT_MISSING_FRAMES);
	expect_alert(FX_SKIPPAY, 1000, 2, ABISA_ALERT_MISSING_FRAMES);
	expect_alert(FX_FREEZE, 1000, 300, ABISA_ALERT_FROZEN_PA);
	expect_alert(FX_REPLAY, 1000, 0, ABISA_ALERT_REPLAY);
	expect_alert(FX_BADSIG, 1000, 0, ABISA_ALERT_SIGNATURE);
	expect_alert(FX_BCID, 1000, 0, ABISA_ALERT_BROADCAST_ID);
	expect_alert(FX_MALFORMED, 1000, 0, ABISA_ALERT_MALFORMED);
}

/*
 * Cost: altered content matches nowhere, so the re-acquisitions it causes
 * must not run the trellis at every position they search (on the nRF5340
 * that cost about 0.55 s per payload of alter45, and the SDU queue
 * overflowed).
 */
static void test_alter45_cost(void)
{
	static struct scen clean, alt;

	scen_init(&clean);
	run(&clean);
	scen_init(&alt);
	add_fault(&alt, FX_ALTER45, 1000, 200);
	run(&alt);
	fprintf(stderr, "  trellis runs: clean %u, alter45 %u\n", (unsigned int)clean.trellis_runs,
		(unsigned int)alt.trellis_runs);
	CHECK(alt.alerts[ABISA_ALERT_ALTERED] > 0);
	CHECK(alt.trellis_runs <= clean.trellis_runs + 200u);
}

/*
 * SDU deliveries stop while PA reports keep coming: the receiver's SDU queue
 * overflowed (a slow verifier call), or the ISO data path stalled. Payloads
 * whose frames never came in can't be verified; they mustn't read as
 * unplaceable. Seen with a reference broadcaster that also stopped airing
 * hashed frames just before (the mute), PA every 101.25ms, payloads lost.
 */
static void test_sdu_starvation(void)
{
	static struct scen sc;

	scen_init(&sc);
	sc.end = 2400;
	sc.nosdu_at = 1000;
	sc.nosdu_len = 800;
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);
	CHECK(sc.results[ABISA_H_NOFRAMES] > 40);
	CHECK(sc.results[ABISA_H_TAMPER] == 0);

	scen_init(&sc);
	sc.end = 2300;
	sc.mute_at = 700;
	sc.mute_len = 300;
	sc.nosdu_at = 1000;
	sc.nosdu_len = 300;
	sc.pa_iv_x100 = 1012;
	sc.pa_loss = 0.13;
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);
	CHECK(sc.results[ABISA_H_OK] > 250);
}

static void test_version_is_not_tamper(void)
{
	struct scen sc;

	scen_init(&sc);
	for (int i = 0; i < 5; i++) {
		add_fault(&sc, FX_VERSION, 1000 + 20 * i, 0);
	}
	run(&sc);
	CHECK_EQ(total_alerts(&sc), 0);
}

/* ---- altered_unplaced() with N > 8 windows ---- */

struct n10_cap {
	bool saw_c2;
	bool c2_placed;
	uint8_t c2_res[ABISA_MAX_HASHES];
	int altered_alerts;
	int altered_frames;
};

static void on_n10_ev(void *user, const struct abisa_event *ev)
{
	struct n10_cap *cap = user;

	if (ev->type == ABISA_EV_PAYLOAD && ev->counter == 2u) {
		cap->saw_c2 = true;
		cap->c2_placed = ev->placed;
		memcpy(cap->c2_res, ev->results, sizeof(cap->c2_res));
	} else if (ev->type == ABISA_EV_ALERT && ev->alert == ABISA_ALERT_ALTERED) {
		cap->altered_alerts++;
		cap->altered_frames = ev->frames;
	}
}

static void test_altered_unplaced_n_gt_8(void)
{
	static struct abisa_verifier v;
	struct abisa_builder b;
	struct abisa_builder_cfg bcfg = {.version = ABISA_VERSION_1,
					 .broadcast_id = BID,
					 .num_bis = 1,
					 .hashes_per_bis = 10};
	struct n10_cap cap = {0};
	struct abisa_verifier_cfg vcfg = {
		.crypto = &crypto,
		.keys = (const uint8_t(*)[32])pub,
		.num_keys = 1,
		.on_event = on_n10_ev,
		.user = &cap,
	};
	struct abisa_stream st = {
		.broadcast_id = BID,
		.num_bis = 1,
		.base_bis_count = 1,
		.sdu_interval_us = 10000,
		.pa_interval_us = 100000,
	};
	uint8_t sdu[SDU];
	uint8_t pa[300];
	uint32_t ord = 0;
	uint16_t seq = 0;
	int64_t now = 100000;

	CHECK_EQ(abisa_builder_init(&b, &bcfg, &crypto, 0), 0);
	CHECK_EQ(abisa_verifier_init(&v, &vcfg), 0);
	abisa_verifier_start(&v, &st, now);

	/* 5 payloads of 10 windows (50 frames each); corrupt every window in payload c=2. */
	for (int p = 0; p < 5; p++) {
		struct abisa_unsigned u;
		size_t pa_len;

		for (int f = 0; f < 10 * (int)ABISA_V1_FRAMES_PER_WINDOW; f++) {
			uint32_t x = (ord + 1u) * 2654435761u;
			struct abisa_buf buf = {.p = sdu, .len = SDU};

			for (int i = 0; i < SDU; i++) {
				x ^= x << 13;
				x ^= x >> 17;
				x ^= x << 5;
				sdu[i] = (uint8_t)x;
			}
			int done = abisa_builder_push(&b, ord++, &buf);

			CHECK_EQ(done, f + 1 == 10 * (int)ABISA_V1_FRAMES_PER_WINDOW ? 1 : 0);
			if (p == 2) {
				sdu[0] ^= 0xffu; /* every window mismatches -> unplaceable */
			}
			abisa_rx_sdu(&v, 0, seq++, true, (uint32_t)now, ABISA_SDU_VALID, sdu, SDU,
				     now);
			now += 10000;
		}
		CHECK_EQ(abisa_builder_take(&b, &u), 0);
		pa_len = put_base(pa);
		size_t alen = abisa_builder_finalize(&b, &u, BID, (uint32_t)(now / 1000000),
						     ABISA_LAG_PRESENT | 0u, pa + pa_len,
						     sizeof(pa) - pa_len);
		CHECK(alen > 0u);
		abisa_rx_pa(&v, pa, pa_len + alen, now);
		abisa_rx_tick(&v, now + 5000);
	}
	abisa_verifier_stop(&v, now + 10000);
	CHECK(cap.saw_c2);
	CHECK(!cap.c2_placed);
	CHECK(cap.altered_alerts >= 1);
	CHECK(cap.altered_frames >= 10);
	for (int w = 0; w < 10; w++) {
		CHECK_EQ(cap.c2_res[w], ABISA_H_TAMPER);
	}
}

/* ---- crypto error (-2) dedupe, non-poisoning, and bad-sig repeat cache ---- */

struct mock_crypto_ctx {
	const struct abisa_crypto *inner;
	bool force_err;
	int forced_rc;
	int verify_calls;
};

static int mock_cmac4(void *ctx, const struct abisa_buf *parts, size_t n_parts,
		      uint8_t out[ABISA_V1_HASH_LEN])
{
	struct mock_crypto_ctx *m = ctx;

	return m->inner->cmac4(m->inner->ctx, parts, n_parts, out);
}

static int mock_verify(void *ctx, const uint8_t pubk[ABISA_KEY_LEN], const uint8_t *msg,
		       size_t len, const uint8_t sig[ABISA_SIG_LEN])
{
	struct mock_crypto_ctx *m = ctx;

	m->verify_calls++;
	if (m->force_err) {
		return m->forced_rc;
	}
	return m->inner->ed25519_verify(m->inner->ctx, pubk, msg, len, sig);
}

struct p18_cap {
	int sig_alerts;
	int crypto_err_infos;
	int last_crypto_err;
};

static void on_p18_ev(void *user, const struct abisa_event *ev)
{
	struct p18_cap *cap = user;

	if (ev->type == ABISA_EV_ALERT && ev->alert == ABISA_ALERT_SIGNATURE) {
		cap->sig_alerts++;
	} else if (ev->type == ABISA_EV_INFO && ev->info == ABISA_INFO_CRYPTO_ERROR) {
		cap->crypto_err_infos++;
		cap->last_crypto_err = ev->value;
	}
}

static void test_crypto_error_and_badsig_repeat(void)
{
	static struct abisa_verifier v;
	struct abisa_builder b;
	struct abisa_builder_cfg bcfg = {
		.version = ABISA_VERSION_1, .broadcast_id = BID, .num_bis = 1, .hashes_per_bis = 4};
	struct mock_crypto_ctx mctx = {.inner = &crypto};
	struct abisa_crypto mc = {
		.ctx = &mctx,
		.cmac4 = mock_cmac4,
		.sha256_8 = crypto.sha256_8,
		.ed25519_verify = mock_verify,
		.ed25519_sign = NULL,
	};
	struct p18_cap cap = {0};
	struct abisa_verifier_cfg vcfg = {
		.crypto = &mc,
		.keys = (const uint8_t(*)[32])pub,
		.num_keys = 1,
		.on_event = on_p18_ev,
		.user = &cap,
	};
	struct abisa_stream st = {
		.broadcast_id = BID,
		.num_bis = 1,
		.base_bis_count = 1,
		.sdu_interval_us = 10000,
		.pa_interval_us = 100000,
	};
	uint8_t pa_bad[300], pa_good[300];
	struct abisa_unsigned u0 = {.counter = 10u};
	struct abisa_unsigned u1 = {.counter = 11u};

	CHECK_EQ(abisa_builder_init(&b, &bcfg, &crypto, 10u), 0);
	size_t base_len = put_base(pa_bad);
	size_t alen0 = abisa_builder_finalize(&b, &u0, BID, 100u, ABISA_LAG_PRESENT,
					      pa_bad + base_len, sizeof(pa_bad) - base_len);
	CHECK(alen0 > 0u);
	pa_bad[base_len + alen0 - 1u] ^= 0x01u; /* corrupt Ed25519 signature */

	put_base(pa_good);
	size_t alen1 = abisa_builder_finalize(&b, &u1, BID, 101u, ABISA_LAG_PRESENT,
					      pa_good + base_len, sizeof(pa_good) - base_len);
	CHECK(alen1 > 0u);

	CHECK_EQ(abisa_verifier_init(&v, &vcfg), 0);
	abisa_verifier_start(&v, &st, 0);

	/* 1) Backend error (-2) twice: 0 signature alerts, 1 deduped crypto_err info, not cached. */
	mctx.force_err = true;
	mctx.forced_rc = -1;
	abisa_rx_pa(&v, pa_bad, base_len + alen0, 100000);
	abisa_rx_pa(&v, pa_bad, base_len + alen0, 200000);
	CHECK_EQ(cap.sig_alerts, 0);
	CHECK_EQ(cap.crypto_err_infos, 1);
	CHECK_EQ(cap.last_crypto_err, -2);
	CHECK_EQ(mctx.verify_calls, 2);

	/* 2) Backend recovers and rejects the SAME bad AD: rejected_before was NOT poisoned. */
	mctx.force_err = false;
	abisa_rx_pa(&v, pa_bad, base_len + alen0, 300000);
	CHECK_EQ(cap.sig_alerts, 1);
	CHECK_EQ(mctx.verify_calls, 3);

	/* 3) Exact repeats of the rejected AD skip Ed25519 verification entirely. */
	abisa_rx_pa(&v, pa_bad, base_len + alen0, 400000);
	abisa_rx_pa(&v, pa_bad, base_len + alen0, 500000);
	abisa_rx_pa(&v, pa_bad, base_len + alen0, 600000);
	CHECK_EQ(cap.sig_alerts, 1);
	CHECK_EQ(mctx.verify_calls, 3);

	/* 4) A valid AD clears the bad-sig cache and resets the crypto-error streak. */
	abisa_rx_pa(&v, pa_good, base_len + alen1, 700000);
	CHECK_EQ(mctx.verify_calls, 4);

	mctx.force_err = true;
	mctx.forced_rc = -1;
	abisa_rx_pa(&v, pa_bad, base_len + alen0, 800000);
	CHECK_EQ(cap.crypto_err_infos, 2);
	CHECK_EQ(mctx.verify_calls, 5);
}

/* ---- tentative-hypothesis pruning must not drop altered in-lag placements ---- */

struct tent_cap {
	int altered_alerts;
	bool saw_c1;
	int c1_ok;
	int c1_tamper;
};

static void on_tent_ev(void *user, const struct abisa_event *ev)
{
	struct tent_cap *cap = user;

	if (ev->type == ABISA_EV_ALERT && ev->alert == ABISA_ALERT_ALTERED) {
		cap->altered_alerts++;
	} else if (ev->type == ABISA_EV_PAYLOAD && ev->counter == 1u) {
		cap->saw_c1 = true;
		for (int i = 0; i < ev->num_bis * ev->hashes_per_bis; i++) {
			cap->c1_ok += ev->results[i] == ABISA_H_OK;
			cap->c1_tamper += ev->results[i] == ABISA_H_TAMPER;
		}
	}
}

static void run_tentative_prune_case(bool alter_all_windows, struct tent_cap *cap)
{
	static struct abisa_verifier v;
	struct abisa_builder b;
	struct abisa_builder_cfg bcfg = {
		.version = ABISA_VERSION_1, .broadcast_id = BID, .num_bis = 1, .hashes_per_bis = 4};
	struct abisa_verifier_cfg vcfg = {
		.crypto = &crypto,
		.keys = (const uint8_t(*)[32])pub,
		.num_keys = 1,
		.on_event = on_tent_ev,
		.user = cap,
	};
	struct abisa_stream st = {
		.broadcast_id = BID,
		.num_bis = 1,
		.base_bis_count = 1,
		.sdu_interval_us = 10000,
		.pa_interval_us = 100000,
	};
	uint8_t sdu[SDU], pa[300];
	uint32_t ord = 0;
	uint16_t seq = 0;
	int64_t now = 100000;

	memset(cap, 0, sizeof(*cap));
	CHECK_EQ(abisa_builder_init(&b, &bcfg, &crypto, 0), 0);
	CHECK_EQ(abisa_verifier_init(&v, &vcfg), 0);
	abisa_verifier_start(&v, &st, now);

	/* Seed 60 slots of non-matching varied audio (slots 0..59), then 40 slots of a periodic
	 * pattern with distinct per-window hashes (slots 60..99: copy 0 of payloads c=0 and c=1).
	 * Payload c=0 (slots 100..119, copy 1) arrives at t_slot=120 with overstated lag=85 whose
	 * lag window [20..43] (covering slots 1..43, 100% present) lands in non-matching audio and
	 * misses, forcing wide tentative acquisition [60..128] with 2 hypotheses: h_inside at
	 * 100..119 (whose c=1 lands on altered 120..139, tamper>=1) and h_outside at 60..79 (whose
	 * c=1 lands on unaltered 80..99, tamper==0). */
	for (int pre = 0; pre < 100; pre++) {
		uint32_t x = pre < 60 ? ((uint32_t)(pre + 1) * 7919u + 0x1111u)
				      : ((uint32_t)((pre - 60) % 40) * 2654435761u + 3u);

		for (int i = 0; i < SDU; i++) {
			x ^= x << 13;
			x ^= x >> 17;
			x ^= x << 5;
			sdu[i] = (uint8_t)x;
		}
		abisa_rx_sdu(&v, 0, seq++, true, (uint32_t)now, ABISA_SDU_VALID, sdu, SDU, now);
		now += 10000;
	}

	for (int p = 0; p < 5; p++) {
		struct abisa_unsigned u;
		size_t base_len = put_base(pa);

		for (int f = 0; f < 20; f++) {
			struct abisa_buf buf = {.p = sdu, .len = SDU};
			uint32_t x = p <= 1 ? ((uint32_t)((p * 20 + f) % 40) * 2654435761u + 3u)
					    : ((ord + 100u) * 2654435761u + 7u);

			for (int i = 0; i < SDU; i++) {
				x ^= x << 13;
				x ^= x >> 17;
				x ^= x << 5;
				sdu[i] = (uint8_t)x;
			}
			int done = abisa_builder_push(&b, ord++, &buf);

			CHECK_EQ(done, f == 19 ? 1 : 0);
			if (p == 1 && (alter_all_windows || (f >= 5 && f < 10))) {
				sdu[0] ^= 0xffu; /* alter window 1 (or all 4 windows) on air */
			}
			abisa_rx_sdu(&v, 0, seq++, true, (uint32_t)now, ABISA_SDU_VALID, sdu, SDU,
				     now);
			now += 10000;
		}
		CHECK_EQ(abisa_builder_take(&b, &u), 0);
		uint16_t lag = p == 0 ? (uint16_t)(ABISA_LAG_PRESENT | 85u)
				      : (uint16_t)(ABISA_LAG_PRESENT | 0u);
		size_t alen = abisa_builder_finalize(&b, &u, BID, (uint32_t)(now / 1000000), lag,
						     pa + base_len, sizeof(pa) - base_len);
		CHECK(alen > 0u);
		abisa_rx_pa(&v, pa, base_len + alen, now);
		abisa_rx_tick(&v, now + 5000);
	}
	abisa_verifier_stop(&v, now + 10000);
}

static void test_tentative_pruning_tamper_not_bypassed(void)
{
	struct tent_cap cap;

	/* (a) Alter 1 of 4 windows in periodic audio before lock -> must detect ALTERED. */
	run_tentative_prune_case(false, &cap);
	CHECK(cap.saw_c1);
	CHECK(cap.altered_alerts >= 1);
	CHECK(cap.c1_tamper >= 1);

	/* (b) Fully altered payload in periodic audio before lock -> must never read OK. */
	run_tentative_prune_case(true, &cap);
	CHECK(cap.saw_c1);
	CHECK_EQ(cap.c1_ok, 0);
}

/* ---- Regression tests: reset, rejected ADs, missing frames, large drift, N = 1 ---- */

struct b2b_cap {
	int alerts[ABISA_ALERT_COUNT];
	int infos[ABISA_INFO_COUNT];
	int ok;
	int missing_zero_ctr;
	int last_frozen_frames;
};

static void on_b2b_ev(void *user, const struct abisa_event *ev)
{
	struct b2b_cap *cap = user;

	if (ev->type == ABISA_EV_ALERT) {
		cap->alerts[ev->alert]++;
		if (ev->alert == ABISA_ALERT_MISSING_FRAMES && ev->counter == 0u) {
			cap->missing_zero_ctr++;
		}
		if (ev->alert == ABISA_ALERT_FROZEN_PA) {
			cap->last_frozen_frames = ev->frames;
		}
	} else if (ev->type == ABISA_EV_INFO) {
		cap->infos[ev->info]++;
	} else if (ev->type == ABISA_EV_PAYLOAD) {
		for (int i = 0; i < ev->num_bis * ev->hashes_per_bis; i++) {
			cap->ok += ev->results[i] == ABISA_H_OK;
		}
	}
}

static void fill_sdu_varied(uint8_t sdu[SDU], uint32_t tag)
{
	uint32_t x = (tag + 1u) * 2654435761u;

	for (int i = 0; i < SDU; i++) {
		x ^= x << 13;
		x ^= x >> 17;
		x ^= x << 5;
		sdu[i] = (uint8_t)x;
	}
}

static void test_reset_mid_stream_and_rejected_classes(void)
{
	static struct abisa_verifier v;
	struct abisa_builder b;
	struct abisa_builder_cfg bcfg = {
		.version = ABISA_VERSION_1, .broadcast_id = BID, .num_bis = 1, .hashes_per_bis = 4};
	struct b2b_cap cap = {0};
	struct abisa_verifier_cfg vcfg = {
		.crypto = &crypto,
		.keys = (const uint8_t(*)[32])pub,
		.num_keys = 1,
		.on_event = on_b2b_ev,
		.user = &cap,
	};
	struct abisa_stream st = {
		.broadcast_id = BID,
		.num_bis = 1,
		.base_bis_count = 1,
		.sdu_interval_us = 10000,
		.pa_interval_us = 100000,
	};
	uint8_t sdu[SDU], pa[300], pa_last[300], pa_old[300], pa_badsig[300];
	size_t pa_last_len = 0, pa_old_len = 0, pa_badsig_len = 0;
	uint32_t ord = 0;
	uint16_t seq = 0;
	int64_t now = 100000;

	/* Start near 16-bit counter wraparound (65534 -> 65535 -> 0 -> 1). */
	CHECK_EQ(abisa_builder_init(&b, &bcfg, &crypto, 65534u), 0);
	CHECK_EQ(abisa_verifier_init(&v, &vcfg), 0);
	abisa_verifier_start(&v, &st, now);

	for (int p = 0; p < 4; p++) {
		struct abisa_unsigned u;
		size_t base_len = put_base(pa);

		for (int f = 0; f < 20; f++) {
			struct abisa_buf buf = {.p = sdu, .len = SDU};

			fill_sdu_varied(sdu, ord + 10u);
			CHECK_EQ(abisa_builder_push(&b, ord++, &buf), f == 19 ? 1 : 0);
			abisa_rx_sdu(&v, 0, seq++, true, (uint32_t)now, ABISA_SDU_VALID, sdu, SDU,
				     now);
			now += 10000;
		}
		CHECK_EQ(abisa_builder_take(&b, &u), 0);
		size_t alen = abisa_builder_finalize(&b, &u, BID, (uint32_t)(now / 1000000 + 10),
						     ABISA_LAG_PRESENT | 0u, pa + base_len,
						     sizeof(pa) - base_len);
		CHECK(alen > 0u);
		if (p == 2) {
			memcpy(pa_old, pa, base_len + alen);
			pa_old_len = base_len + alen;
		}
		if (p == 3) {
			memcpy(pa_last, pa, base_len + alen);
			pa_last_len = base_len + alen;
			memcpy(pa_badsig, pa, base_len + alen);
			pa_badsig_len = base_len + alen;
			pa_badsig[pa_badsig_len - 1u] ^= 0x01u;
		}
		abisa_rx_pa(&v, pa, base_len + alen, now);
		abisa_rx_tick(&v, now + 5000);
	}
	CHECK_EQ(cap.infos[ABISA_INFO_COUNTER_BACK], 0);
	CHECK(cap.ok >= 8);

	/* Trigger a bad-sig alert and a frozen-PA alert before reset. */
	abisa_rx_pa(&v, pa_badsig, pa_badsig_len, now + 10000);
	CHECK_EQ(cap.alerts[ABISA_ALERT_SIGNATURE], 1);
	for (int f = 0; f < 80; f++) {
		fill_sdu_varied(sdu, 5000u + (uint32_t)f);
		abisa_rx_sdu(&v, 0, seq++, true, (uint32_t)now, ABISA_SDU_VALID, sdu, SDU, now);
		now += 10000;
	}
	abisa_rx_pa(&v, pa_last, pa_last_len, now);
	CHECK_EQ(cap.alerts[ABISA_ALERT_FROZEN_PA], 1);

	/* Reset mid-stream: clears rejected + frozen dedupe, preserves have_newest wrap state. */
	abisa_verifier_reset(&v);
	abisa_rx_pa(&v, pa_badsig, pa_badsig_len, now + 10000);
	CHECK_EQ(cap.alerts[ABISA_ALERT_SIGNATURE], 2);
	abisa_rx_pa(&v, pa_last, pa_last_len, now + 20000);
	CHECK_EQ(cap.alerts[ABISA_ALERT_FROZEN_PA], 2);

	/* Counter 2 after wrap still unwraps forward cleanly (no COUNTER_BACK). */
	{
		struct abisa_unsigned u;
		size_t base_len = put_base(pa);

		for (int f = 0; f < 20; f++) {
			struct abisa_buf buf = {.p = sdu, .len = SDU};

			fill_sdu_varied(sdu, ord + 10u);
			CHECK_EQ(abisa_builder_push(&b, ord++, &buf), f == 19 ? 1 : 0);
			abisa_rx_sdu(&v, 0, seq++, true, (uint32_t)now, ABISA_SDU_VALID, sdu, SDU,
				     now);
			now += 10000;
		}
		CHECK_EQ(abisa_builder_take(&b, &u), 0);
		size_t alen = abisa_builder_finalize(&b, &u, BID, (uint32_t)(now / 1000000 + 20),
						     ABISA_LAG_PRESENT | 0u, pa + base_len,
						     sizeof(pa) - base_len);
		CHECK(alen > 0u);
		abisa_rx_pa(&v, pa, base_len + alen, now);
	}
	CHECK_EQ(cap.infos[ABISA_INFO_COUNTER_BACK], 0);

	/* Reset again (clears replay memory), then send an older-counter valid payload:
	 * replay_check returns RP_NEW, yet d <= 0 must route to COUNTER_BACK. */
	abisa_verifier_reset(&v);
	abisa_rx_pa(&v, pa_old, pa_old_len, now + 100000);
	CHECK_EQ(cap.infos[ABISA_INFO_COUNTER_BACK], 1);

	/* Different rejection classes must not suppress each other even on back-to-back PAs. */
	abisa_rx_pa(&v, pa_badsig, pa_badsig_len, now + 110000);
	CHECK_EQ(cap.alerts[ABISA_ALERT_SIGNATURE], 3);
	{
		uint8_t pa_wrong_bid[300];
		struct abisa_unsigned u_bid = {.counter = 99u};
		size_t bl = put_base(pa_wrong_bid);
		size_t al = abisa_builder_finalize(&b, &u_bid, BID ^ 1u,
						   (uint32_t)(now / 1000000 + 30),
						   ABISA_LAG_PRESENT | 0u, pa_wrong_bid + bl,
						   sizeof(pa_wrong_bid) - bl);

		CHECK(al > 0u);
		abisa_rx_pa(&v, pa_wrong_bid, bl + al, now + 120000);
		CHECK_EQ(cap.alerts[ABISA_ALERT_BROADCAST_ID], 1);
		abisa_rx_pa(&v, pa_wrong_bid, bl + al, now + 130000);
		CHECK_EQ(cap.alerts[ABISA_ALERT_BROADCAST_ID], 1);
	}
	abisa_verifier_stop(&v, now + 200000);
}

static void test_missing_frames_periodic_single_alert(void)
{
	static struct abisa_verifier v;
	struct abisa_builder b;
	struct abisa_builder_cfg bcfg = {
		.version = ABISA_VERSION_1, .broadcast_id = BID, .num_bis = 1, .hashes_per_bis = 4};
	struct b2b_cap cap = {0};
	struct abisa_verifier_cfg vcfg = {
		.crypto = &crypto,
		.keys = (const uint8_t(*)[32])pub,
		.num_keys = 1,
		.on_event = on_b2b_ev,
		.user = &cap,
	};
	struct abisa_stream st = {
		.broadcast_id = BID,
		.num_bis = 1,
		.base_bis_count = 1,
		.sdu_interval_us = 10000,
		.pa_interval_us = 100000,
	};
	uint8_t sdu[SDU], pa[300], prev_pa[300];
	size_t prev_pa_len = 0;
	uint32_t ord = 0;
	uint16_t seq = 0;
	int64_t now = 100000;

	CHECK_EQ(abisa_builder_init(&b, &bcfg, &crypto, 10u), 0);
	CHECK_EQ(abisa_verifier_init(&v, &vcfg), 0);
	abisa_verifier_start(&v, &st, now);

	/* 6 varied payloads to lock, then 25 period-6 payloads (non-distinctive across
	 * +-R shifts) with 1 3-frame skip (> max_slip=2) in window 1 of payload p=7.
	 * Repeat PA every 100ms (matching pa_interval_us) so abisa_v_pa_observed stays true. */
	for (int p = 0; p < 31; p++) {
		struct abisa_unsigned u;
		size_t base_len = put_base(pa);

		for (int f = 0; f < 20; f++) {
			struct abisa_buf buf = {.p = sdu, .len = SDU};

			if (p < 7 || (p == 7 && f < 10)) {
				fill_sdu_varied(sdu, ord + 100u);
			} else {
				fill_sdu_varied(sdu, 7000u + (ord % 6u));
			}
			CHECK_EQ(abisa_builder_push(&b, ord++, &buf), f == 19 ? 1 : 0);
			/* Drop 3 frames (exceeds max_slip=2) inside window 1 of payload p=7. */
			if (p == 7 && f >= 5 && f < 8) {
				continue;
			}
			abisa_rx_sdu(&v, 0, seq++, true, (uint32_t)now, ABISA_SDU_VALID, sdu, SDU,
				     now);
			if (f == 9 && prev_pa_len > 0u) {
				abisa_rx_pa(&v, prev_pa, prev_pa_len, now);
			}
			now += 10000;
		}
		CHECK_EQ(abisa_builder_take(&b, &u), 0);
		size_t alen = abisa_builder_finalize(&b, &u, BID, (uint32_t)(now / 1000000 + 1),
						     ABISA_LAG_PRESENT | 0u, pa + base_len,
						     sizeof(pa) - base_len);
		CHECK(alen > 0u);
		memcpy(prev_pa, pa, base_len + alen);
		prev_pa_len = base_len + alen;
		abisa_rx_pa(&v, pa, base_len + alen, now);
		abisa_rx_tick(&v, now + 5000);
	}
	abisa_verifier_stop(&v, now + 10000);
	CHECK_EQ(cap.alerts[ABISA_ALERT_MISSING_FRAMES], 1);
	CHECK_EQ(cap.missing_zero_ctr, 0);
}

static void test_shift_folding_large_drift(void)
{
	static struct abisa_verifier v;
	struct abisa_builder b;
	struct abisa_builder_cfg bcfg = {
		.version = ABISA_VERSION_1, .broadcast_id = BID, .num_bis = 1, .hashes_per_bis = 4};
	struct b2b_cap cap = {0};
	struct abisa_verifier_cfg vcfg = {
		.crypto = &crypto,
		.keys = (const uint8_t(*)[32])pub,
		.num_keys = 1,
		.on_event = on_b2b_ev,
		.user = &cap,
	};
	struct abisa_stream st = {
		.broadcast_id = BID,
		.num_bis = 1,
		.base_bis_count = 1,
		.sdu_interval_us = 10000,
		.pa_interval_us = 100000,
	};
	uint8_t sdu[SDU], pa[300];
	uint32_t ord = 0;
	uint16_t seq = 0;
	int64_t now = 100000;

	CHECK_EQ(abisa_builder_init(&b, &bcfg, &crypto, 1u), 0);
	CHECK_EQ(abisa_verifier_init(&v, &vcfg), 0);
	abisa_verifier_start(&v, &st, now);

	/* 600 payloads with a 2-slot benign late slip each (+1200 slots cumulative drift). */
	for (int p = 0; p < 600; p++) {
		struct abisa_unsigned u;
		size_t base_len = put_base(pa);

		if (p >= 2) {
			for (int e = 0; e < 2; e++) {
				abisa_rx_sdu(&v, 0, seq++, true, (uint32_t)now, ABISA_SDU_EMPTY,
					     NULL, 0, now);
				now += 10000;
			}
		}
		for (int f = 0; f < 20; f++) {
			struct abisa_buf buf = {.p = sdu, .len = SDU};

			fill_sdu_varied(sdu, ord + 1u);
			CHECK_EQ(abisa_builder_push(&b, ord++, &buf), f == 19 ? 1 : 0);
			abisa_rx_sdu(&v, 0, seq++, true, (uint32_t)now, ABISA_SDU_VALID, sdu, SDU,
				     now);
			now += 10000;
		}
		CHECK_EQ(abisa_builder_take(&b, &u), 0);
		size_t alen = abisa_builder_finalize(&b, &u, BID, (uint32_t)(now / 1000000 + 1),
						     ABISA_LAG_PRESENT | 0u, pa + base_len,
						     sizeof(pa) - base_len);
		CHECK(alen > 0u);
		abisa_rx_pa(&v, pa, base_len + alen, now);
		abisa_rx_tick(&v, now + 5000);
	}
	CHECK(v.n_hyp == 1);
	CHECK(v.counts.slips >= 550);
	CHECK(v.u.v1.hyp[0].shift >= -1000 && v.u.v1.hyp[0].shift <= 1000);
	abisa_verifier_stop(&v, now + 10000);
	CHECK_EQ(cap.alerts[ABISA_ALERT_ALTERED], 0);
	CHECK_EQ(cap.alerts[ABISA_ALERT_EXTRA_FRAMES], 0);
	CHECK_EQ(cap.alerts[ABISA_ALERT_MISSING_FRAMES], 0);
	CHECK(cap.ok > 1700);
}

static void test_n1_sustained_alteration_and_frozen_gt_504(void)
{
	/* Part 1: N = 1 sustained alteration alerts on the 2nd altered payload, while a benign
	 * 1-frame early slip causes 0 alerts. */
	{
		static struct abisa_verifier v;
		struct abisa_builder b;
		struct abisa_builder_cfg bcfg = {
			.version = ABISA_VERSION_1, .broadcast_id = BID,
			.num_bis = 1,
			.hashes_per_bis = 1,
		};
		struct b2b_cap cap = {0};
		struct abisa_verifier_cfg vcfg = {
			.crypto = &crypto,
			.keys = (const uint8_t(*)[32])pub,
			.num_keys = 1,
			.on_event = on_b2b_ev,
			.user = &cap,
		};
		struct abisa_stream st = {
			.broadcast_id = BID,
			.num_bis = 1,
			.base_bis_count = 1,
			.sdu_interval_us = 10000,
			.pa_interval_us = 50000,
		};
		uint8_t sdu[SDU], pa[300];
		uint32_t ord = 0;
		uint16_t seq = 0;
		int64_t now = 100000;

		CHECK_EQ(abisa_builder_init(&b, &bcfg, &crypto, 0u), 0);
		CHECK_EQ(abisa_verifier_init(&v, &vcfg), 0);
		abisa_verifier_start(&v, &st, now);

		for (int p = 0; p < 16; p++) {
			struct abisa_unsigned u;
			size_t base_len = put_base(pa);

			for (int f = 0; f < 5; f++) {
				struct abisa_buf buf = {.p = sdu, .len = SDU};

				fill_sdu_varied(sdu, ord + 50u);
				CHECK_EQ(abisa_builder_push(&b, ord++, &buf), f == 4 ? 1 : 0);
				if (p == 5 && f == 2) {
					continue; /* benign 1-frame early slip */
				}
				if (p == 10 || p == 11) {
					sdu[0] ^= 0xffu; /* sustained alteration across 2 payloads */
				}
				abisa_rx_sdu(&v, 0, seq++, true, (uint32_t)now, ABISA_SDU_VALID,
					     sdu, SDU, now);
				now += 10000;
			}
			CHECK_EQ(abisa_builder_take(&b, &u), 0);
			size_t alen = abisa_builder_finalize(
				&b, &u, BID, (uint32_t)(now / 1000000 + 1), ABISA_LAG_PRESENT | 0u,
				pa + base_len, sizeof(pa) - base_len);
			CHECK(alen > 0u);
			abisa_rx_pa(&v, pa, base_len + alen, now);
			if (p <= 9) {
				CHECK_EQ(cap.alerts[ABISA_ALERT_ALTERED], 0);
			}
			if (p == 10) {
				/* 1st altered N=1 payload alone waits for confirmation. */
				CHECK_EQ(cap.alerts[ABISA_ALERT_ALTERED], 0);
			}
		}
		/* Advance a few frames so payload 11's frames_ready(need = +R) triggers placement. */
		for (int f = 0; f < 10; f++) {
			fill_sdu_varied(sdu, 9000u + (uint32_t)f);
			abisa_rx_sdu(&v, 0, seq++, true, (uint32_t)now, ABISA_SDU_VALID, sdu, SDU,
				     now);
			now += 10000;
		}
		CHECK(cap.alerts[ABISA_ALERT_ALTERED] >= 1);
		abisa_verifier_stop(&v, now + 10000);
	}

	/* Part 2: frozen_check() with thr > 504 on a 2-BIS stream (must neither double-count
	 * across BISes nor cap at ABISA_HIST=504). */
	{
		static struct abisa_verifier v;
		struct abisa_builder b;
		struct abisa_builder_cfg bcfg = {
			.version = ABISA_VERSION_1, .broadcast_id = BID,
			.num_bis = 2,
			.hashes_per_bis = 4,
		};
		struct b2b_cap cap = {0};
		struct abisa_verifier_cfg vcfg = {
			.crypto = &crypto,
			.keys = (const uint8_t(*)[32])pub,
			.num_keys = 1,
			.on_event = on_b2b_ev,
			.user = &cap,
		};
		struct abisa_stream st = {
			.broadcast_id = BID,
			.num_bis = 2,
			.base_bis_count = 2,
			.sdu_interval_us = 10000,
			.pa_interval_us = 2600000, /* 2.6 s -> thr = 20 + 520 + 20 = 560 > 504 */
		};
		uint8_t sdu0[SDU], sdu1[SDU], pa[300];
		struct abisa_unsigned u;
		size_t base_len = put_base(pa);
		uint32_t ord = 0;
		uint16_t seq = 0;
		int64_t now = 100000;

		CHECK_EQ(abisa_builder_init(&b, &bcfg, &crypto, 0u), 0);
		CHECK_EQ(abisa_verifier_init(&v, &vcfg), 0);
		abisa_verifier_start(&v, &st, now);

		for (int f = 0; f < 20; f++) {
			struct abisa_buf bufs[2];

			fill_sdu_varied(sdu0, ord * 2u + 1u);
			fill_sdu_varied(sdu1, ord * 2u + 2u);
			bufs[0] = (struct abisa_buf){.p = sdu0, .len = SDU};
			bufs[1] = (struct abisa_buf){.p = sdu1, .len = SDU};
			CHECK_EQ(abisa_builder_push(&b, ord++, bufs), f == 19 ? 1 : 0);
			abisa_rx_sdu(&v, 0, seq, true, (uint32_t)now, ABISA_SDU_VALID, sdu0, SDU,
				     now);
			abisa_rx_sdu(&v, 1, seq, true, (uint32_t)now, ABISA_SDU_VALID, sdu1, SDU,
				     now);
			seq++;
			now += 10000;
		}
		CHECK_EQ(abisa_builder_take(&b, &u), 0);
		size_t alen = abisa_builder_finalize(&b, &u, BID, 10u, ABISA_LAG_PRESENT | 0u,
						     pa + base_len, sizeof(pa) - base_len);
		CHECK(alen > 0u);
		abisa_rx_pa(&v, pa, base_len + alen, now);

		/* 300 slots on 2 BISes (600 SDUs): still below thr=560, must not false-alert. */
		for (int f = 0; f < 300; f++) {
			fill_sdu_varied(sdu0, 4000u + (uint32_t)f * 2u);
			fill_sdu_varied(sdu1, 4000u + (uint32_t)f * 2u + 1u);
			abisa_rx_sdu(&v, 0, seq, true, (uint32_t)now, ABISA_SDU_VALID, sdu0, SDU,
				     now);
			abisa_rx_sdu(&v, 1, seq, true, (uint32_t)now, ABISA_SDU_VALID, sdu1, SDU,
				     now);
			seq++;
			now += 10000;
		}
		abisa_rx_pa(&v, pa, base_len + alen, now);
		CHECK_EQ(cap.alerts[ABISA_ALERT_FROZEN_PA], 0);

		/* 300 more slots (600 total > thr=560): must now alert FROZEN_PA. */
		for (int f = 0; f < 300; f++) {
			fill_sdu_varied(sdu0, 8000u + (uint32_t)f * 2u);
			fill_sdu_varied(sdu1, 8000u + (uint32_t)f * 2u + 1u);
			abisa_rx_sdu(&v, 0, seq, true, (uint32_t)now, ABISA_SDU_VALID, sdu0, SDU,
				     now);
			abisa_rx_sdu(&v, 1, seq, true, (uint32_t)now, ABISA_SDU_VALID, sdu1, SDU,
				     now);
			seq++;
			now += 10000;
		}
		abisa_rx_pa(&v, pa, base_len + alen, now);
		CHECK_EQ(cap.alerts[ABISA_ALERT_FROZEN_PA], 1);
		CHECK(cap.last_frozen_frames >= 560);
		abisa_verifier_stop(&v, now + 10000);
	}
}

int main(int argc, char **argv)
{
	(void)argv;
	if (abisa_openssl_init(&ossl, &crypto, (const uint8_t *)seed) != 0 ||
	    abisa_openssl_public_key((const uint8_t *)seed, pub[0]) != 0) {
		return 1;
	}
	if (argc > 2 && strcmp(argv[1], "soak") == 0) {
		struct scen sc;

		soak_setup(&sc, (unsigned int)atoi(argv[2]));
		sc.verbose = true;
		run(&sc);
		printf("alerts %d\n", total_alerts(&sc));
		return 0;
	}
	if (argc > 2 && strcmp(argv[1], "loss") == 0) {
		/* Debug: the slips-with-loss scenario for one seed. */
		struct scen sc;
		unsigned int sd = (unsigned int)atoi(argv[2]);

		scen_init(&sc);
		sc.verbose = true;
		sc.rng = sd * 7919u;
		sc.sdu_loss = 0.02;
		sc.pa_loss = 0.1;
		sc.empty_as_lost = (sd % 2) == 0;
		for (int i = 0; i < 6; i++) {
			add_fault(&sc, (i % 2) ? FX_LATE : FX_EARLY, 500 + 400 * i + (int)sd, 1 + i % 2);
		}
		run(&sc);
		printf("alerts %d\n", total_alerts(&sc));
		return 0;
	}
	if (argc > 1) {
		/* Debug: verbose single scenario. */
		struct scen sc;

		scen_init(&sc);
		sc.verbose = true;
		sc.end = 1600;
		add_fault(&sc, atoi(argv[1]), argc > 3 ? atoi(argv[3]) : 1000, argc > 2 ? atoi(argv[2]) : 0);
		run(&sc);
		printf("alerts %d\n", total_alerts(&sc));
		return 0;
	}
	RUN(test_clean);
	RUN(test_join_phases);
	RUN(test_no_lag_and_two_bis);
	RUN(test_losses);
	RUN(test_slips);
	RUN(test_slips_with_loss);
	RUN(test_soak_benign);
	RUN(test_suspend_and_hash_off);
	RUN(test_repetitive_audio);
	RUN(test_faults);
	RUN(test_alter45_cost);
	RUN(test_sdu_starvation);
	RUN(test_version_is_not_tamper);
	RUN(test_altered_unplaced_n_gt_8);
	RUN(test_crypto_error_and_badsig_repeat);
	RUN(test_tentative_pruning_tamper_not_bypassed);
	RUN(test_reset_mid_stream_and_rejected_classes);
	RUN(test_missing_frames_periodic_single_alert);
	RUN(test_shift_folding_large_drift);
	RUN(test_n1_sustained_alteration_and_frozen_gt_504);
	abisa_openssl_deinit(&ossl);
	return harness_done();
}
