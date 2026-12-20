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
 * Adversarial tests of the receiver's verifier: benign streams that
 * must not raise alerts, tampering that must, and garbage inputs that must
 * not crash or hit undefined behaviour.
 *
 * The scenario model extends the one in test_verifier.c: a controller-clocked
 * broadcaster (frame queue, payload written at completion with a minimum
 * spacing, lag stamped at write time), a channel with losses, and the
 * receiver's timing. Additions: early slips of 2 frames (the queue model in
 * test_verifier.c can't drop 2), muted frames, tone segments, any PA interval
 * and phase, a lag bias, per-BIS loss, PA-only outages, SDUs that reach the
 * verifier late, counter and sequence offsets, an ABISA session restart, a write
 * delay that changes or jitters (completed payloads queue for writing), a channel
 * that delays the PA, PA reports lost in a slot range, and periodic audio that turns
 * varied at a given frame.
 *
 * Run one test: test_adversarial <name>; "-v" after the name prints events.
 * Tests named fa_* are benign streams that must raise no alert, miss_* are
 * tampering that must, robust_* are garbage inputs, ok_* are probes that
 * pass (the ground already covered), limit_* pin documented known limits.
 * Exploration: sweep_* and "scen".
 */
#include <limits.h>
#include <stdarg.h>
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
static bool g_verbose;

#define MAXS 20000
#define SDU 40
#define BID 0x5A5A5Au

enum { AUDIO_VARIED, AUDIO_TONE, AUDIO_PATTERN, AUDIO_BURST };
enum { AIR_EMPTY = 0, AIR_FRAME, AIR_EXTRA };
enum {
	FX_NONE = 0,
	FX_ALTER,     /* alter the frame generated at slot "at", after hashing */
	FX_ALTER_RUN, /* alter every frame generated in [at, at + arg) */
	FX_EXTRA,     /* arg extra frames at the next payload boundary */
	FX_EXTRA_NOW, /* arg extra frames right away */
	FX_SKIP,      /* arg hashed frames never sent (tamper if > 2) */
	FX_EARLY,     /* benign early slip: the controller drops arg hashed frames */
	FX_LATE,      /* benign late slip: arg events go out empty, frames come late */
	FX_MUTE,      /* arg hashed frames replaced by empty events, payload published */
	FX_SKIPPAY,   /* arg payloads' frames hashed, never sent, payloads unwritten */
	FX_FREEZE,    /* PA not updated for arg slots while audio continues */
	FX_REPLAY,    /* an old payload written again */
	FX_SUSPEND,   /* audio suspended for arg events, partial payload dropped */
	FX_HASHOFF,   /* toggle hashing (placeholder while off) */
	FX_RESTART,   /* ABISA session restarts with counter arg, same Broadcast ID */
	FX_SEQJUMP,   /* receiver: sequence numbers jump by arg (timestamps don't) */
	FX_REJOIN,    /* receiver: sync lost at "at", verifier restarted arg slots later */
	FX_RXLOSE,    /* receiver: the SDUs of air slots [at, at + arg) are lost */
	FX_WDELAY,    /* broadcaster: from "at" on, payloads are written arg slots later */
	FX_PADELAY,   /* channel: from "at" on, PA content reaches the receiver arg slots late */
	FX_PALOSE,    /* receiver: the PA reports of slots [at, at + arg) are lost */
};

struct fault {
	int kind;
	int at;
	int arg;
	bool used;
};

struct item {
	int type;
	uint32_t ord;
	uint8_t data[ABISA_MAX_BIS][SDU];
};

struct alog {
	int alert;
	int slot;
	int counter;
	int window;
	int frames;
};

struct scen {
	/* broadcaster */
	uint8_t nb, n;
	int audio;
	int period;             /* AUDIO_PATTERN and AUDIO_BURST period, frames */
	int burst;              /* AUDIO_BURST: distinct frames per period, then silence */
	int tone_from, tone_to; /* frame ordinals played as a steady tone (identical frames) */
	int vary_from;          /* frame ordinal from which periodic audio turns varied (0: never) */
	bool lag_on;
	int lag_bias;           /* added to the stamped lag (other stamping conventions) */
	int write_spacing;      /* minimum slots between PA writes */
	int write_delay;        /* extra slots from completion to write (large true lag) */
	int write_jitter;       /* plus 0..write_jitter slots, random per payload */
	uint16_t first_counter;
	int q;                  /* controller queue depth */
	/* channel and receiver */
	int64_t pa_phase_us, pa_interval_us;
	int join, end;
	double sdu_loss, sdu_loss_bis[ABISA_MAX_BIS];
	int bis_out, bis_out_at, bis_out_len; /* BIS bis_out lost entirely for a while */
	double pa_loss;
	int burst_at, burst_len;       /* total loss (SDUs and PA), slots */
	int pa_burst_at, pa_burst_len; /* PA reports lost, slots */
	int sdu_delay;                 /* SDUs reach the verifier this many slots late */
	bool empty_as_lost;
	uint32_t ts_base;              /* SDU timestamp of slot 0 */
	uint16_t seq_base;
	struct fault faults[64];
	int nfaults;
	unsigned int rng;
	bool verbose;
	/* results */
	int alerts[ABISA_ALERT_COUNT];
	int first_alert_slot[ABISA_ALERT_COUNT];
	int results[ABISA_H_COUNT];
	int infos[ABISA_INFO_COUNT];
	int payload_events;
	int64_t first_ok_us;
	int cur_slot;
	int early_done, late_done;
	int false_ok; /* OK verdicts beyond the windows that went on air unaltered */
	struct alog alog[8];
	int nalog;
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

static void frame_data(const struct scen *sc, uint32_t ord, uint8_t bis, bool extra, uint8_t *out)
{
	uint32_t x;
	/* From vary_from on, the periodic audio types play varied audio. */
	const bool periodic = sc->vary_from <= 0 || ord < (uint32_t)sc->vary_from;
	bool tone = !extra && (sc->audio == AUDIO_TONE ||
			       (sc->tone_to > sc->tone_from && ord >= (uint32_t)sc->tone_from &&
				ord < (uint32_t)sc->tone_to));

	if (!extra && periodic && sc->audio == AUDIO_BURST &&
	    ord % (uint32_t)sc->period >= (uint32_t)sc->burst) {
		tone = true; /* the silent part of a burst cycle: identical frames */
	}
	if (tone) {
		x = 0x1234567u + bis;
	} else if (!extra && periodic && (sc->audio == AUDIO_PATTERN || sc->audio == AUDIO_BURST)) {
		x = (ord % (uint32_t)sc->period) * 2654435761u + bis * 977u + 3u;
	} else {
		x = ord * 2654435761u + bis * 40503u + 1u;
	}
	for (int i = 0; i < SDU; i++) {
		x ^= x << 13;
		x ^= x >> 17;
		x ^= x << 5;
		out[i] = (uint8_t)x;
	}
}

/* Ground truth for false OKs: each counter's first hashed frame, and the altered frames. */
static int32_t g_first_of_ctr[65536];
static uint8_t g_altered[MAXS + 64];
static const int *g_air_slot_of; /* frame ordinal -> air slot, for verbose output */

/*
 * False OKs of one payload (BIS 0): OK verdicts beyond the number of its windows
 * whose hashed frames all went on air unaltered. Counting per payload, not per
 * window, keeps repetitive audio (where a placement may attribute a mismatch to
 * a neighbouring window) from counting as a false OK.
 */
static int false_ok_of(const struct abisa_event *ev)
{
	int32_t ff = g_first_of_ctr[ev->counter];
	int ok = 0, altered = 0;

	if (ff < 0) {
		return 0;
	}
	for (int w = 0; w < ev->hashes_per_bis; w++) {
		ok += ev->results[w] == ABISA_H_OK;
		for (int k = 0; k < (int)ABISA_V1_FRAMES_PER_WINDOW; k++) {
			int32_t o = ff + (int32_t)ABISA_V1_FRAMES_PER_WINDOW * w + k;

			if (o >= 0 && o < MAXS && g_altered[o]) {
				altered++;
				break;
			}
		}
	}
	return ok > ev->hashes_per_bis - altered ? ok - (ev->hashes_per_bis - altered) : 0;
}

static void on_event(void *user, const struct abisa_event *ev)
{
	struct scen *sc = user;

	switch (ev->type) {
	case ABISA_EV_ALERT:
		if (sc->alerts[ev->alert]++ == 0) {
			sc->first_alert_slot[ev->alert] = sc->cur_slot;
		}
		if (sc->nalog < 8) {
			struct alog *a = &sc->alog[sc->nalog++];

			a->alert = ev->alert;
			a->slot = sc->cur_slot;
			a->counter = ev->counter;
			a->window = ev->window;
			a->frames = ev->frames;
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
		sc->false_ok += false_ok_of(ev);
		if (sc->verbose) {
			char s[ABISA_MAX_HASHES + 1];
			int nh = ev->num_bis * ev->hashes_per_bis;

			for (int i = 0; i < nh; i++) {
				s[i] = abisa_hash_result_char(ev->results[i]);
			}
			s[nh] = 0;
			int32_t ff = g_first_of_ctr[ev->counter];

			printf("  slot %d PAY c=%u %s s0=%lld d=%d (first frame on air at slot %d)\n",
			       sc->cur_slot, ev->counter, s, (long long)(ev->placed ? ev->start_slot : -1),
			       ev->shift,
			       ff >= 0 && ff < MAXS && g_air_slot_of != NULL ? g_air_slot_of[ff] : -1);
		}
		for (int i = 0; i < ev->num_bis * ev->hashes_per_bis; i++) {
			sc->results[ev->results[i]]++;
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

static struct abisa_verifier g_v;

static void run(struct scen *sc)
{
	struct abisa_verifier *v = &g_v;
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
				 .sdu_interval_us = 10000,
				 .pa_interval_us = (uint32_t)sc->pa_interval_us};
	uint8_t pa[300];
	size_t pa_len;
	int qn = 0;
	uint32_t ord = 0;
	int last_write = -1000;
	/* Completed payloads waiting to be written, oldest first (a write delay
	 * longer than a payload keeps several in flight). */
	static struct abisa_unsigned wq[16];
	static int wq_due[16];
	int wq_n = 0, wdelay = sc->write_delay, padelay = 0;
	/* What the PA carried since when, for a channel that delays it. */
	static struct {
		int slot;
		size_t len;
		uint8_t d[300];
	} pa_hist[64];
	int pa_hist_n = 0;
	int n_old = 0, skip_left = 0, skippay_left = 0, extra_left = 0, extra_now_left = 0;
	int suspend_left = 0, mute_left = 0, freeze_until = -1, late_left = 0, rejoin_at = -1;
	bool hash_off = false;
	int64_t next_pa;
	uint16_t seq_off = sc->seq_base;

	sc->verbose |= g_verbose;
	for (int i = 0; i < ABISA_ALERT_COUNT; i++) {
		sc->first_alert_slot[i] = -1;
	}
	memset(air_slot_of, 0xFF, sizeof(air_slot_of));
	g_air_slot_of = air_slot_of;
	memset(aired_cum, 0, sizeof(aired_cum));
	memset(g_first_of_ctr, 0xFF, sizeof(g_first_of_ctr));
	memset(g_altered, 0, sizeof(g_altered));
	abisa_builder_init(&b, &bcfg, &crypto, sc->first_counter);
	abisa_verifier_init(v, &vcfg);
	pa_len = put_base(pa);
	if (sc->end > MAXS - 10) {
		sc->end = MAXS - 10;
	}
	next_pa = sc->pa_phase_us;
	while (next_pa < (int64_t)sc->join * 10000) {
		next_pa += sc->pa_interval_us;
	}
	for (int s = 0; s < sc->end; s++) {
		const struct fault *f;

		sc->cur_slot = s;
		/* ---- broadcaster: generate up to q items ahead ---- */
		if ((f = fault_at(sc, FX_SUSPEND, s)) != NULL) {
			suspend_left = f->arg;
			abisa_builder_drop_partial(&b);
		}
		if ((f = fault_at(sc, FX_HASHOFF, s)) != NULL) {
			hash_off = !hash_off;
			abisa_builder_drop_partial(&b);
			wq_n = 0;
		}
		if ((f = fault_at(sc, FX_RESTART, s)) != NULL) {
			abisa_builder_init(&b, &bcfg, &crypto, (uint16_t)f->arg);
			wq_n = 0;
		}
		if ((f = fault_at(sc, FX_WDELAY, s)) != NULL) {
			wdelay = f->arg;
		}
		if ((f = fault_at(sc, FX_PADELAY, s)) != NULL) {
			padelay = f->arg;
		}
		if ((f = fault_at(sc, FX_EXTRA, s)) != NULL) {
			extra_left = f->arg;
		}
		if ((f = fault_at(sc, FX_EXTRA_NOW, s)) != NULL) {
			extra_now_left = f->arg;
		}
		if ((f = fault_at(sc, FX_SKIP, s)) != NULL) {
			skip_left += f->arg;
		}
		if ((f = fault_at(sc, FX_EARLY, s)) != NULL) {
			skip_left += f->arg;
			sc->early_done++;
		}
		if ((f = fault_at(sc, FX_SKIPPAY, s)) != NULL) {
			skippay_left = f->arg * (int)ABISA_V1_FRAMES_PER_WINDOW * sc->n;
		}
		if ((f = fault_at(sc, FX_FREEZE, s)) != NULL) {
			freeze_until = s + f->arg;
		}
		while (suspend_left == 0 && qn < sc->q) {
			struct item *it = &queue[qn];
			bool boundary = b.window == 0 && b.frame_in_window == 0;

			if (extra_now_left > 0 || (extra_left > 0 && boundary)) {
				it->type = AIR_EXTRA;
				it->ord = 0xFFFFFFu;
				for (uint8_t i = 0; i < sc->nb; i++) {
					frame_data(sc, 900000u + (uint32_t)s * 16u + (uint32_t)qn, i,
						   true, it->data[i]);
				}
				if (extra_now_left > 0) {
					extra_now_left--;
				} else {
					extra_left--;
				}
				qn++;
				continue;
			}
			struct abisa_buf bufs[ABISA_MAX_BIS];

			it->type = AIR_FRAME;
			it->ord = ord;
			for (uint8_t i = 0; i < sc->nb; i++) {
				frame_data(sc, ord, i, false, it->data[i]);
				bufs[i].p = it->data[i];
				bufs[i].len = SDU;
			}
			int done = hash_off ? 0 : abisa_builder_push(&b, ord, bufs);

			ord++;
			if (done == 1) {
				struct abisa_unsigned u;

				abisa_builder_take(&b, &u);
				g_first_of_ctr[u.counter] = (int32_t)u.first_frame;
				if (skippay_left == 0) {
					if (wq_n == (int)(sizeof(wq) / sizeof(wq[0]))) {
						/* never written: replaced */
						memmove(wq, wq + 1, (size_t)(wq_n - 1) * sizeof(wq[0]));
						memmove(wq_due, wq_due + 1, (size_t)(wq_n - 1) * sizeof(wq_due[0]));
						wq_n--;
					}
					wq[wq_n] = u;
					wq_due[wq_n] = s + 1 + wdelay;
					if (sc->write_jitter > 0) {
						wq_due[wq_n] += (int)(rnd(sc) % (unsigned int)(sc->write_jitter + 1));
					}
					wq_n++;
				}
			}
			/* faults on this frame, after hashing */
			if (fault_at(sc, FX_ALTER, s) != NULL || fault_active(sc, FX_ALTER_RUN, s)) {
				it->data[0][7] ^= 0x5A;
				if (it->ord < MAXS) {
					g_altered[it->ord] = 1;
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
			qn++;
		}
		/* ---- PA write ---- */
		if (wq_n > 0 && s >= wq_due[0] && s - last_write >= sc->write_spacing &&
		    (freeze_until < 0 || s >= freeze_until)) {
			uint8_t ad[ABISA_MAX_AD_SIZE];
			int lag = 0;
			int as = air_slot_of[wq[0].newest_frame % MAXS];

			if (as >= 0 && as < s) {
				lag = aired_cum[s - 1] - aired_cum[as];
			}
			lag += sc->lag_bias;
			if (lag < 0) {
				lag = 0;
			}
			size_t len = abisa_builder_finalize(
				&b, &wq[0], BID, 5000u + (uint32_t)s / 100u,
				(uint16_t)((sc->lag_on ? ABISA_LAG_PRESENT : 0) | (lag & 0x7FFF)), ad,
				sizeof(ad));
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
			if (sc->verbose) {
				printf("  slot %d WRITE c=%u (frames %u-%u)\n", s, wq[0].counter,
				       wq[0].first_frame, wq[0].newest_frame);
			}
			memmove(wq, wq + 1, (size_t)(wq_n - 1) * sizeof(wq[0]));
			memmove(wq_due, wq_due + 1, (size_t)(wq_n - 1) * sizeof(wq_due[0]));
			wq_n--;
		} else if (wq_n > 0 && freeze_until >= 0 && s < freeze_until) {
			wq_n = 0; /* completed during the freeze: never written */
		}
		if (hash_off) {
			pa_len = put_base(pa);
			pa_len += abisa_wire_placeholder(ABISA_VERSION_1, sc->nb, sc->n,
							 pa + pa_len, sizeof(pa) - pa_len);
		}
		/* What the PA carries now, for a channel that delays it. */
		if (pa_hist_n == 0 || pa_hist[(pa_hist_n - 1) % 64].len != pa_len ||
		    memcmp(pa_hist[(pa_hist_n - 1) % 64].d, pa, pa_len) != 0) {
			pa_hist[pa_hist_n % 64].slot = s;
			pa_hist[pa_hist_n % 64].len = pa_len;
			memcpy(pa_hist[pa_hist_n % 64].d, pa, pa_len);
			pa_hist_n++;
		}
		/* ---- air ---- */
		if (late_left == 0 && (f = fault_at(sc, FX_LATE, s)) != NULL) {
			late_left = f->arg;
			sc->late_done++;
		}
		if ((f = fault_at(sc, FX_MUTE, s)) != NULL) {
			mute_left = f->arg;
		}
		if (suspend_left > 0 && qn == 0) {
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
				if (mute_left > 0) {
					air_type[s] = AIR_EMPTY; /* hashed frame replaced by an empty event */
					mute_left--;
				}
			}
			memmove(queue, queue + 1, (size_t)(qn - 1) * sizeof(queue[0]));
			qn--;
		}
		aired_cum[s] = (s > 0 ? aired_cum[s - 1] : 0) + (air_type[s] != AIR_EMPTY);

		/* ---- receiver ---- */
		if ((f = fault_at(sc, FX_SEQJUMP, s)) != NULL) {
			seq_off = (uint16_t)(seq_off + f->arg);
		}
		if (s == sc->join) {
			abisa_verifier_start(v, &st, (int64_t)s * 10000);
		}
		if ((f = fault_at(sc, FX_REJOIN, s)) != NULL) {
			abisa_verifier_stop(v, (int64_t)s * 10000);
			rejoin_at = s + f->arg;
		}
		if (s == rejoin_at) {
			abisa_verifier_start(v, &st, (int64_t)s * 10000);
			rejoin_at = -1;
		}
		if (s >= sc->join && rejoin_at < 0) {
			int64_t t0 = (int64_t)s * 10000;
			bool pa_out = (s >= sc->burst_at && s < sc->burst_at + sc->burst_len) ||
				      (s >= sc->pa_burst_at && s < sc->pa_burst_at + sc->pa_burst_len) ||
				      fault_active(sc, FX_PALOSE, s) != NULL;
			int rs = s - sc->sdu_delay;
			const uint8_t *dpa = pa;
			size_t dlen = pa_len;

			/* A channel delaying the PA: what it carried padelay slots ago. */
			for (int i = pa_hist_n - 1; padelay > 0 && i >= 0 && i >= pa_hist_n - 64; i--) {
				dpa = pa_hist[i % 64].d;
				dlen = pa_hist[i % 64].len;
				if (pa_hist[i % 64].slot <= s - padelay) {
					break;
				}
			}

			while (next_pa < t0 + 3000) {
				if (!pa_out && !chance(sc, sc->pa_loss)) {
					abisa_rx_pa(v, dpa, dlen, next_pa);
				}
				next_pa += sc->pa_interval_us;
			}
			if (rs >= sc->join) {
				bool burst = rs >= sc->burst_at && rs < sc->burst_at + sc->burst_len;

				for (uint8_t i = 0; i < sc->nb; i++) {
					double p = sc->sdu_loss_bis[i] > 0 ? sc->sdu_loss_bis[i]
									    : sc->sdu_loss;
					bool out = sc->bis_out_len > 0 && i == sc->bis_out &&
						   rs >= sc->bis_out_at &&
						   rs < sc->bis_out_at + sc->bis_out_len;
					enum abisa_sdu_status ss =
						air_type[rs] == AIR_EMPTY
							? (sc->empty_as_lost ? ABISA_SDU_LOST
									     : ABISA_SDU_EMPTY)
							: ABISA_SDU_VALID;

					if (burst || out || chance(sc, p) ||
					    fault_active(sc, FX_RXLOSE, rs) != NULL) {
						ss = ABISA_SDU_LOST;
					}
					abisa_rx_sdu(v, i, (uint16_t)(rs + seq_off), true,
						    sc->ts_base + (uint32_t)rs * 10000u, ss,
						    air_data[rs][i], SDU, t0 + 3000);
				}
			}
			while (next_pa < t0 + 10000) {
				if (!pa_out && !chance(sc, sc->pa_loss)) {
					abisa_rx_pa(v, dpa, dlen, next_pa);
				}
				next_pa += sc->pa_interval_us;
			}
			abisa_rx_tick(v, t0 + 9000);
		}
	}
	abisa_verifier_stop(v, (int64_t)sc->end * 10000);
	sc->first_ok_us = abisa_verifier_counts(v)->first_ok_us;
}

static void scen_init(struct scen *sc)
{
	memset(sc, 0, sizeof(*sc));
	sc->nb = 1;
	sc->n = 4;
	sc->period = 50;
	sc->burst = 20;
	sc->lag_on = true;
	sc->write_spacing = 10;
	sc->first_counter = 1000;
	sc->q = 2;
	sc->pa_phase_us = 36000; /* slot 3 + 6ms, like test_verifier.c */
	sc->pa_interval_us = 100000;
	sc->join = 50;
	sc->end = 1500;
	sc->rng = 12345;
	sc->burst_at = -1;
	sc->pa_burst_at = -1;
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

static void print_alerts(const struct scen *sc, const char *label)
{
	fprintf(stderr, "    %s: %d alert(s):", label, total_alerts(sc));
	for (int i = 0; i < sc->nalog; i++) {
		fprintf(stderr, " [%s slot=%d c=%d w=%d n=%d]", abisa_alert_str(sc->alog[i].alert),
			sc->alog[i].slot, sc->alog[i].counter, sc->alog[i].window,
			sc->alog[i].frames);
	}
	fprintf(stderr, "\n");
}

/* Runs sc and returns the number of alerts; prints them if any. */
static int run_clean(struct scen *sc, const char *label)
{
	run(sc);
	if (total_alerts(sc) != 0) {
		print_alerts(sc, label);
	}
	return total_alerts(sc);
}

static int tamper_alerts(const struct scen *sc)
{
	return sc->alerts[ABISA_ALERT_ALTERED] + sc->alerts[ABISA_ALERT_EXTRA_FRAMES] +
	       sc->alerts[ABISA_ALERT_MISSING_FRAMES] + sc->alerts[ABISA_ALERT_UNPLACEABLE] +
	       sc->alerts[ABISA_ALERT_FROZEN_PA] + sc->alerts[ABISA_ALERT_REPLAY];
}

/* Append to a bounded string. */
static size_t app(char *buf, size_t size, size_t len, const char *fmt, ...)
	__attribute__((format(printf, 4, 5)));
static size_t app(char *buf, size_t size, size_t len, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (len + 1 >= size) {
		return len;
	}
	va_start(ap, fmt);
	n = vsnprintf(buf + len, size - len, fmt, ap);
	va_end(ap);
	if (n < 0) {
		return len;
	}
	return len + (size_t)n >= size ? size - 1 : len + (size_t)n;
}

/* ====================================================================== */
/* Exploration sweeps (not run by ctest): print what each parameter does.  */
/* ====================================================================== */

static void sweep_pairs(void)
{
	static const struct {
		int k1, a1, k2, a2;
		const char *name;
	} combos[] = {
		{FX_EARLY, 1, FX_EARLY, 1, "E1 E1"}, {FX_EARLY, 1, FX_EARLY, 2, "E1 E2"},
		{FX_EARLY, 2, FX_EARLY, 1, "E2 E1"}, {FX_EARLY, 2, FX_EARLY, 2, "E2 E2"},
		{FX_EARLY, 1, FX_LATE, 1, "E1 L1"},  {FX_LATE, 1, FX_EARLY, 1, "L1 E1"},
		{FX_EARLY, 2, FX_LATE, 2, "E2 L2"},  {FX_LATE, 2, FX_EARLY, 2, "L2 E2"},
		{FX_LATE, 1, FX_LATE, 1, "L1 L1"},   {FX_LATE, 2, FX_LATE, 2, "L2 L2"},
	};
	static const int seps[] = {2, 5, 8, 10, 15, 20};

	for (unsigned int c = 0; c < sizeof(combos) / sizeof(combos[0]); c++) {
		for (unsigned int si = 0; si < sizeof(seps) / sizeof(seps[0]); si++) {
			int bad = 0;
			char where[1024];
			size_t wl = 0;

			where[0] = 0;
			for (int ph = 0; ph < 20; ph++) {
				struct scen sc;

				scen_init(&sc);
				sc.end = 1100;
				add_fault(&sc, combos[c].k1, 700 + ph, combos[c].a1);
				add_fault(&sc, combos[c].k2, 700 + ph + seps[si], combos[c].a2);
				run(&sc);
				if (total_alerts(&sc) != 0) {
					bad++;
					wl = app(where, sizeof(where), wl, " %d:%s",
							       ph, abisa_alert_str(sc.alog[0].alert));
				}
			}
			printf("%s sep %2d: %2d/20 phases alert%s\n", combos[c].name, seps[si], bad,
			       where);
		}
	}
}

static void sweep_single(void)
{
	for (int kind = 0; kind < 4; kind++) {
		int bad = 0;
		char where[1024];
		size_t wl = 0;

		where[0] = 0;
		for (int ph = 0; ph < 20; ph++) {
			struct scen sc;

			scen_init(&sc);
			sc.end = 1100;
			add_fault(&sc, kind < 2 ? FX_EARLY : FX_LATE, 700 + ph, 1 + kind % 2);
			run(&sc);
			if (total_alerts(&sc) != 0) {
				bad++;
				wl = app(where, sizeof(where), wl, " %d:%s", ph,
						       abisa_alert_str(sc.alog[0].alert));
			}
		}
		printf("%s%d alone: %d/20 phases alert%s\n", kind < 2 ? "E" : "L", 1 + kind % 2,
		       bad, where);
	}
}

static void sweep_suspend(void)
{
	for (int len = 1; len <= 12; len++) {
		int bad = 0;
		char where[1024];
		size_t wl = 0;

		where[0] = 0;
		for (int ph = 0; ph < 20; ph++) {
			for (int eal = 0; eal < 2; eal++) {
				struct scen sc;

				scen_init(&sc);
				sc.end = 1100;
				sc.empty_as_lost = eal;
				add_fault(&sc, FX_SUSPEND, 700 + ph, len);
				run(&sc);
				if (total_alerts(&sc) != 0) {
					bad++;
					wl = app(where, sizeof(where), wl,
							       " %d%s:%s", ph, eal ? "L" : "",
							       abisa_alert_str(sc.alog[0].alert));
				}
			}
		}
		printf("suspend %2d: %2d/40 alert%s\n", len, bad, where);
	}
}

static void sweep_lag(void)
{
	for (int bias = -30; bias <= 30; bias += 2) {
		for (int lag_on = 1; lag_on >= 0; lag_on--) {
			struct scen sc;

			if (!lag_on && bias != 0) {
				continue;
			}
			scen_init(&sc);
			sc.end = 1500;
			sc.lag_on = lag_on;
			sc.lag_bias = bias;
			add_fault(&sc, FX_SUSPEND, 900, 30);
			run(&sc);
			printf("lag %s bias %+3d: alerts %d (%s) ok %d first_ok %lld\n",
			       lag_on ? "on " : "off", bias, total_alerts(&sc),
			       sc.nalog ? abisa_alert_str(sc.alog[0].alert) : "-", sc.results[ABISA_H_OK],
			       (long long)sc.first_ok_us);
		}
	}
}

static void sweep_tone(void)
{
	/* A tone between frames 400 and 900; a slip during it; varied audio after. */
	static const int kinds[] = {FX_NONE, FX_LATE, FX_LATE, FX_EARLY, FX_EARLY};
	static const int args[] = {0, 1, 2, 1, 2};

	for (unsigned int k = 0; k < 5; k++) {
		for (int lag_on = 1; lag_on >= 0; lag_on--) {
			for (int join_in_tone = 0; join_in_tone < 2; join_in_tone++) {
				struct scen sc;

				scen_init(&sc);
				sc.end = 1400;
				sc.lag_on = lag_on;
				sc.tone_from = 400;
				sc.tone_to = 900;
				sc.join = join_in_tone ? 500 : 50;
				if (kinds[k] != FX_NONE) {
					add_fault(&sc, kinds[k], 700, args[k]);
				}
				run(&sc);
				printf("tone, %s%d, lag %s, join %s: alerts %d (%s)\n",
				       kinds[k] == FX_LATE ? "late " : kinds[k] == FX_EARLY ? "early " : "none ",
				       args[k], lag_on ? "on " : "off",
				       join_in_tone ? "in tone" : "before ", total_alerts(&sc),
				       sc.nalog ? abisa_alert_str(sc.alog[0].alert) : "-");
			}
		}
	}
}

/* Burst + silence audio (like the simulator's 500ms pattern): slips at every phase. */
static void sweep_burst(void)
{
	static const struct {
		int k1, a1, k2, a2;
		const char *name;
	} combos[] = {
		{FX_LATE, 1, FX_NONE, 0, "L1"},       {FX_LATE, 2, FX_NONE, 0, "L2"},
		{FX_EARLY, 1, FX_NONE, 0, "E1"},      {FX_EARLY, 2, FX_NONE, 0, "E2"},
		{FX_LATE, 1, FX_LATE, 1, "L1 L1"},    {FX_LATE, 1, FX_EARLY, 1, "L1 E1"},
		{FX_EARLY, 1, FX_LATE, 1, "E1 L1"},   {FX_LATE, 2, FX_LATE, 1, "L2 L1"},
		{FX_EARLY, 1, FX_EARLY, 1, "E1 E1"},  {FX_SUSPEND, 3, FX_NONE, 0, "S3"},
		{FX_SUSPEND, 30, FX_NONE, 0, "S30"},
	};
	static const int seps[] = {0, 30, 80, 150, 300};

	for (unsigned int c = 0; c < sizeof(combos) / sizeof(combos[0]); c++) {
		for (unsigned int si = 0; si < sizeof(seps) / sizeof(seps[0]); si++) {
			int bad = 0, runs = 0;
			char where[1024];
			size_t wl = 0;

			if ((combos[c].k2 == FX_NONE) != (seps[si] == 0)) {
				continue;
			}
			where[0] = 0;
			for (int ph = 0; ph < 100; ph++) {
				struct scen sc;

				scen_init(&sc);
				sc.audio = AUDIO_BURST;
				sc.end = 1700;
				add_fault(&sc, combos[c].k1, 1000 + ph, combos[c].a1);
				if (combos[c].k2 != FX_NONE) {
					add_fault(&sc, combos[c].k2, 1000 + ph + seps[si], combos[c].a2);
				}
				run(&sc);
				runs++;
				if (total_alerts(&sc) != 0) {
					bad++;
					wl = app(where, sizeof(where), wl, " %d:%s", ph,
						 abisa_alert_str(sc.alog[0].alert));
				}
			}
			printf("burst %-6s sep %3d: %3d/%d phases alert%s\n", combos[c].name, seps[si],
			       bad, runs, where);
		}
	}
}

/* Follow-up attacks: print what is missed. */
static void sweep_attack(void)
{
	/* A1: an altered frame, and one SDU lost by the receiver d slots after it. */
	for (int d = 1; d <= 12; d++) {
		int missed = 0;
		char where[512];
		size_t wl = 0;

		where[0] = 0;
		for (int ph = 0; ph < 20; ph++) {
			struct scen sc;

			scen_init(&sc);
			sc.end = 1200;
			add_fault(&sc, FX_ALTER, 1000 + ph, 0);
			add_fault(&sc, FX_RXLOSE, 1002 + ph + d, 1);
			run(&sc);
			if (tamper_alerts(&sc) == 0) {
				missed++;
				wl = app(where, sizeof(where), wl, " %d", ph);
			}
		}
		printf("A1 alter + lost SDU %2d slots later: missed %2d/20 phases:%s\n", d, missed, where);
	}
	/* A2: burst audio; one SDU lost in the silence; the next cycle's first window altered. */
	for (int d = 3; d <= 30; d += 3) {
		int missed = 0;
		char where[512];
		size_t wl = 0;

		where[0] = 0;
		for (int m = 21; m < 27; m++) {
			struct scen sc;

			scen_init(&sc);
			sc.audio = AUDIO_BURST;
			sc.end = 1700;
			add_fault(&sc, FX_ALTER_RUN, 50 * m - 2, 5);
			add_fault(&sc, FX_RXLOSE, 50 * m - d, 1);
			run(&sc);
			if (tamper_alerts(&sc) == 0) {
				missed++;
				wl = app(where, sizeof(where), wl, " m%d", m);
			}
		}
		printf("A2 burst: lost SDU %2d slots before an altered first window: missed %d/6:%s\n", d,
		       missed, where);
	}
	/* B: 10 extra frames at a payload boundary, one SDU lost d slots after the fault. */
	for (int d = -1; d <= 40; d += 3) {
		struct scen sc;

		scen_init(&sc);
		sc.end = 1300;
		add_fault(&sc, FX_EXTRA, 1000, 10);
		if (d >= 0) {
			add_fault(&sc, FX_RXLOSE, 1000 + d, 1);
		}
		run(&sc);
		printf("B extra 10, lost SDU at +%2d: extra alerts %d, any tamper %d, gap infos %d\n", d,
		       sc.alerts[ABISA_ALERT_EXTRA_FRAMES], tamper_alerts(&sc), sc.infos[ABISA_INFO_GAP]);
	}
	/* C: lag stamped too high by a lot (frames_ready shortcut, wide fallback). */
	for (int b = 14; b <= 70; b += 8) {
		struct scen sc;

		scen_init(&sc);
		sc.end = 2000;
		sc.lag_bias = b;
		add_fault(&sc, FX_SUSPEND, 1000, 40);
		run(&sc);
		printf("C lag +%2d: alerts %d (%s) ok %d first_ok %lld lag_mismatch %d\n", b,
		       total_alerts(&sc), sc.nalog ? abisa_alert_str(sc.alog[0].alert) : "-",
		       sc.results[ABISA_H_OK], (long long)sc.first_ok_us, sc.infos[ABISA_INFO_LAG_MISMATCH]);
	}
}

/* Attacks on committed-tamper contradictions, start_over, fresh re-acquisition. */
static void sweep_attack3(void)
{
	/* B1: burst audio, the last burst window (frames 15-19 of a cycle) altered. */
	{
		int missed = 0, unres = 0;
		char where[256];
		size_t wl = 0;

		where[0] = 0;
		for (int m = 21; m < 31; m++) {
			struct scen sc;

			scen_init(&sc);
			sc.audio = AUDIO_BURST;
			sc.end = 1900;
			add_fault(&sc, FX_ALTER_RUN, 50 * m + 14, 5);
			run(&sc);
			if (tamper_alerts(&sc) == 0) {
				missed++;
				unres += sc.results[ABISA_H_UNRESOLVED];
				wl = app(where, sizeof(where), wl, " m%d", m);
			}
		}
		printf("B1 burst, last burst window altered: missed %d/10 (unresolved %d):%s\n", missed,
		       unres, where);
	}
	/* B2: varied audio, then silence of L slots; the last window before it altered. */
	for (int len = 30; len <= 150; len += 30) {
		int missed = 0;

		for (int ph = 0; ph < 10; ph++) {
			struct scen sc;
			int t0 = 1000 + 2 * ph;

			scen_init(&sc);
			sc.end = 1500;
			sc.tone_from = t0;
			sc.tone_to = t0 + len;
			add_fault(&sc, FX_ALTER_RUN, t0 - 6, 5);
			run(&sc);
			missed += tamper_alerts(&sc) == 0;
		}
		printf("B2 last 5 frames before %3d slots of silence altered: missed %d/10\n", len, missed);
	}
	/* A1: burst audio, n hashed frames never sent, at every phase of the 100-frame cycle. */
	for (int n = 3; n <= 20; n += (n < 5 ? 2 : (n < 12 ? 4 : 8))) {
		int missed = 0;
		char where[512];
		size_t wl = 0;

		where[0] = 0;
		for (int ph = 0; ph < 100; ph += 3) {
			struct scen sc;

			scen_init(&sc);
			sc.audio = AUDIO_BURST;
			sc.end = 1500;
			add_fault(&sc, FX_SKIP, 1000 + ph, n);
			run(&sc);
			if (sc.alerts[ABISA_ALERT_MISSING_FRAMES] + sc.alerts[ABISA_ALERT_ALTERED] +
				    sc.alerts[ABISA_ALERT_UNPLACEABLE] == 0) {
				missed++;
				wl = app(where, sizeof(where), wl, " %d", ph);
			}
		}
		printf("A1 burst, skip %2d: missed %2d/34 phases:%s\n", n, missed, where);
	}
	/* A2: frames skipped during a 3.5 s PA outage (the trellis can't span it: valid == 0). */
	for (int audio = 0; audio < 2; audio++) {
		for (int n = 3; n <= 12; n += 3) {
			struct scen sc;

			scen_init(&sc);
			sc.audio = audio ? AUDIO_BURST : AUDIO_VARIED;
			sc.end = 2000;
			sc.pa_burst_at = 900;
			sc.pa_burst_len = 350;
			add_fault(&sc, FX_SKIP, 1100, n);
			run(&sc);
			printf("A2 %s, skip %2d during a 3.5 s PA outage: missing %d altered %d unplaceable %d\n",
			       audio ? "burst " : "varied", n, sc.alerts[ABISA_ALERT_MISSING_FRAMES],
			       sc.alerts[ABISA_ALERT_ALTERED], sc.alerts[ABISA_ALERT_UNPLACEABLE]);
		}
	}
	/* A3: unanchored (rejoin in silence), then every frame altered, with SDU loss. */
	for (int lossi = 0; lossi < 4; lossi++) {
		static const double loss[] = {0.0, 0.02, 0.05, 0.10};
		struct scen sc;

		scen_init(&sc);
		sc.audio = AUDIO_BURST;
		sc.end = 2500;
		sc.join = 1025; /* in the silence */
		sc.sdu_loss = loss[lossi];
		add_fault(&sc, FX_ALTER_RUN, 1100, 1300);
		run(&sc);
		printf("A3 join in silence, then all altered, loss %.2f: tamper alerts %d, first at slot %d\n",
		       loss[lossi], tamper_alerts(&sc), sc.nalog ? sc.alog[0].slot : -1);
	}
}

/* Attacks on pend_ref/measure_pending, via_wide, lag absent. */
static void sweep_attack4(void)
{
	/* P: varied audio, 4 s of silence; slips inside it; a late slip first (a contradiction
	 * in silence, so the re-anchor lands on a non-distinctive candidate: pend_ref). */
	static const struct {
		int k[3], a[3];
		const char *name;
	} pc[] = {
		{{FX_LATE, FX_EARLY, FX_NONE}, {2, 2, 0}, "L2 E2"},
		{{FX_LATE, FX_EARLY, FX_EARLY}, {2, 2, 2}, "L2 E2 E2"},
		{{FX_EARLY, FX_EARLY, FX_NONE}, {2, 1, 0}, "E2 E1"},
		{{FX_LATE, FX_LATE, FX_EARLY}, {1, 1, 2}, "L1 L1 E2"},
		{{FX_SUSPEND, FX_EARLY, FX_NONE}, {3, 2, 0}, "S3 E2"},
	};
	for (unsigned int i = 0; i < sizeof(pc) / sizeof(pc[0]); i++) {
		int alarms = 0;
		char where[256];
		size_t wl = 0;

		where[0] = 0;
		for (int ph = 0; ph < 10; ph++) {
			struct scen sc;

			scen_init(&sc);
			sc.end = 2000;
			sc.tone_from = 900;
			sc.tone_to = 1300;
			for (int j = 0; j < 3; j++) {
				if (pc[i].k[j] != FX_NONE) {
					add_fault(&sc, pc[i].k[j], 950 + 100 * j + 7 * ph, pc[i].a[j]);
				}
			}
			run(&sc);
			if (total_alerts(&sc) != 0) {
				alarms++;
				wl = app(where, sizeof(where), wl, " %d:%s", ph,
					 abisa_alert_str(sc.alog[0].alert));
			}
		}
		printf("P silence 4 s, %-9s: alarms %d/10%s\n", pc[i].name, alarms, where);
	}
	/* W: burst audio; hashing off then on (a segment break); the first payloads after
	 * hash-on altered. The lag window fails, the wide window holds the previous period. */
	for (int lag_on = 1; lag_on >= 0; lag_on--) {
		for (int off = 0; off < 40; off += 8) {
			struct scen sc;

			scen_init(&sc);
			sc.audio = AUDIO_BURST;
			sc.lag_on = lag_on;
			sc.end = 1600;
			add_fault(&sc, FX_HASHOFF, 1000, 0);
			add_fault(&sc, FX_HASHOFF, 1100 + off, 0);
			add_fault(&sc, FX_ALTER_RUN, 1100 + off, 25);
			run(&sc);
			printf("W burst, lag %s, alter 25 frames at hash-on +%2d: tamper alerts %d, ok %d, "
			       "lag_mismatch %d\n",
			       lag_on ? "on " : "off", off, tamper_alerts(&sc), sc.results[ABISA_H_OK],
			       sc.infos[ABISA_INFO_LAG_MISMATCH]);
		}
	}
	/* L: burst audio with the lag field absent: benign slips and suspends at every phase. */
	{
		static const int kinds[] = {FX_EARLY, FX_EARLY, FX_LATE, FX_LATE, FX_SUSPEND};
		static const int args[] = {1, 2, 1, 2, 3};

		for (unsigned int k = 0; k < 5; k++) {
			int bad = 0;
			char where[512];
			size_t wl = 0;

			where[0] = 0;
			for (int ph = 0; ph < 100; ph += 3) {
				struct scen sc;

				scen_init(&sc);
				sc.audio = AUDIO_BURST;
				sc.lag_on = false;
				sc.end = 1700;
				add_fault(&sc, kinds[k], 1000 + ph, args[k]);
				run(&sc);
				if (total_alerts(&sc) != 0) {
					bad++;
					wl = app(where, sizeof(where), wl, " %d:%s", ph,
						 abisa_alert_str(sc.alog[0].alert));
				}
			}
			printf("L burst, lag absent, fault %d/%d: alarms %d/34%s\n", kinds[k], args[k], bad,
			       where);
		}
	}
	/* M: burst audio, lag absent: one payload's frames altered (the period copy fits). */
	for (int lag_on = 1; lag_on >= 0; lag_on--) {
		int missed = 0;

		for (int m = 21; m < 27; m++) {
			struct scen sc;

			scen_init(&sc);
			sc.audio = AUDIO_BURST;
			sc.lag_on = lag_on;
			sc.end = 1700;
			add_fault(&sc, FX_ALTER_RUN, 50 * m - 1, 20);
			run(&sc);
			missed += tamper_alerts(&sc) == 0;
		}
		printf("M burst, lag %s, 20 frames of one burst altered: missed %d/6\n",
		       lag_on ? "on " : "off", missed);
	}
}

/* Soft lag (lag field absent) when the broadcaster's write delay changes,
 * alone or with a segment break or an audio gap at the same time; and a channel that
 * delays the PA (lag on and off). */
static void sweep_soft(void)
{
	static const struct {
		int audio, period;
		const char *name;
	} au[] = {
		{AUDIO_VARIED, 50, "varied"},
		{AUDIO_PATTERN, 30, "pattern30"},
		{AUDIO_PATTERN, 50, "pattern50"},
		{AUDIO_BURST, 50, "burst"},
	};
	static const int deltas[] = {0, -40, -25, -15, -8, 8, 15, 25, 40, 55};
	static const char *const evn[] = {"alone", "hashoff", "suspend"};

	for (unsigned int a = 0; a < sizeof(au) / sizeof(au[0]); a++) {
		for (int e = 0; e < 3; e++) {
			for (unsigned int di = 0; di < sizeof(deltas) / sizeof(deltas[0]); di++) {
				int bad = 0, fok = 0, okc = 0, unres = 0;
				char where[256];
				size_t wl = 0;
				const int d = deltas[di];
				const int w0 = d < 0 ? -d : 0;

				where[0] = 0;
				for (int ph = 0; ph < 20; ph += 4) {
					struct scen sc;

					scen_init(&sc);
					sc.audio = au[a].audio;
					sc.period = au[a].period;
					sc.lag_on = false;
					sc.end = 1800;
					sc.write_delay = w0;
					add_fault(&sc, FX_WDELAY, 1000 + ph, w0 + d);
					if (e == 1) {
						add_fault(&sc, FX_HASHOFF, 1000 + ph, 0);
						add_fault(&sc, FX_HASHOFF, 1030 + ph, 0);
					} else if (e == 2) {
						add_fault(&sc, FX_SUSPEND, 1000 + ph, 10);
					}
					run(&sc);
					okc += sc.results[ABISA_H_OK];
					unres += sc.results[ABISA_H_UNRESOLVED];
					fok += sc.false_ok;
					if (total_alerts(&sc) != 0) {
						bad++;
						wl = app(where, sizeof(where), wl, " %d:%s", ph,
							 abisa_alert_str(sc.alog[0].alert));
					}
				}
				printf("soft %-9s %-7s delay %3d -> %3d: alarms %d/5 false_ok %d ok %d "
				       "unres %d%s\n",
				       au[a].name, evn[e], w0, w0 + d, bad, fok, okc, unres, where);
			}
		}
	}
	for (unsigned int a = 0; a < sizeof(au) / sizeof(au[0]); a++) {
		for (int lag_on = 1; lag_on >= 0; lag_on--) {
			for (int d = 0; d <= 60; d += (d < 10 ? 5 : 10)) {
				int bad = 0, fok = 0, okc = 0;
				char where[256];
				size_t wl = 0;

				where[0] = 0;
				for (int ph = 0; ph < 20; ph += 4) {
					struct scen sc;

					scen_init(&sc);
					sc.audio = au[a].audio;
					sc.period = au[a].period;
					sc.lag_on = lag_on;
					sc.end = 1800;
					add_fault(&sc, FX_PADELAY, 1000 + ph, d);
					run(&sc);
					okc += sc.results[ABISA_H_OK];
					fok += sc.false_ok;
					if (total_alerts(&sc) != 0) {
						bad++;
						wl = app(where, sizeof(where), wl, " %d:%s", ph,
							 abisa_alert_str(sc.alog[0].alert));
					}
				}
				printf("padelay %-9s lag %s %2d: alarms %d/5 false_ok %d ok %d%s\n",
				       au[a].name, lag_on ? "on " : "off", d, bad, fok, okc, where);
			}
		}
	}
}

/*
 * Tentative (wide-window) placements after a segment break in periodic audio.
 * T1: one frame altered in each of the first K payloads after hashing comes back on,
 * at offset o in the payload, so that the lag window fails for each and the copy a
 * period earlier fits; PA loss widens the wide window. T2: the first 1-2 frames of the
 * first payload after the break altered, in burst audio's silence (a start shift or an
 * early slip at acquisition may dodge them).
 */
static void sweep_tent(void)
{
	static const int periods[] = {40, 50, 60, 70, 75};

	for (unsigned int pi = 0; pi < sizeof(periods) / sizeof(periods[0]); pi++) {
		for (int K = 1; K <= 4; K++) {
			for (int pl = 0; pl < 2; pl++) {
				int missed = 0, fok = 0, runs = 0, okc = 0;
				char where[512];
				size_t wl = 0;

				where[0] = 0;
				for (int off = 0; off < 20; off += 5) {
					for (int o = 0; o < 20; o += 4) {
						struct scen sc;
						const int H = 1100 + off;

						scen_init(&sc);
						sc.audio = AUDIO_PATTERN;
						sc.period = periods[pi];
						sc.end = 1700;
						sc.pa_loss = pl ? 0.3 : 0;
						add_fault(&sc, FX_HASHOFF, 1000, 0);
						add_fault(&sc, FX_HASHOFF, H, 0);
						for (int k = 0; k < K; k++) {
							/* payload 0's frame in its last part, so a
							 * later payload's earlier copy avoids it */
							int oo = k == 0 ? 10 + o / 2 : o;

							add_fault(&sc, FX_ALTER, H + 20 * k + oo, 0);
						}
						run(&sc);
						runs++;
						okc += sc.results[ABISA_H_OK];
						fok += sc.false_ok;
						if (tamper_alerts(&sc) == 0 || sc.false_ok > 0) {
							missed += tamper_alerts(&sc) == 0;
							wl = app(where, sizeof(where), wl, " %d/%d:%s%d",
								 off, o,
								 tamper_alerts(&sc) ? "fok" : "miss",
								 sc.false_ok);
						}
					}
				}
				printf("T1 pattern%d lag on, K=%d%s: missed %d/%d false_ok %d ok %d%s\n",
				       periods[pi], K, pl ? " pa_loss 0.3" : "", missed, runs, fok, okc,
				       where);
			}
		}
	}
	for (int lag_on = 1; lag_on >= 0; lag_on--) {
		for (int len = 1; len <= 2; len++) {
			int missed = 0, fok = 0, runs = 0;
			char where[768];
			size_t wl = 0;

			where[0] = 0;
			for (int H = 1100; H < 1150; H += 2) {
				struct scen sc;

				scen_init(&sc);
				sc.audio = AUDIO_BURST;
				sc.lag_on = lag_on;
				sc.end = 1600;
				add_fault(&sc, FX_HASHOFF, 1000, 0);
				add_fault(&sc, FX_HASHOFF, H, 0);
				add_fault(&sc, FX_ALTER_RUN, H, len);
				run(&sc);
				runs++;
				fok += sc.false_ok;
				if (tamper_alerts(&sc) == 0) {
					missed++;
					wl = app(where, sizeof(where), wl, " %d:%d", H, sc.false_ok);
				}
			}
			printf("T2 burst lag %s, first %d frame(s) after hash-on altered: missed %d/%d "
			       "false_ok %d (H:false_ok)%s\n",
			       lag_on ? "on " : "off", len, missed, runs, fok, where);
		}
	}
}

/*
 * Benign hidden slips (and SDU loss, which makes matches non-distinctive)
 * in repetitive audio, for the keep-the-prediction rule: alarms per combination.
 */
static void sweep_keep(void)
{
	static const struct {
		int k1, a1, k2, a2;
		const char *name;
	} combos[] = {
		{FX_EARLY, 2, FX_EARLY, 1, "E2 E1"},   {FX_EARLY, 2, FX_EARLY, 2, "E2 E2"},
		{FX_LATE, 2, FX_EARLY, 2, "L2 E2"},    {FX_LATE, 3, FX_NONE, 0, "L3"},
		{FX_LATE, 3, FX_EARLY, 2, "L3 E2"},    {FX_SUSPEND, 2, FX_EARLY, 2, "S2 E2"},
		{FX_SUSPEND, 3, FX_LATE, 2, "S3 L2"},  {FX_EARLY, 1, FX_LATE, 2, "E1 L2"},
		{FX_SUSPEND, 1, FX_NONE, 0, "S1"},     {FX_SUSPEND, 5, FX_NONE, 0, "S5"},
	};
	static const int seps[] = {12, 60, 150};
	static const char *const aun[] = {"silence", "burst", "pattern50"};

	for (int a = 0; a < 3; a++) {
		for (unsigned int c = 0; c < sizeof(combos) / sizeof(combos[0]); c++) {
			for (unsigned int si = 0; si < sizeof(seps) / sizeof(seps[0]); si++) {
				int bad = 0, runs = 0;
				char where[512];
				size_t wl = 0;

				if (combos[c].k2 == FX_NONE && si > 0) {
					continue;
				}
				where[0] = 0;
				for (int ph = 0; ph < 10; ph++) {
					for (int loss = 0; loss < 2; loss++) {
						struct scen sc;
						int at = 950 + 7 * ph;

						scen_init(&sc);
						sc.end = 2000;
						sc.rng = 777u + (unsigned int)ph;
						sc.sdu_loss = loss ? 0.03 : 0;
						if (a == 0) {
							sc.tone_from = 900;
							sc.tone_to = 1300;
						} else {
							sc.audio = a == 1 ? AUDIO_BURST : AUDIO_PATTERN;
						}
						add_fault(&sc, combos[c].k1, at, combos[c].a1);
						if (combos[c].k2 != FX_NONE) {
							add_fault(&sc, combos[c].k2, at + seps[si], combos[c].a2);
						}
						run(&sc);
						runs++;
						if (total_alerts(&sc) != 0) {
							bad++;
							wl = app(where, sizeof(where), wl, " %d%s:%s", ph,
								 loss ? "L" : "",
								 abisa_alert_str(sc.alog[0].alert));
						}
					}
				}
				printf("keep %-9s %-6s sep %3d: alarms %2d/%d%s\n", aun[a], combos[c].name,
				       combos[c].k2 == FX_NONE ? 0 : seps[si], bad, runs, where);
			}
		}
	}
}

/*
 * Gap classification in jumps. G1: k extra frames inserted, and
 * a run of L lost SDUs d slots from the insertion (a jam). G2: a short audio gap and a
 * slip after it (benign).
 */
static void sweep_gap(void);

/*
 * Liveness with lag conventions (r6a): liveness with lag conventions in periodic
 * audio, from the join and after a segment break; then periodic audio that turns varied.
 */
static void sweep_r6a(void)
{
	static const struct {
		int audio, period;
		const char *name;
	} au[] = {
		{AUDIO_BURST, 50, "burst"},
		{AUDIO_PATTERN, 50, "pattern50"},
		{AUDIO_PATTERN, 30, "pattern30"},
		{AUDIO_VARIED, 50, "varied"},
	};
	static const int biases[] = {0, 14, 22, 30, 38, 46, 50};

	for (unsigned int a = 0; a < sizeof(au) / sizeof(au[0]); a++) {
		for (int brk = 0; brk < 2; brk++) {
			for (unsigned int bi = 0; bi < sizeof(biases) / sizeof(biases[0]); bi++) {
				struct scen sc;

				scen_init(&sc);
				sc.audio = au[a].audio;
				sc.period = au[a].period;
				sc.end = 2400;
				sc.lag_bias = biases[bi];
				if (brk) {
					add_fault(&sc, FX_HASHOFF, 1000, 0);
					add_fault(&sc, FX_HASHOFF, 1030, 0);
				}
				run(&sc);
				printf("r6a %-9s lag %+3d %s: alerts %d (%s) ok %d unres %d first_ok %lld "
				       "lag_mismatch %d\n",
				       au[a].name, biases[bi], brk ? "break" : "join ", total_alerts(&sc),
				       sc.nalog ? abisa_alert_str(sc.alog[0].alert) : "-", sc.results[ABISA_H_OK],
				       sc.results[ABISA_H_UNRESOLVED], (long long)sc.first_ok_us,
				       sc.infos[ABISA_INFO_LAG_MISMATCH]);
			}
		}
	}
	for (unsigned int a = 0; a < 3; a++) {
		for (int lag_on = 1; lag_on >= 0; lag_on--) {
			for (unsigned int bi = 0; bi < sizeof(biases) / sizeof(biases[0]); bi++) {
				struct scen sc;

				if (!lag_on && bi > 0) {
					continue;
				}
				scen_init(&sc);
				sc.audio = au[a].audio;
				sc.period = au[a].period;
				sc.end = 2400;
				sc.lag_on = lag_on;
				sc.lag_bias = biases[bi];
				sc.vary_from = 1500;
				run(&sc);
				printf("r6a %-9s then varied, lag %s %+3d: alerts %d (%s) ok %d unres %d\n",
				       au[a].name, lag_on ? "on " : "off", biases[bi], total_alerts(&sc),
				       sc.nalog ? abisa_alert_str(sc.alog[0].alert) : "-", sc.results[ABISA_H_OK],
				       sc.results[ABISA_H_UNRESOLVED]);
			}
		}
	}
}

/*
 * r6b: gap boundaries. B1: an audio gap of 1-3 events, then slips inside the next
 * payload. B2: the same, with that payload's PA reports lost, so the jump is measured
 * at the payload after it (the gap sits at an earlier boundary).
 */
static void sweep_r6b(void)
{
	static const struct {
		int k1, a1, k2, a2;
		const char *name;
	} sl[] = {
		{FX_LATE, 1, FX_NONE, 0, "L1"},     {FX_LATE, 2, FX_NONE, 0, "L2"},
		{FX_EARLY, 1, FX_NONE, 0, "E1"},    {FX_EARLY, 2, FX_NONE, 0, "E2"},
		{FX_LATE, 1, FX_LATE, 1, "L1 L1"}, {FX_LATE, 2, FX_EARLY, 1, "L2 E1"},
	};

	for (int b2 = 0; b2 < 2; b2++) {
		for (int a = 0; a < 2; a++) {
			for (int len = 1; len <= 3; len++) {
				for (unsigned int k = 0; k < sizeof(sl) / sizeof(sl[0]); k++) {
					int bad = 0, runs = 0;
					char where[512];
					size_t wl = 0;

					where[0] = 0;
					for (int sep = 1; sep <= 16; sep += 3) {
						for (int ph = 0; ph < 20; ph += 5) {
							struct scen sc;
							const int x = 1000 + ph + len;

							scen_init(&sc);
							sc.audio = a ? AUDIO_BURST : AUDIO_VARIED;
							sc.end = 1400;
							add_fault(&sc, FX_SUSPEND, 1000 + ph, len);
							add_fault(&sc, sl[k].k1, x + sep, sl[k].a1);
							if (sl[k].k2 != FX_NONE) {
								add_fault(&sc, sl[k].k2, x + sep + 4, sl[k].a2);
							}
							if (b2) {
								add_fault(&sc, FX_PALOSE, x + 15, 27);
							}
							run(&sc);
							runs++;
							if (total_alerts(&sc) != 0) {
								bad++;
								wl = app(where, sizeof(where), wl, " %d/%d:%s", sep,
									 ph, abisa_alert_str(sc.alog[0].alert));
							}
						}
					}
					printf("r6b %s %s S%d then %-5s: alarms %2d/%d%s\n",
					       b2 ? "B2 next PA lost" : "B1", a ? "burst " : "varied", len,
					       sl[k].name, bad, runs, where);
				}
			}
		}
	}
}

/*
 * r6c: the soft lag as a label. C1: lag-absent periodic break + alter (burst; alter 25 frames at
 * hash-on), plain, with a jittery write delay (no stable soft lag), with an audio gap
 * just before the break (soft lag reset), with 110ms PA, and with the delay changing
 * during the break. C2: benign jittery broadcasters, lag absent.
 */
static void sweep_r6c(void)
{
	static const char *const vn[] = {"plain", "jitter 25", "gap before", "PA 110 ms",
					 "delay 0->25"};

	for (int v = 0; v < 5; v++) {
		int fok = 0, alerted = 0;
		char where[256];
		size_t wl = 0;

		where[0] = 0;
		for (int off = 0; off < 40; off += 8) {
			struct scen sc;

			scen_init(&sc);
			sc.audio = AUDIO_BURST;
			sc.lag_on = false;
			sc.end = 1600;
			if (v == 1) {
				sc.write_jitter = 25;
			} else if (v == 2) {
				add_fault(&sc, FX_SUSPEND, 960, 10);
			} else if (v == 3) {
				sc.pa_interval_us = 110000;
			} else if (v == 4) {
				add_fault(&sc, FX_WDELAY, 1000, 25);
			}
			add_fault(&sc, FX_HASHOFF, 1000, 0);
			add_fault(&sc, FX_HASHOFF, 1100 + off, 0);
			add_fault(&sc, FX_ALTER_RUN, 1100 + off, 25);
			run(&sc);
			fok += sc.false_ok;
			alerted += tamper_alerts(&sc) > 0;
			if (sc.false_ok > 0) {
				wl = app(where, sizeof(where), wl, " +%d:%d", off, sc.false_ok);
			}
		}
		printf("r6c C1 lag absent, %-11s: alerted %d/5 false_ok %d%s\n", vn[v], alerted, fok,
		       where);
	}
	{
		static const struct {
			int audio, period;
			const char *name;
		} au[] = {
			{AUDIO_VARIED, 50, "varied"},
			{AUDIO_PATTERN, 30, "pattern30"},
			{AUDIO_BURST, 50, "burst"},
		};

		for (unsigned int a = 0; a < 3; a++) {
			for (int j = 0; j <= 30; j += 10) {
				for (int e = 0; e < 3; e++) {
					int bad = 0, okc = 0, unres = 0;
					char where[256];
					size_t wl = 0;

					where[0] = 0;
					for (int r = 0; r < 4; r++) {
						struct scen sc;

						scen_init(&sc);
						sc.audio = au[a].audio;
						sc.period = au[a].period;
						sc.lag_on = false;
						sc.end = 1800;
						sc.rng = 1000u + (unsigned int)r;
						sc.write_jitter = j;
						if (e == 1) {
							add_fault(&sc, FX_SUSPEND, 1000 + 3 * r, 10);
						} else if (e == 2) {
							add_fault(&sc, FX_HASHOFF, 1000 + 3 * r, 0);
							add_fault(&sc, FX_HASHOFF, 1030 + 3 * r, 0);
						}
						run(&sc);
						okc += sc.results[ABISA_H_OK];
						unres += sc.results[ABISA_H_UNRESOLVED];
						if (total_alerts(&sc) != 0) {
							bad++;
							wl = app(where, sizeof(where), wl, " %d:%s", r,
								 abisa_alert_str(sc.alog[0].alert));
						}
					}
					printf("r6c C2 %-9s jitter %2d %-7s: alarms %d/4 ok %d unres %d%s\n",
					       au[a].name, j, e == 0 ? "alone" : (e == 1 ? "suspend" : "hashoff"),
					       bad, okc, unres, where);
				}
			}
		}
	}
}

/*
 * r6d: a random search for false OKs after a segment break: periodic audio (pattern
 * of 40-80 frames, or burst), lag on or absent, PA loss 0 or 30%, one frame altered in
 * each of the first K payloads after hashing comes back on, at random offsets. Prints a
 * scen command line for every run with a false OK.
 */
static void sweep_r6d(void)
{
	struct scen gen;
	int trials = 0, with_fok = 0, fok_no_alert = 0;

	scen_init(&gen);
	gen.rng = 4242u;
	for (int t = 0; t < 600; t++) {
		struct scen sc;
		char cmd[512];
		size_t cl = 0;
		const int burst = rnd(&gen) % 4 == 0;
		const int period = burst ? 50 : 40 + (int)(rnd(&gen) % 41);
		const int lag_on = rnd(&gen) % 3 != 0;
		const int pl = rnd(&gen) % 3 == 0;
		const int K = 2 + (int)(rnd(&gen) % 5);
		const int H = 1100 + (int)(rnd(&gen) % 20);
		const unsigned int rs = rnd(&gen);

		scen_init(&sc);
		sc.audio = burst ? AUDIO_BURST : AUDIO_PATTERN;
		sc.period = period;
		sc.lag_on = lag_on;
		sc.pa_loss = pl ? 0.3 : 0;
		sc.rng = rs;
		sc.end = 1700;
		cl = app(cmd, sizeof(cmd), cl, "scen audio=%d period=%d lag_on=%d pa_loss=%.1f rng=%u end=1700 "
			 "fx=13,1000,0 fx=13,%d,0", sc.audio, period, lag_on, sc.pa_loss, rs, H);
		add_fault(&sc, FX_HASHOFF, 1000, 0);
		add_fault(&sc, FX_HASHOFF, H, 0);
		for (int k = 0; k < K; k++) {
			int at = H + 20 * k + (int)(rnd(&gen) % 20);

			add_fault(&sc, FX_ALTER, at, 0);
			cl = app(cmd, sizeof(cmd), cl, " fx=1,%d,0", at);
		}
		run(&sc);
		trials++;
		if (sc.false_ok > 0) {
			with_fok++;
			fok_no_alert += tamper_alerts(&sc) == 0;
			printf("r6d false_ok %d alerts %d: %s\n", sc.false_ok, tamper_alerts(&sc), cmd);
		}
	}
	printf("r6d: %d trials, %d with a false OK (%d of them without an alert)\n", trials, with_fok,
	       fok_no_alert);
}

static void sweep_gap(void)
{
	static const int ks[] = {3, 6, 10, 15, 19};

	for (unsigned int ki = 0; ki < sizeof(ks) / sizeof(ks[0]); ki++) {
		for (int L = 1; L <= 3; L++) {
			int missed = 0, runs = 0;
			char where[768];
			size_t wl = 0;

			where[0] = 0;
			for (int d = -25; d <= 25; d += 5) {
				int m = 0;

				for (int ph = 0; ph < 20; ph += 4) {
					struct scen sc;

					scen_init(&sc);
					sc.end = 1400;
					add_fault(&sc, FX_EXTRA_NOW, 1000 + ph, ks[ki]);
					add_fault(&sc, FX_RXLOSE, 1000 + ph + d, L);
					run(&sc);
					runs++;
					m += tamper_alerts(&sc) == 0;
				}
				missed += m;
				if (m) {
					wl = app(where, sizeof(where), wl, " %+d:%d", d, m);
				}
			}
			printf("G1 extra %2d, %d lost SDU(s) nearby: missed %2d/%d (offset:missed)%s\n",
			       ks[ki], L, missed, runs, where);
		}
	}
	{
		static const int skind[] = {FX_LATE, FX_LATE, FX_EARLY, FX_EARLY};
		static const int sarg[] = {1, 2, 1, 2};

		for (int a = 0; a < 2; a++) {
			for (int len = 1; len <= 3; len++) {
				for (int k = 0; k < 4; k++) {
					int bad = 0, runs = 0;
					char where[768];
					size_t wl = 0;

					where[0] = 0;
					for (int sep = 3; sep <= 30; sep += 3) {
						for (int eal = 0; eal < 2; eal++) {
							for (int ph = 0; ph < 20; ph += 5) {
								struct scen sc;

								scen_init(&sc);
								sc.audio = a ? AUDIO_BURST : AUDIO_VARIED;
								sc.end = 1400;
								sc.empty_as_lost = eal;
								add_fault(&sc, FX_SUSPEND, 1000 + ph, len);
								add_fault(&sc, skind[k], 1000 + ph + len + sep,
									  sarg[k]);
								run(&sc);
								runs++;
								if (total_alerts(&sc) != 0) {
									bad++;
									wl = app(where, sizeof(where), wl,
										 " %d/%d%s:%s", sep, ph,
										 eal ? "L" : "",
										 abisa_alert_str(
											 sc.alog[0].alert));
								}
							}
						}
					}
					printf("G2 %s S%d then %s%d: alarms %d/%d%s\n", a ? "burst " : "varied",
					       len, skind[k] == FX_LATE ? "L" : "E", sarg[k], bad, runs, where);
				}
			}
		}
	}
}

/* ====================================================================== */
/* Tests                                                                    */
/* ====================================================================== */

/*
 * Debug: test_adversarial scen key=value ... [-v]. Keys: the scen fields
 * below, and faults as fx=<kind>,<at>,<arg>.
 */
static int scen_cli(int argc, char **argv)
{
	struct scen sc;

	scen_init(&sc);
	for (int i = 2; i < argc; i++) {
		char key[32];
		double val = 0;
		int k = 0, at = 0, arg = 0;

		if (strcmp(argv[i], "-v") == 0) {
			sc.verbose = true;
			continue;
		}
		if (sscanf(argv[i], "fx=%d,%d,%d", &k, &at, &arg) == 3) {
			if (sc.nfaults >= (int)(sizeof(sc.faults) / sizeof(sc.faults[0]))) {
				fprintf(stderr, "too many faults (max %zu)\n",
					sizeof(sc.faults) / sizeof(sc.faults[0]));
				return 2;
			}
			add_fault(&sc, k, at, arg);
			continue;
		}
		if (sscanf(argv[i], "%31[^=]=%lf", key, &val) != 2) {
			fprintf(stderr, "bad arg %s\n", argv[i]);
			return 2;
		}
#define SET(f)                                                                         \
	if (strcmp(key, #f) == 0) {                                                    \
		sc.f = (__typeof__(sc.f))val;                                          \
		continue;                                                              \
	}
		SET(nb) SET(n) SET(audio) SET(period) SET(burst) SET(tone_from) SET(tone_to) SET(vary_from)
		SET(lag_on)
		SET(lag_bias) SET(write_spacing) SET(write_delay) SET(write_jitter) SET(first_counter) SET(q)
		SET(pa_phase_us)
		SET(pa_interval_us) SET(join) SET(end) SET(sdu_loss) SET(bis_out) SET(bis_out_at)
		SET(bis_out_len) SET(pa_loss) SET(burst_at) SET(burst_len) SET(pa_burst_at)
		SET(pa_burst_len) SET(sdu_delay) SET(empty_as_lost) SET(ts_base) SET(seq_base)
		SET(rng)
#undef SET
		fprintf(stderr, "unknown key %s\n", key);
		return 2;
	}
	run(&sc);
	printf("alerts %d tamper %d ok %d slip %d gap %d loss %d unres %d unplaced %d nofr %d amb %d "
	       "first_ok %lld early %d late %d false_ok %d\n",
	       total_alerts(&sc), sc.results[ABISA_H_TAMPER], sc.results[ABISA_H_OK],
	       sc.results[ABISA_H_SLIP], sc.results[ABISA_H_GAP], sc.results[ABISA_H_LOSS],
	       sc.results[ABISA_H_UNRESOLVED], sc.results[ABISA_H_UNPLACED],
	       sc.results[ABISA_H_NOFRAMES], sc.results[ABISA_H_AMBIGUOUS],
	       (long long)sc.first_ok_us, sc.early_done, sc.late_done, sc.false_ok);
	if (total_alerts(&sc)) {
		print_alerts(&sc, "scen");
	}
	return 0;
}

/* ---- findings: false alarms ---- */

/* Two benign slips 50ms apart, at every phase of a payload. */
static void slip_pair(int k1, int a1, int k2, int a2, int sep, const char *label)
{
	int bad = 0;

	for (int ph = 0; ph < 20; ph++) {
		struct scen sc;
		char l[64];

		scen_init(&sc);
		sc.end = 1100;
		add_fault(&sc, k1, 700 + ph, a1);
		add_fault(&sc, k2, 700 + ph + sep, a2);
		snprintf(l, sizeof(l), "%s phase %d", label, ph);
		bad += run_clean(&sc, l) != 0;
	}
	CHECK_EQ(bad, 0);
}

/* F1a: 2 late slips 50ms apart read as extra frames. */
static void fa_two_late_slips_50ms(void)
{
	slip_pair(FX_LATE, 1, FX_LATE, 1, 5, "L1 then L1, 50 ms");
}

/* F1b: a late slip, then an early slip 50ms later, reads as altered frames. */
static void fa_late_then_early_slip_50ms(void)
{
	slip_pair(FX_LATE, 1, FX_EARLY, 1, 5, "L1 then E1, 50 ms");
}

/* F1c: an early slip, then a late slip 50ms later, reads as altered frames. */
static void fa_early_then_late_slip_50ms(void)
{
	slip_pair(FX_EARLY, 1, FX_LATE, 1, 5, "E1 then L1, 50 ms");
}

/* F2a: suspends shorter than 6 events, starting early in a payload. */
static void fa_short_suspend(void)
{
	int bad = 0;

	for (int len = 1; len <= 5; len++) {
		for (int ph = 0; ph < 20; ph++) {
			struct scen sc;
			char l[64];

			scen_init(&sc);
			sc.end = 1100;
			add_fault(&sc, FX_SUSPEND, 700 + ph, len);
			snprintf(l, sizeof(l), "suspend %d at phase %d", len, ph);
			bad += run_clean(&sc, l) != 0;
		}
	}
	CHECK_EQ(bad, 0);
}

/* F2b: NULL events reported as LOST: a suspend shorter than the dropped partial. */
static void fa_suspend_null_events_lost(void)
{
	int bad = 0;

	for (int ph = 0; ph < 20; ph += 2) {
		struct scen sc;
		char l[64];

		scen_init(&sc);
		sc.end = 1100;
		sc.empty_as_lost = true;
		add_fault(&sc, FX_SUSPEND, 700 + ph, 10);
		snprintf(l, sizeof(l), "suspend 10 (lost) at phase %d", ph);
		bad += run_clean(&sc, l) != 0;
	}
	CHECK_EQ(bad, 0);
}

/* F3: a late slip during silence (identical frames), then varied audio again. */
static void fa_late_slip_in_silence(void)
{
	int bad = 0;

	for (int a = 1; a <= 2; a++) {
		for (int empty_lost = 0; empty_lost < 2; empty_lost++) {
			struct scen sc;
			char l[64];

			scen_init(&sc);
			sc.end = 1400;
			sc.tone_from = 400;
			sc.tone_to = 900;
			sc.empty_as_lost = empty_lost;
			add_fault(&sc, FX_LATE, 700, a);
			snprintf(l, sizeof(l), "late %d in silence%s", a, empty_lost ? " (lost)" : "");
			bad += run_clean(&sc, l) != 0;
		}
	}
	CHECK_EQ(bad, 0);
}

/* F4: joining during silence, then varied audio: no slip at all. */
static void fa_join_in_silence(void)
{
	int bad = 0;

	for (int j = 0; j < 40; j += 4) {
		for (int lag_on = 0; lag_on < 2; lag_on++) {
			struct scen sc;
			char l[64];

			scen_init(&sc);
			sc.end = 1400;
			sc.tone_from = 400;
			sc.tone_to = 900;
			sc.join = 500 + j;
			sc.lag_on = lag_on;
			snprintf(l, sizeof(l), "join at %d in silence, lag %s", sc.join,
				 lag_on ? "on" : "off");
			bad += run_clean(&sc, l) != 0;
		}
	}
	CHECK_EQ(bad, 0);
}

/* F5: a lag stamped 14 frames higher than this model's convention. */
static void fa_lag_overstated(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.lag_bias = 14;
	CHECK_EQ(run_clean(&sc, "lag +14"), 0);
	CHECK(sc.results[ABISA_H_OK] > 0);
}

/* F5b: payloads written 150ms after completion, lag stamped as at completion. */
static void fa_lag_understated(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.write_delay = 15;
	sc.write_spacing = 1;
	sc.lag_bias = -10;
	CHECK_EQ(run_clean(&sc, "written 150 ms late, lag -10"), 0);
	CHECK(sc.results[ABISA_H_OK] > 0);
}

/* F6: an ABISA session restart (counter back to 0) within the same timestamp second. */
static void fa_restart_same_second(void)
{
	struct scen sc;

	scen_init(&sc);
	add_fault(&sc, FX_RESTART, 1050, 0);
	CHECK_EQ(run_clean(&sc, "ABISA restart, counter 0, same second"), 0);
}

/*
 * F7: a receiver rejoin (sync lost, verifier restarted) while the PA still
 * carries the payload it saw last: shortly after a payload, or during a
 * suspend (the PA keeps the last payload while audio is stopped).
 */
static void fa_rejoin_same_payload(void)
{
	struct scen sc;

	scen_init(&sc);
	add_fault(&sc, FX_REJOIN, 1004, 6);
	CHECK_EQ(run_clean(&sc, "rejoin 60 ms after sync loss"), 0);

	scen_init(&sc);
	sc.end = 1800;
	add_fault(&sc, FX_SUSPEND, 1000, 300);
	add_fault(&sc, FX_REJOIN, 1100, 100);
	CHECK_EQ(run_clean(&sc, "rejoin during a suspend"), 0);
}

/*
 * Known limit #13 (kept as tamper by decision): 2 early slips with no
 * complete window between them read like 3 missing frames. Documented
 * envelope: when it alarms, it raises MISSING_FRAMES (3 frames); it alarms
 * in at most 5 of 20 phases at 80ms (where no full window fits between).
 */
static void limit_two_early_slips_no_window_between(void)
{
	int alarming = 0;

	for (int ph = 0; ph < 20; ph++) {
		struct scen sc;

		scen_init(&sc);
		sc.end = 1100;
		add_fault(&sc, FX_EARLY, 700 + ph, 1);
		add_fault(&sc, FX_EARLY, 708 + ph, 2);
		run(&sc);
		if (total_alerts(&sc) == 0) {
			continue;
		}
		alarming++;
		CHECK(sc.alerts[ABISA_ALERT_MISSING_FRAMES] > 0);
		CHECK_EQ(total_alerts(&sc), sc.alerts[ABISA_ALERT_MISSING_FRAMES] +
						    sc.alerts[ABISA_ALERT_ALTERED]);
		for (int i = 0; i < sc.nalog; i++) {
			if (sc.alog[i].alert == ABISA_ALERT_MISSING_FRAMES) {
				CHECK_EQ(sc.alog[i].frames, 3);
			}
		}
	}
	CHECK(alarming <= 5);
}

/* ---- segment-break and periodic-audio cases ---- */

/*
 * Case: periodic audio (burst + silence), a segment break (hashing off and on),
 * then the first payload's frames altered on air. At its true position nothing
 * fits, so the wide fallback (or, without a lag field, the wide acquisition
 * range) places it one period early, on the previous cycle's unaltered frames:
 * its hashes are reported VERIFIED, and no alert is raised.
 */
static void miss_alter_after_segment_break_periodic(void)
{
	int missed_lag_on = 0, false_ok = 0, missed_lag_off = 0;

	for (int lag_on = 1; lag_on >= 0; lag_on--) {
		for (int off = 0; off < 40; off += 8) {
			struct scen sc;

			scen_init(&sc);
			sc.audio = AUDIO_BURST;
			sc.lag_on = lag_on;
			sc.end = 1600;
			add_fault(&sc, FX_HASHOFF, 1000, 0);
			add_fault(&sc, FX_HASHOFF, 1100 + off, 0);
			add_fault(&sc, FX_ALTER_RUN, 1100 + off, 25);
			run(&sc);
			false_ok += sc.false_ok;
			if (tamper_alerts(&sc) == 0) {
				*(lag_on ? &missed_lag_on : &missed_lag_off) += 1;
			}
		}
	}
	if (missed_lag_on > 0 || false_ok > 0) {
		fprintf(stderr,
			"    after a segment break: %d of 5 alterations missed with the lag on, %d altered "
			"windows reported OK (lag on and off)\n",
			missed_lag_on, false_ok);
	}
	/*
	 * With the lag field absent, "placed one period earlier" is a benign
	 * explanation (a longer PA delay): no alert is required (accepted limit),
	 * but the altered windows must never be reported verified.
	 */
	(void)missed_lag_off;
	CHECK_EQ(missed_lag_on, 0);
	CHECK_EQ(false_ok, 0);
}

/* ---- tentative-placement and soft-lag cases ---- */

/*
 * Case: a short audio gap (10-20ms: the partial payload is dropped) and a slip of 2
 * a few tens of ms later, before the next payload's last window. Benign; read as extra
 * frames because the gap run no longer ends next to where the slip moved t's start.
 */
static void fa_short_gap_then_slip(void)
{
	static const struct {
		int len, kind, arg, sep;
	} cs[] = {
		{1, FX_LATE, 2, 6}, {1, FX_LATE, 2, 9}, {2, FX_LATE, 2, 6},
		{1, FX_EARLY, 2, 3}, {1, FX_EARLY, 2, 6},
	};
	int bad = 0;

	for (unsigned int c = 0; c < sizeof(cs) / sizeof(cs[0]); c++) {
		for (int ph = 0; ph < 20; ph += 5) {
			for (int a = 0; a < 2; a++) {
				struct scen sc;
				char l[96];

				scen_init(&sc);
				sc.audio = a ? AUDIO_BURST : AUDIO_VARIED;
				sc.end = 1400;
				add_fault(&sc, FX_SUSPEND, 1000 + ph, cs[c].len);
				add_fault(&sc, cs[c].kind, 1000 + ph + cs[c].len + cs[c].sep, cs[c].arg);
				snprintf(l, sizeof(l), "%s, S%d then %s%d %d slots later, phase %d",
					 a ? "burst" : "varied", cs[c].len,
					 cs[c].kind == FX_LATE ? "L" : "E", cs[c].arg, cs[c].sep, ph);
				bad += run_clean(&sc, l) != 0;
			}
		}
	}
	CHECK_EQ(bad, 0);
}

/*
 * Case: periodic audio, and a lag window that holds nothing (the broadcaster stamps
 * the lag 140-380ms high, or, lag absent, its write delay changed during a break):
 * the wide window holds 2 copies, both placed tentatively, and nothing confirms 2
 * hypotheses. Benign: OK verdicts must come (back). Cases: 500ms burst audio, lag
 * +30, from the join (never verified at all); 300ms pattern, lag +14 and +46, after a
 * segment break; 300ms pattern, lag absent, write delay 40 -> 0 during the break.
 */
static void fa_stuck_tentative_after_break(void)
{
	int stuck = 0;

	for (unsigned int i = 0; i < 4; i++) {
		struct scen sc;
		static const char *const name[] = {"burst, lag +30, from the join",
						   "pattern 300 ms, lag +14, break",
						   "pattern 300 ms, lag +46, break",
						   "pattern 300 ms, lag absent, delay 40 -> 0 at break"};

		scen_init(&sc);
		sc.audio = AUDIO_PATTERN;
		sc.period = 30;
		sc.end = 2400;
		if (i == 0) {
			sc.audio = AUDIO_BURST;
			sc.period = 50;
			sc.lag_bias = 30;
		} else if (i < 3) {
			sc.lag_bias = i == 1 ? 14 : 46;
		} else {
			sc.lag_on = false;
			sc.write_delay = 40;
			add_fault(&sc, FX_WDELAY, 1000, 0);
		}
		if (i > 0) {
			add_fault(&sc, FX_HASHOFF, 1000, 0);
			add_fault(&sc, FX_HASHOFF, 1030, 0);
		}
		run(&sc);
		/* about 300 windows after the break; a payload or 2 may be lost */
		if (total_alerts(&sc) != 0 || sc.results[ABISA_H_UNRESOLVED] > 24) {
			stuck++;
			fprintf(stderr, "    %s: %d alert(s), OK %d, unresolved %d\n", name[i],
				total_alerts(&sc), sc.results[ABISA_H_OK],
				sc.results[ABISA_H_UNRESOLVED]);
		}
	}
	CHECK_EQ(stuck, 0);
}

/*
 * Case: lag absent; the broadcaster's write delay changes at an audio gap (a
 * pipeline restart). The soft lag still points at the old delay: in periodic audio it
 * holds a copy of the payload a period off (read as extra frames), or a later
 * repetitive payload "corrects" a right tentative placement (read as altered).
 */
static void fa_soft_lag_after_delay_change(void)
{
	static const struct {
		int audio, period, w0, w1;
	} cs[] = {
		{AUDIO_PATTERN, 30, 0, 25},
		{AUDIO_BURST, 50, 25, 0},
		{AUDIO_PATTERN, 50, 25, 0},
	};
	int bad = 0;

	for (unsigned int c = 0; c < sizeof(cs) / sizeof(cs[0]); c++) {
		for (int ph = 0; ph < 20; ph += 4) {
			struct scen sc;
			char l[96];

			scen_init(&sc);
			sc.audio = cs[c].audio;
			sc.period = cs[c].period;
			sc.lag_on = false;
			sc.end = 1800;
			sc.write_delay = cs[c].w0;
			add_fault(&sc, FX_WDELAY, 1000 + ph, cs[c].w1);
			add_fault(&sc, FX_SUSPEND, 1000 + ph, 10);
			snprintf(l, sizeof(l), "%s, write delay %d -> %d at a 100 ms gap, phase %d",
				 cs[c].audio == AUDIO_BURST ? "burst" : "pattern", cs[c].w0, cs[c].w1,
				 ph);
			bad += run_clean(&sc, l) != 0;
		}
	}
	CHECK_EQ(bad, 0);
}

/*
 * Case: lag present, but the PA content goes on air 300ms after the lag was stamped
 * (a controller applying PA updates late; the same as a lag understated by 30 slots
 * that isn't clamped at 0). Burst audio: the tentative placement is never confirmed
 * (silent payloads reset the count, repetitive matches in the lag window "correct" it).
 */
static void fa_late_pa_update_burst(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.audio = AUDIO_BURST;
	sc.end = 1800;
	add_fault(&sc, FX_PADELAY, 0, 30);
	run(&sc);
	if (sc.results[ABISA_H_OK] < 250) {
		fprintf(stderr, "    burst, PA 300 ms late: OK %d, unresolved %d (of about 344)\n",
			sc.results[ABISA_H_OK], sc.results[ABISA_H_UNRESOLVED]);
	}
	CHECK_EQ(total_alerts(&sc), 0);
	CHECK(sc.results[ABISA_H_OK] >= 250);
}

/*
 * Case: periodic audio (400-500ms), lag on, a segment break, then one frame altered
 * in each of the first 4 payloads: each fits a period earlier and not in its lag
 * window. Three of them "in a row at a consistent offset" confirm the period-early
 * placement although the fourth mismatches there, and the first 3 are reported OK.
 */
static void miss_three_in_a_row_confirms_copy(void)
{
	static const int periods[] = {40, 50};
	int false_ok = 0, missed = 0;

	for (unsigned int pi = 0; pi < 2; pi++) {
		for (int off = 0; off < 20; off += 5) {
			for (int o = 0; o < 12; o += 4) {
				struct scen sc;
				const int H = 1100 + off;

				scen_init(&sc);
				sc.audio = AUDIO_PATTERN;
				sc.period = periods[pi];
				sc.end = 1700;
				add_fault(&sc, FX_HASHOFF, 1000, 0);
				add_fault(&sc, FX_HASHOFF, H, 0);
				for (int k = 0; k < 4; k++) {
					add_fault(&sc, FX_ALTER, H + 20 * k + (k == 0 ? 10 + o / 2 : o), 0);
				}
				run(&sc);
				false_ok += sc.false_ok;
				missed += tamper_alerts(&sc) == 0;
			}
		}
	}
	if (false_ok > 0 || missed > 0) {
		fprintf(stderr, "    %d altered windows reported OK, %d of 24 runs without an alert\n",
			false_ok, missed);
	}
	CHECK_EQ(false_ok, 0);
	CHECK_EQ(missed, 0);
}

/*
 * Case: 10 extra frames, and a 30ms jam (3 SDUs lost in a row) somewhere near: any run
 * of 3 non-frame slots now reads as an audio gap, so the extra frames pass as the
 * dropped partial payload of one.
 */
static void miss_extra_frames_behind_jam(void)
{
	int missed = 0, runs = 0;

	for (int d = -5; d <= 25; d += 5) {
		for (int ph = 0; ph < 20; ph += 4) {
			struct scen sc;

			scen_init(&sc);
			sc.end = 1400;
			add_fault(&sc, FX_EXTRA_NOW, 1000 + ph, 10);
			add_fault(&sc, FX_RXLOSE, 1000 + ph + d, 3);
			run(&sc);
			runs++;
			missed += tamper_alerts(&sc) == 0;
		}
	}
	if (missed > 0) {
		fprintf(stderr, "    10 extra frames next to a 3-SDU loss run: %d of %d missed\n", missed,
			runs);
	}
	CHECK_EQ(missed, 0);
}

/*
 * Case: burst audio; hashing off and on in the silence; the first frame after it
 * altered. The first payload is all silence: its candidates are the alignments that
 * leave the altered frame out, collapsed into one; the next payload's burst then pins
 * the alignment with an "early slip". The altered window is reported OK.
 */
static void miss_altered_first_frame_after_break(void)
{
	int false_ok = 0;

	for (int lag_on = 1; lag_on >= 0; lag_on--) {
		for (int H = 1120; H <= 1128; H += 2) {
			struct scen sc;

			scen_init(&sc);
			sc.audio = AUDIO_BURST;
			sc.lag_on = lag_on;
			sc.end = 1600;
			add_fault(&sc, FX_HASHOFF, 1000, 0);
			add_fault(&sc, FX_HASHOFF, H, 0);
			add_fault(&sc, FX_ALTER, H, 0);
			run(&sc);
			false_ok += sc.false_ok;
		}
	}
	if (false_ok > 0) {
		fprintf(stderr, "    %d altered windows reported OK (of 10 runs)\n", false_ok);
	}
	CHECK_EQ(false_ok, 0);
}

/* ---- lag-absent periodic-audio cases ---- */

/*
 * Case: lag absent, periodic audio (300 or 500ms pattern, burst). After a segment
 * break a payload without a lag field is searched in the wide range, which holds the
 * true position and a copy a period earlier: 2 hypotheses (the soft lag only labels
 * them). A window altered 0.7 s after hashing comes back: the true hypothesis needs a
 * tamper verdict, the copy doesn't, so the true one is dropped and the window is
 * verified. With a second break 250ms later, the copy cadence never compares the
 * altered frames: no alert either. (Lag absent: an alert isn't required, a false OK is
 * never allowed.)
 */
static void miss_alter_while_ambiguous_lag_absent(void)
{
	static const struct {
		int audio, period;
	} cs[] = {{AUDIO_PATTERN, 30}, {AUDIO_PATTERN, 50}, {AUDIO_BURST, 50}};
	int false_ok = 0, missed = 0, runs = 0;

	for (unsigned int c = 0; c < 3; c++) {
		for (int second = 0; second < 2; second++) {
			for (int ph = 0; ph < 20; ph += 5) {
				struct scen sc;

				scen_init(&sc);
				sc.audio = cs[c].audio;
				sc.period = cs[c].period;
				sc.lag_on = false;
				sc.end = 1600;
				add_fault(&sc, FX_HASHOFF, 1000, 0);
				add_fault(&sc, FX_HASHOFF, 1030, 0);
				add_fault(&sc, FX_ALTER_RUN, 1100 + ph, 5);
				if (second) {
					add_fault(&sc, FX_HASHOFF, 1125 + ph, 0);
					add_fault(&sc, FX_HASHOFF, 1160 + ph, 0);
				}
				run(&sc);
				runs++;
				false_ok += sc.false_ok;
				missed += tamper_alerts(&sc) == 0;
			}
		}
	}
	if (false_ok > 0) {
		fprintf(stderr, "    %d altered windows reported OK in %d runs (%d without an alert)\n",
			false_ok, runs, missed);
	}
	CHECK_EQ(false_ok, 0);
}

/*
 * Case: lag-absent periodic break + alter with an audio gap 0.4 s before the segment break. The gap
 * (a GAP jump) resets the soft lag; it isn't learned again before the break, so at
 * hash-on nothing makes the period-early placement of the altered payload tentative:
 * it is anchored and verified, and the jump back reads as a GAP. Lag absent: no alert
 * is required, but no false OK.
 */
static void miss_alter_after_gap_and_break_lag_absent(void)
{
	int false_ok = 0;

	for (int off = 0; off < 40; off += 8) {
		struct scen sc;

		scen_init(&sc);
		sc.audio = AUDIO_BURST;
		sc.lag_on = false;
		sc.end = 1600;
		add_fault(&sc, FX_SUSPEND, 960, 10);
		add_fault(&sc, FX_HASHOFF, 1000, 0);
		add_fault(&sc, FX_HASHOFF, 1100 + off, 0);
		add_fault(&sc, FX_ALTER_RUN, 1100 + off, 25);
		run(&sc);
		false_ok += sc.false_ok;
	}
	if (false_ok > 0) {
		fprintf(stderr, "    %d altered windows reported OK (5 runs)\n", false_ok);
	}
	CHECK_EQ(false_ok, 0);
}

/*
 * Case: lag absent, periodic audio (300 or 400ms), a broadcaster that writes its
 * payloads 200ms after completing them. At the join the first payload's own frames
 * went on air before the join, and its copy a period later still lies in the wide
 * range (newest frame at most 8 slots after the PA arrived): everything is placed a
 * period late, consistently. The first audio gap re-anchors to the true position, and
 * the period reads as missing frames.
 */
static void fa_period_late_lock_lag_absent(void)
{
	int bad = 0;

	for (int p = 30; p <= 40; p += 10) {
		for (int ph = 0; ph < 21; ph += 7) {
			struct scen sc;
			char l[96];

			scen_init(&sc);
			sc.audio = AUDIO_PATTERN;
			sc.period = p;
			sc.lag_on = false;
			sc.write_delay = 20;
			sc.end = 1400;
			add_fault(&sc, FX_SUSPEND, 1000 + ph, 10);
			snprintf(l, sizeof(l), "pattern %d ms, lag absent, write delay 200 ms, gap at %d",
				 p * 10, 1000 + ph);
			bad += run_clean(&sc, l) != 0;
		}
	}
	CHECK_EQ(bad, 0);
}

/*
 * The core invariant, separate from alerting: an altered window is never
 * reported verified, in any scenario of this suite (some only end "can't
 * verify", which their own tests track).
 */
static void robust_no_false_ok(void)
{
	int total = 0;

	for (int k = 0; k < 12; k++) {
		for (int ph = 0; ph < 20; ph += 4) {
			struct scen sc;

			scen_init(&sc);
			sc.end = 1600;
			switch (k) {
			case 0: /* varied, one frame */
				add_fault(&sc, FX_ALTER, 1000 + ph, 0);
				break;
			case 1: /* steady tone */
				sc.audio = AUDIO_TONE;
				add_fault(&sc, FX_ALTER, 1000 + ph, 0);
				break;
			case 2: /* silence after lock */
				sc.tone_from = 600;
				sc.tone_to = 1200;
				add_fault(&sc, FX_ALTER, 900 + ph, 0);
				break;
			case 3: /* burst audio: the last burst window */
				sc.audio = AUDIO_BURST;
				add_fault(&sc, FX_ALTER_RUN, 50 * (21 + ph / 4) + 14, 5);
				break;
			case 4: /* burst audio: the first window, after a lost SDU in the silence */
				sc.audio = AUDIO_BURST;
				add_fault(&sc, FX_ALTER_RUN, 50 * (21 + ph / 4) - 2, 5);
				add_fault(&sc, FX_RXLOSE, 50 * (21 + ph / 4) - 3, 1);
				break;
			case 5: /* next to a lost SDU */
				add_fault(&sc, FX_ALTER, 1000 + ph, 0);
				add_fault(&sc, FX_RXLOSE, 1007 + ph, 1);
				break;
			case 6: /* before silence */
				sc.tone_from = 1000 + ph;
				sc.tone_to = 1100 + ph;
				add_fault(&sc, FX_ALTER_RUN, 994 + ph, 5);
				break;
			case 7: /* after a segment break, burst audio, lag on */
			case 8: /* the same, lag absent */
				sc.audio = AUDIO_BURST;
				sc.lag_on = k == 7;
				add_fault(&sc, FX_HASHOFF, 1000, 0);
				add_fault(&sc, FX_HASHOFF, 1100 + 2 * ph, 0);
				add_fault(&sc, FX_ALTER_RUN, 1100 + 2 * ph, 25);
				break;
			case 9: /* 50ms periodic audio: ambiguous alignment */
				sc.audio = AUDIO_PATTERN;
				sc.period = 5;
				add_fault(&sc, FX_ALTER, 1000 + ph, 0);
				break;
			case 10: /* sustained */
				add_fault(&sc, FX_ALTER_RUN, 1000 + ph, 300);
				break;
			default: /* PA lost after the altered last window */
				add_fault(&sc, FX_ALTER, 20 * (40 + ph / 4) + 15, 0);
				sc.pa_burst_at = 20 * (40 + ph / 4) + 40;
				sc.pa_burst_len = 40;
				break;
			}
			run(&sc);
			if (sc.false_ok > 0) {
				fprintf(stderr, "    scenario %d phase %d: %d altered windows reported OK\n", k,
					ph, sc.false_ok);
			}
			total += sc.false_ok;
		}
	}
	CHECK_EQ(total, 0);
}

/* ---- silence-boundary and PA-outage cases ---- */

/*
 * Case: the last distinctive frames before 0.6 s or more of silence altered.
 * The early-slip excuse can only be confirmed by distinctive audio after the
 * silence, which comes after the deadline; the X closes as UNRESOLVED.
 */
static void miss_alter_before_silence(void)
{
	int missed = 0;

	for (int len = 60; len <= 150; len += 45) {
		for (int ph = 0; ph < 10; ph++) {
			struct scen sc;
			int t0 = 1000 + 2 * ph;

			scen_init(&sc);
			sc.end = 1500;
			sc.tone_from = t0;
			sc.tone_to = t0 + len;
			add_fault(&sc, FX_ALTER_RUN, t0 - 6, 5); /* frames t0-5 .. t0-1 */
			run(&sc);
			missed += tamper_alerts(&sc) == 0;
		}
	}
	if (missed > 0) {
		fprintf(stderr, "    %d of 30 alterations before 0.6-1.5 s of silence missed\n", missed);
	}
	CHECK_EQ(missed, 0);
}

/*
 * Case: burst audio, 3 hashed frames never sent near the silence. The
 * hidden-slip start allowance (-max_slip) plus an excusing early slip absorb
 * them: 2 early slips with no distinctive window between (policy #13: tamper).
 */
static void miss_skip3_next_to_silence(void)
{
	static const int ph[] = {0, 3, 6, 21, 24, 27, 69, 99};
	int missed = 0;

	for (unsigned int i = 0; i < sizeof(ph) / sizeof(ph[0]); i++) {
		struct scen sc;

		scen_init(&sc);
		sc.audio = AUDIO_BURST;
		sc.end = 1500;
		add_fault(&sc, FX_SKIP, 1000 + ph[i], 3);
		run(&sc);
		missed += sc.alerts[ABISA_ALERT_MISSING_FRAMES] + sc.alerts[ABISA_ALERT_ALTERED] == 0;
	}
	if (missed > 0) {
		fprintf(stderr, "    skip 3 next to silence missed in %d of 8 phases\n", missed);
	}
	CHECK_EQ(missed, 0);
}

/*
 * Case: burst audio, frames skipped during a 3.5 s PA outage. After the
 * outage the first payload is all silence: re-anchor candidates without a
 * distinctive match are committed afresh, and the jump is never classified.
 */
static void miss_skip_during_pa_outage_in_burst(void)
{
	static const int ph[] = {28, 35, 42, 49};
	static const int n[] = {8, 16};
	int missed = 0;

	for (unsigned int i = 0; i < 4; i++) {
		for (unsigned int j = 0; j < 2; j++) {
			struct scen sc;

			scen_init(&sc);
			sc.audio = AUDIO_BURST;
			sc.end = 2000;
			sc.pa_burst_at = 900 + ph[i];
			sc.pa_burst_len = 350;
			add_fault(&sc, FX_SKIP, 1100 + ph[i], n[j]);
			run(&sc);
			missed += sc.alerts[ABISA_ALERT_MISSING_FRAMES] + sc.alerts[ABISA_ALERT_ALTERED] +
					  sc.alerts[ABISA_ALERT_UNPLACEABLE] ==
				  0;
		}
	}
	if (missed > 0) {
		fprintf(stderr, "    %d of 8 skips during a PA outage (burst audio) missed\n", missed);
	}
	CHECK_EQ(missed, 0);
}

/* ---- burst-boundary and lost-SDU cases ---- */

/*
 * Case: burst + silence audio (the simulator's 500ms pattern): a benign 2-frame
 * early slip straddling the end of the burst. The uniform-content rule blocks the
 * excuse of the window after the slip (it hashed the same silence as its
 * neighbour), although at the new shift that window reaches back into the burst.
 */
static void fa_burst_early_slip_at_burst_end(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.audio = AUDIO_BURST;
	sc.end = 1300;
	add_fault(&sc, FX_EARLY, 1068, 2); /* drops frames 1069 (last burst) and 1070 */
	CHECK_EQ(run_clean(&sc, "burst, E2 at the end of the burst"), 0);
}

/* Case: burst audio, 2 benign early slips 300ms apart with silence between. */
static void fa_burst_two_early_slips_300ms(void)
{
	int bad = 0;

	for (int ph = 64; ph <= 68; ph++) {
		struct scen sc;
		char l[64];

		scen_init(&sc);
		sc.audio = AUDIO_BURST;
		sc.end = 1500;
		add_fault(&sc, FX_EARLY, 1000 + ph, 1);
		add_fault(&sc, FX_EARLY, 1030 + ph, 1);
		snprintf(l, sizeof(l), "burst, E1 at %d and %d", 1000 + ph, 1030 + ph);
		bad += run_clean(&sc, l) != 0;
	}
	CHECK_EQ(bad, 0);
}

/*
 * Case: burst audio, a 30ms suspend in the silence. The shift (dropped partial
 * frames + empty slots) is invisible until the next burst; the hidden-slip
 * allowance only counts the non-frame slots, not the dropped partial frames.
 */
static void fa_burst_short_suspend_in_silence(void)
{
	static const int at[] = {1020, 1021, 1022, 1023, 1024};
	int bad = 0;

	for (unsigned int i = 0; i < 5; i++) {
		struct scen sc;
		char l[64];

		scen_init(&sc);
		sc.audio = AUDIO_BURST;
		sc.end = 1300;
		add_fault(&sc, FX_SUSPEND, at[i], 3);
		snprintf(l, sizeof(l), "burst, suspend 3 at %d", at[i]);
		bad += run_clean(&sc, l) != 0;
	}
	CHECK_EQ(bad, 0);
}

/*
 * Case: a lag field 54+ frames too high: the frozen-PA check trusts arrival -
 * lag over a distinctive placement that disagrees with it, and counts the
 * frames of the lag error as frames the PA fell behind.
 */
static void fa_frozen_with_overstated_lag(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.end = 2000;
	sc.lag_bias = 60;
	CHECK_EQ(run_clean(&sc, "lag +60"), 0);
}

/*
 * Case: an altered window, and one SDU lost by the receiver in the next
 * window. A late slip with only LOST-slot evidence may now sit between an early
 * slip and its confirmation (fix #3), so E-1 + L+1 (net 0) excuses the
 * alteration and is confirmed at the original shift.
 */
static void miss_alter_next_to_lost_sdu(void)
{
	int missed = 0;

	for (int d = 5; d <= 7; d++) {
		for (int ph = 0; ph < 20; ph++) {
			struct scen sc;

			scen_init(&sc);
			sc.end = 1200;
			add_fault(&sc, FX_ALTER, 1000 + ph, 0);
			add_fault(&sc, FX_RXLOSE, 1002 + ph + d, 1);
			run(&sc);
			missed += tamper_alerts(&sc) == 0;
		}
	}
	if (missed > 0) {
		fprintf(stderr, "    %d of 60 alterations with a lost SDU 5-7 slots later missed\n", missed);
	}
	CHECK_EQ(missed, 0);
}

/*
 * Case: burst audio: one SDU lost in the silence (a non-frame slot since the
 * last distinctive match buys a late "hidden slip" start), then the next
 * cycle's first window altered: the start offset plus an early slip excuse it.
 */
static void miss_alter_after_lost_sdu_in_silence(void)
{
	int missed = 0;

	for (int m = 21; m < 27; m++) {
		for (int d = 3; d <= 12; d += 9) {
			struct scen sc;

			scen_init(&sc);
			sc.audio = AUDIO_BURST;
			sc.end = 1700;
			add_fault(&sc, FX_ALTER_RUN, 50 * m - 2, 5);
			add_fault(&sc, FX_RXLOSE, 50 * m - d, 1);
			run(&sc);
			missed += tamper_alerts(&sc) == 0;
		}
	}
	if (missed > 0) {
		fprintf(stderr, "    %d of 12 altered first windows after a lost SDU in silence missed\n",
			missed);
	}
	CHECK_EQ(missed, 0);
}

/*
 * Case: 10 extra frames at a payload boundary, and one SDU lost later inside
 * the re-anchored payload. classify_jump now counts up to the candidate's last
 * matched window, so a single LOST slot anywhere in that span satisfies
 * "empty + lost > 0 && extra < 5N" and the jump reads as an audio gap.
 */
static void miss_extra_frames_behind_lost_sdu(void)
{
	int missed = 0;

	for (int d = 17; d <= 38; d += 3) {
		struct scen sc;

		scen_init(&sc);
		sc.end = 1300;
		add_fault(&sc, FX_EXTRA, 1000, 10);
		add_fault(&sc, FX_RXLOSE, 1000 + d, 1);
		run(&sc);
		missed += sc.alerts[ABISA_ALERT_EXTRA_FRAMES] == 0;
	}
	if (missed > 0) {
		fprintf(stderr, "    10 extra frames missed with a lost SDU %s in %d of 8 cases\n",
			"17-38 slots later", missed);
	}
	CHECK_EQ(missed, 0);
}

/* ---- findings: missed tampering ---- */

/* M0: every frame altered for 4 s: never alerted. */
static void miss_sustained_alteration(void)
{
	static const int lens[] = {300, 400, 1000};

	for (unsigned int i = 0; i < 3; i++) {
		struct scen sc;

		scen_init(&sc);
		sc.end = 2600;
		add_fault(&sc, FX_ALTER_RUN, 1000, lens[i]);
		run(&sc);
		if (tamper_alerts(&sc) == 0) {
			fprintf(stderr,
				"    every frame altered for %d ms: no alert (ok %d unresolved %d "
				"noframes %d)\n",
				lens[i] * 10, sc.results[ABISA_H_OK], sc.results[ABISA_H_UNRESOLVED],
				sc.results[ABISA_H_NOFRAMES]);
		} else if (sc.first_alert_slot[sc.alog[0].alert] > 1100) {
			fprintf(stderr, "    every frame altered for %d ms: first alert %d ms late\n",
				lens[i] * 10, (sc.first_alert_slot[sc.alog[0].alert] - 1000) * 10);
		}
		CHECK(tamper_alerts(&sc) > 0);
		CHECK(sc.nalog > 0 && sc.alog[0].slot <= 1100);
	}
}

/* M6: alteration, extra and missing frames while the alignment stays ambiguous. */
static void miss_tamper_while_ambiguous(void)
{
	static const int kinds[] = {FX_ALTER, FX_EXTRA, FX_SKIP, FX_SKIP};
	static const int args[] = {0, 3, 4, 3};
	int missed = 0;

	for (unsigned int i = 0; i < 4; i++) {
		struct scen sc;

		scen_init(&sc);
		sc.audio = AUDIO_PATTERN;
		sc.period = 5; /* 50ms periodic: 2 alignments fit forever */
		add_fault(&sc, kinds[i], 1000 + (int)i, args[i]);
		run(&sc);
		if (tamper_alerts(&sc) == 0) {
			missed++;
			fprintf(stderr,
				"    50 ms periodic audio, fault %d/%d: no alert (ambiguous %d, "
				"ambiguous infos %d)\n",
				kinds[i], args[i], sc.results[ABISA_H_AMBIGUOUS],
				sc.infos[ABISA_INFO_AMBIGUOUS]);
		}
	}
	CHECK_EQ(missed, 0);
}

/* M1: frames altered on air during a steady tone or silence. */
static void miss_alter_in_tone(void)
{
	int missed = 0;

	for (int ph = 0; ph < 20; ph += 3) {
		struct scen sc;

		scen_init(&sc);
		sc.audio = AUDIO_TONE;
		add_fault(&sc, FX_ALTER, 1000 + ph, 0);
		run(&sc);
		if (sc.alerts[ABISA_ALERT_ALTERED] == 0) {
			missed++;
			fprintf(stderr, "    tone, alter at %d: no alert (tamper %d slip %d)\n",
				1000 + ph, sc.results[ABISA_H_TAMPER], sc.results[ABISA_H_SLIP]);
		}
	}
	CHECK_EQ(missed, 0);
}

/*
 * M1b: the same while locked on varied audio that turns into silence. The
 * alteration is excused as a -2 slip; the fictitious shift only surfaces as
 * "extra frames" when varied audio resumes (3 s later here).
 */
static void miss_alter_in_silence_locked(void)
{
	int missed = 0;

	for (int ph = 0; ph < 20; ph += 3) {
		struct scen sc;
		int first = -1, kind = 0;

		scen_init(&sc);
		sc.tone_from = 600;
		sc.tone_to = 1200;
		add_fault(&sc, FX_ALTER, 900 + ph, 0);
		run(&sc);
		for (int i = 0; i < sc.nalog; i++) {
			if (first < 0) {
				first = sc.alog[i].slot;
				kind = sc.alog[i].alert;
			}
		}
		if (first < 0 || first > 900 + ph + 100) {
			missed++;
			fprintf(stderr,
				"    silence, alter at %d: no alert within 1 s (first alert: %s at "
				"slot %d; slip verdicts %d)\n",
				900 + ph, first < 0 ? "none" : abisa_alert_str(kind), first,
				sc.results[ABISA_H_SLIP]);
		}
	}
	CHECK_EQ(missed, 0);
}

/* M2: hashed frames replaced by empty events, payload published, no shift. */
static void miss_muted_hashed_frames(void)
{
	static const int lens[] = {5, 10, 20};
	int missed = 0;

	for (unsigned int i = 0; i < 3; i++) {
		for (int ph = 0; ph < 20; ph += 5) {
			struct scen sc;

			scen_init(&sc);
			add_fault(&sc, FX_MUTE, 1000 + ph, lens[i]);
			run(&sc);
			if (tamper_alerts(&sc) == 0) {
				missed++;
				fprintf(stderr, "    mute %d at %d: no alert (gap %d)\n", lens[i],
					1000 + ph, sc.results[ABISA_H_GAP]);
			}
		}
	}
	CHECK_EQ(missed, 0);
}

/* M3: an altered last window, then the PA lost long enough to pass the deadline. */
static void miss_alter_last_window_pa_gap(void)
{
	int missed = 0;

	/* Payload c covers frames 20(c-1000) .. +19; frame f is generated at
	 * slot f-2. Alter frame 20k+17 (last window), lose the PA from just
	 * after the payload is on air for 400ms (the next 2 payloads). */
	for (int k = 40; k < 46; k++) {
		struct scen sc;

		scen_init(&sc);
		add_fault(&sc, FX_ALTER, 20 * k + 15, 0);
		sc.pa_burst_at = 20 * k + 40;
		sc.pa_burst_len = 40;
		run(&sc);
		if (tamper_alerts(&sc) == 0) {
			missed++;
			fprintf(stderr, "    alter frame %d, PA lost %d..%d: no alert (unres %d)\n",
				20 * k + 17, sc.pa_burst_at, sc.pa_burst_at + sc.pa_burst_len,
				sc.results[ABISA_H_UNRESOLVED]);
		}
	}
	CHECK_EQ(missed, 0);
}

/*
 * M4: a window altered every 1.5 s, each disguised as an early slip (one
 * frame dropped right after the altered one) and the timing restored by a
 * late slip 750ms later. 20 altered windows in 30 s (the fault table caps it).
 */
static void miss_alterations_disguised_as_slips(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.end = 4500;
	for (int x = 600; x < 4400 && sc.nfaults < 60; x += 150) {
		add_fault(&sc, FX_ALTER, x, 0);
		add_fault(&sc, FX_EARLY, x + 1, 1);
		add_fault(&sc, FX_LATE, x + 75, 1);
	}
	run(&sc);
	if (tamper_alerts(&sc) == 0) {
		fprintf(stderr, "    %d altered windows: no alert (slip %d, anomaly infos %d)\n",
			sc.nfaults / 3, sc.results[ABISA_H_SLIP], sc.infos[ABISA_INFO_SLIP_ANOMALY]);
	}
	CHECK(tamper_alerts(&sc) > 0);
}

/* M5: extra frames with new content inserted into a steady tone. */
static void miss_extra_frames_in_tone(void)
{
	int missed = 0;

	for (int n = 1; n <= 4; n++) {
		struct scen sc;

		scen_init(&sc);
		sc.audio = AUDIO_TONE;
		add_fault(&sc, FX_EXTRA_NOW, 1003, n);
		run(&sc);
		if (tamper_alerts(&sc) == 0) {
			missed++;
			fprintf(stderr, "    tone, %d extra frames: no alert\n", n);
		}
	}
	CHECK_EQ(missed, 0);
}

/* ---- probes that pass (covered ground) ---- */

static void ok_single_slips_all_phases(void)
{
	int bad = 0;

	for (int kind = 0; kind < 4; kind++) {
		for (int ph = 0; ph < 20; ph++) {
			struct scen sc;

			scen_init(&sc);
			sc.end = 1100;
			add_fault(&sc, kind < 2 ? FX_EARLY : FX_LATE, 700 + ph, 1 + kind % 2);
			bad += run_clean(&sc, "single slip") != 0;
			CHECK_EQ(sc.early_done + sc.late_done, 1);
		}
	}
	CHECK_EQ(bad, 0);
}

static void ok_slip_pairs_100ms(void)
{
	slip_pair(FX_EARLY, 2, FX_EARLY, 2, 15, "E2 E2 150 ms");
	slip_pair(FX_LATE, 1, FX_EARLY, 1, 10, "L1 E1 100 ms");
	slip_pair(FX_EARLY, 1, FX_LATE, 1, 10, "E1 L1 100 ms");
	slip_pair(FX_EARLY, 1, FX_EARLY, 1, 5, "E1 E1 50 ms");
}

static void ok_pa_110ms_losses(void)
{
	for (unsigned int sd = 1; sd <= 3; sd++) {
		struct scen sc;

		scen_init(&sc);
		sc.rng = sd * 7919u;
		sc.end = 4000;
		sc.pa_interval_us = 110000;
		sc.pa_phase_us = 17000 * sd;
		sc.pa_loss = 0.25;
		sc.sdu_loss = 0.02;
		for (int i = 0; i < 6; i++) {
			add_fault(&sc, (i % 2) ? FX_LATE : FX_EARLY, 600 + 517 * i + (int)sd,
				  1 + i % 2);
		}
		CHECK_EQ(run_clean(&sc, "PA 110 ms"), 0);
		CHECK(sc.results[ABISA_H_OK] > 0);
	}
}

static void ok_counter_and_seq_wrap(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.first_counter = 0xFFF0;
	sc.seq_base = 0xFF00;
	sc.ts_base = 0xFFFFFFFFu - 10000000u; /* SDU timestamps wrap after 10 s */
	sc.end = 2000;
	add_fault(&sc, FX_EARLY, 1103, 1);
	CHECK_EQ(run_clean(&sc, "counter/seq/ts wrap"), 0);
	CHECK(sc.results[ABISA_H_OK] > 300);
}

static void ok_bis2_lost(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.nb = 2;
	sc.end = 2500;
	sc.bis_out = 1;
	sc.bis_out_at = 800;
	sc.bis_out_len = 600;
	sc.sdu_loss_bis[0] = 0.01;
	add_fault(&sc, FX_EARLY, 1001, 2);
	add_fault(&sc, FX_LATE, 1203, 1);
	CHECK_EQ(run_clean(&sc, "BIS 2 lost"), 0);

	scen_init(&sc);
	sc.nb = 2;
	sc.sdu_loss_bis[1] = 0.3;
	add_fault(&sc, FX_EARLY, 1001, 1);
	CHECK_EQ(run_clean(&sc, "BIS 2 30% loss"), 0);
}

static void ok_bursts(void)
{
	for (int len = 200; len <= 300; len += 100) {
		struct scen sc;

		scen_init(&sc);
		sc.end = 2500;
		sc.burst_at = 900;
		sc.burst_len = len;
		add_fault(&sc, FX_EARLY, 950, 1);
		add_fault(&sc, FX_LATE, 1500, 2);
		CHECK_EQ(run_clean(&sc, "burst"), 0);
		CHECK(sc.results[ABISA_H_OK] > 0);
	}
}

static void ok_high_pa_loss_and_delay(void)
{
	for (int d = 0; d <= 12; d += 4) {
		struct scen sc;

		scen_init(&sc);
		sc.end = 3000;
		sc.pa_loss = 0.35;
		sc.sdu_delay = d;
		add_fault(&sc, FX_EARLY, 1001, 1);
		add_fault(&sc, FX_LATE, 1601, 2);
		CHECK_EQ(run_clean(&sc, "PA loss 35% + SDU delay"), 0);
	}
}

static void ok_history_wrap_and_epoch(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.end = 3000;
	sc.pa_burst_at = 800;
	sc.pa_burst_len = 700; /* 7 s without PA: more than the 512-slot history */
	add_fault(&sc, FX_LATE, 1101, 2);
	CHECK_EQ(run_clean(&sc, "7 s PA outage"), 0);

	scen_init(&sc);
	add_fault(&sc, FX_SEQJUMP, 900, 37);
	CHECK_EQ(run_clean(&sc, "sequence jump"), 0);
}

static void ok_hash_off_near_slips(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.end = 2000;
	add_fault(&sc, FX_EARLY, 995, 1);
	add_fault(&sc, FX_HASHOFF, 1000, 0);
	add_fault(&sc, FX_HASHOFF, 1100, 0);
	add_fault(&sc, FX_EARLY, 1104, 2);
	add_fault(&sc, FX_LATE, 1300, 1);
	CHECK_EQ(run_clean(&sc, "hash off/on near slips"), 0);
}

static void ok_long_suspend_and_restart(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.end = 2500;
	add_fault(&sc, FX_SUSPEND, 700, 1000);
	CHECK_EQ(run_clean(&sc, "10 s suspend"), 0);

	scen_init(&sc);
	sc.end = 2000;
	sc.pa_burst_at = 1180;
	sc.pa_burst_len = 60;
	add_fault(&sc, FX_SUSPEND, 1000, 200);
	CHECK_EQ(run_clean(&sc, "suspend with PA loss at the resume"), 0);

	scen_init(&sc);
	add_fault(&sc, FX_RESTART, 1095, 0); /* first new payload in a later second */
	CHECK_EQ(run_clean(&sc, "ABISA restart, counter 0"), 0);
	CHECK(sc.infos[ABISA_INFO_COUNTER_BACK] > 0);
}

static void ok_slips_after_join_and_patterns(void)
{
	int bad = 0;

	for (int j = 0; j < 20; j += 3) {
		for (int k = 0; k < 2; k++) {
			struct scen sc;

			scen_init(&sc);
			sc.end = 900;
			sc.join = 300 + j;
			add_fault(&sc, k ? FX_LATE : FX_EARLY, 300 + j + 12 + 3 * j % 20, 2);
			bad += run_clean(&sc, "slip right after join") != 0;
		}
	}
	for (int k = 0; k < 4; k++) {
		struct scen sc;

		scen_init(&sc);
		sc.audio = AUDIO_PATTERN;
		add_fault(&sc, k < 2 ? FX_EARLY : FX_LATE, 1001 + 7 * k, 1 + k % 2);
		bad += run_clean(&sc, "500 ms pattern + slip") != 0;
	}
	CHECK_EQ(bad, 0);
}

static void ok_detections(void)
{
	struct scen sc;

	scen_init(&sc);
	sc.pa_loss = 0.5;
	add_fault(&sc, FX_FREEZE, 1000, 300);
	run(&sc);
	CHECK(sc.alerts[ABISA_ALERT_FROZEN_PA] > 0);

	scen_init(&sc);
	sc.pa_burst_at = 700;
	sc.pa_burst_len = 300;
	add_fault(&sc, FX_REPLAY, 1000, 0);
	run(&sc);
	CHECK(sc.alerts[ABISA_ALERT_REPLAY] > 0);

	scen_init(&sc);
	sc.sdu_loss = 0.05;
	add_fault(&sc, FX_SKIP, 1002, 3);
	run(&sc);
	CHECK(tamper_alerts(&sc) > 0);

	scen_init(&sc);
	sc.audio = AUDIO_PATTERN;
	add_fault(&sc, FX_EXTRA, 1000, 3);
	run(&sc);
	CHECK(sc.alerts[ABISA_ALERT_EXTRA_FRAMES] > 0);
}

/* ---- robustness ---- */

static void robust_garbage(void)
{
	struct abisa_verifier *v = &g_v;
	struct scen sc;
	struct abisa_verifier_cfg vcfg = {.crypto = &crypto, .keys = (const uint8_t(*)[32])pub,
					 .num_keys = 1, .on_event = on_event, .user = &sc};
	static uint8_t buf[600];

	scen_init(&sc);
	sc.rng = 777;
	abisa_verifier_init(v, &vcfg);
	for (int round = 0; round < 20; round++) {
		struct abisa_stream st = {.broadcast_id = BID, .num_bis = (uint8_t)(rnd(&sc) % 4),
					 .base_bis_count = (uint8_t)(rnd(&sc) % 50),
					 .sdu_interval_us = rnd(&sc) % 3 ? 10000 : rnd(&sc) % 200000,
					 .pa_interval_us = rnd(&sc) % 3 ? 100000 : rnd(&sc) % 3000000};
		int64_t now = (int64_t)(rnd(&sc) % 1000000000u);

		abisa_verifier_start(v, &st, now);
		for (int i = 0; i < 3000; i++) {
			unsigned int r = rnd(&sc);

			now += (int64_t)(rnd(&sc) % 30000) - (r % 17 == 0 ? 500000 : 0);
			if (r % 991 == 0) {
				now += 3600LL * 1000000;
			}
			for (size_t k = 0; k < sizeof(buf); k++) {
				buf[k] = (uint8_t)rnd(&sc);
			}
			if (r % 3 == 0) {
				/* a PA report: random, or an ABISA-looking AD with random fields */
				size_t len = rnd(&sc) % sizeof(buf);

				if (r % 2 == 0 && len > 20) {
					buf[0] = (uint8_t)(len - 1);
					buf[1] = 0xFF;
					buf[2] = (uint8_t)(ABISA_COMPANY_ID & 0xFFu);
					buf[3] = (uint8_t)(ABISA_COMPANY_ID >> 8);
					buf[4] = 1;
				}
				abisa_rx_pa(v, r % 101 == 0 ? NULL : buf, r % 101 == 0 ? 0 : len, now);
			} else {
				abisa_rx_sdu(v, (uint8_t)(rnd(&sc) % 4), (uint16_t)rnd(&sc),
					    rnd(&sc) % 2, rnd(&sc), (enum abisa_sdu_status)(rnd(&sc) % 6),
					    r % 7 == 0 ? NULL : buf, rnd(&sc) % 400, now);
			}
			if (r % 5 == 0) {
				abisa_rx_tick(v, now);
			}
		}
		abisa_verifier_stop(v, now);
	}
	CHECK(1);
}

static void clock_jumps(const int64_t *times, unsigned int n);

/* Clock jumps an app could produce: back an hour, forward a year, up to 2^61 us. */
static void robust_clock_jumps(void)
{
	static const int64_t times[] = {
		1000000, 2000000, 1000000 - 3600LL * 1000000, 86400LL * 1000000 * 365,
		(int64_t)1 << 61, 5000000, -((int64_t)1 << 61), 0,
	};

	clock_jumps(times, sizeof(times) / sizeof(times[0]));
	CHECK(1);
}

/* R1: clock values near the int64 ends: signed overflow (UB) in time differences. */
static void robust_int64_clock_extremes(void)
{
	static const int64_t times[] = {
		1000000, INT64_MAX - 1000000, INT64_MIN + 1000000, 0,
	};

	clock_jumps(times, sizeof(times) / sizeof(times[0]));
	CHECK(1); /* fails under UBSAN_OPTIONS=halt_on_error=1 (as registered in ctest) */
}

static void clock_jumps(const int64_t *times, unsigned int n)
{
	struct abisa_verifier *v = &g_v;
	struct scen sc;
	struct abisa_verifier_cfg vcfg = {.crypto = &crypto, .keys = (const uint8_t(*)[32])pub,
					 .num_keys = 1, .on_event = on_event, .user = &sc};
	struct abisa_stream st = {.broadcast_id = BID, .num_bis = 1, .base_bis_count = 1,
				 .sdu_interval_us = 10000, .pa_interval_us = 100000};
	uint8_t pa[300], sdu[SDU];
	size_t pa_len = put_base(pa);
	struct abisa_builder b;
	struct abisa_builder_cfg bcfg = {
		.version = ABISA_VERSION_1, .broadcast_id = BID, .num_bis = 1, .hashes_per_bis = 4};
	struct abisa_unsigned u;

	scen_init(&sc);
	abisa_builder_init(&b, &bcfg, &crypto, 7);
	memset(sdu, 0x33, sizeof(sdu));
	for (int i = 0; i < 20; i++) {
		struct abisa_buf bb = {.p = sdu, .len = SDU};

		abisa_builder_push(&b, (uint32_t)i, &bb);
	}
	abisa_builder_take(&b, &u);
	pa_len += abisa_builder_finalize(&b, &u, BID, 99, ABISA_LAG_PRESENT | 3, pa + pa_len,
					sizeof(pa) - pa_len);
	abisa_verifier_init(v, &vcfg);
	abisa_verifier_start(v, &st, times[0]);
	for (unsigned int i = 0; i < n; i++) {
		for (int k = 0; k < 30; k++) {
			abisa_rx_sdu(v, 0, (uint16_t)(i * 40 + (unsigned int)k), true,
				    (uint32_t)(i * 400000 + (unsigned int)k * 10000), ABISA_SDU_VALID, sdu,
				    SDU, times[i] + k * 10000);
		}
		abisa_rx_pa(v, pa, pa_len, times[i] + 5000);
		abisa_rx_tick(v, times[i] + 9000);
	}
	abisa_verifier_stop(v, 0);
}

int main(int argc, char **argv)
{
	static const struct {
		const char *name;
		void (*fn)(void);
	} sweeps[] = {
		{"sweep_pairs", sweep_pairs},     {"sweep_single", sweep_single},
		{"sweep_suspend", sweep_suspend}, {"sweep_lag", sweep_lag},
		{"sweep_tone", sweep_tone},       {"sweep_burst", sweep_burst},
		{"sweep_attack", sweep_attack},   {"sweep_attack3", sweep_attack3},
		{"sweep_attack4", sweep_attack4}, {"sweep_soft", sweep_soft},
		{"sweep_tent", sweep_tent},       {"sweep_keep", sweep_keep},
		{"sweep_gap", sweep_gap},         {"sweep_r6a", sweep_r6a},
		{"sweep_r6b", sweep_r6b},         {"sweep_r6c", sweep_r6c},
		{"sweep_r6d", sweep_r6d},
	};
#define T(fn) {#fn, fn}
	static const struct {
		const char *name;
		void (*fn)(void);
	} tests[] = {
		T(fa_two_late_slips_50ms),
		T(fa_late_then_early_slip_50ms),
		T(fa_early_then_late_slip_50ms),
		T(limit_two_early_slips_no_window_between),
		T(fa_short_suspend),
		T(fa_suspend_null_events_lost),
		T(fa_late_slip_in_silence),
		T(fa_join_in_silence),
		T(fa_lag_overstated),
		T(fa_lag_understated),
		T(fa_restart_same_second),
		T(fa_rejoin_same_payload),
		T(fa_burst_early_slip_at_burst_end),
		T(fa_burst_two_early_slips_300ms),
		T(fa_burst_short_suspend_in_silence),
		T(fa_frozen_with_overstated_lag),
		T(miss_alter_next_to_lost_sdu),
		T(miss_alter_after_lost_sdu_in_silence),
		T(miss_extra_frames_behind_lost_sdu),
		T(miss_alter_before_silence),
		T(miss_skip3_next_to_silence),
		T(miss_skip_during_pa_outage_in_burst),
		T(miss_alter_after_segment_break_periodic),
		T(miss_sustained_alteration),
		T(miss_tamper_while_ambiguous),
		T(miss_alter_in_tone),
		T(miss_alter_in_silence_locked),
		T(miss_muted_hashed_frames),
		T(miss_alter_last_window_pa_gap),
		T(miss_alterations_disguised_as_slips),
		T(miss_extra_frames_in_tone),
		T(fa_short_gap_then_slip),
		T(fa_stuck_tentative_after_break),
		T(fa_soft_lag_after_delay_change),
		T(fa_late_pa_update_burst),
		T(miss_three_in_a_row_confirms_copy),
		T(miss_extra_frames_behind_jam),
		T(miss_altered_first_frame_after_break),
		T(miss_alter_while_ambiguous_lag_absent),
		T(miss_alter_after_gap_and_break_lag_absent),
		T(fa_period_late_lock_lag_absent),
		T(ok_single_slips_all_phases),
		T(ok_slip_pairs_100ms),
		T(ok_pa_110ms_losses),
		T(ok_counter_and_seq_wrap),
		T(ok_bis2_lost),
		T(ok_bursts),
		T(ok_high_pa_loss_and_delay),
		T(ok_history_wrap_and_epoch),
		T(ok_hash_off_near_slips),
		T(ok_long_suspend_and_restart),
		T(ok_slips_after_join_and_patterns),
		T(ok_detections),
		T(robust_garbage),
		T(robust_no_false_ok),
		T(robust_clock_jumps),
		T(robust_int64_clock_extremes),
	};
#undef T
	bool ran = false;

	if (abisa_openssl_init(&ossl, &crypto, (const uint8_t *)seed) != 0 ||
	    abisa_openssl_public_key((const uint8_t *)seed, pub[0]) != 0) {
		return 1;
	}
	g_verbose = argc > 2 && strcmp(argv[2], "-v") == 0;
	if (argc > 1 && strcmp(argv[1], "scen") == 0) {
		int r = scen_cli(argc, argv);

		abisa_openssl_deinit(&ossl);
		return r;
	}
	for (unsigned int i = 0; i < sizeof(sweeps) / sizeof(sweeps[0]); i++) {
		if (argc > 1 && strcmp(argv[1], sweeps[i].name) == 0) {
			sweeps[i].fn();
			abisa_openssl_deinit(&ossl);
			return 0;
		}
	}
	for (unsigned int i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		if (argc < 2 || strcmp(argv[1], tests[i].name) == 0 ||
		    (argv[1][0] != '\0' && argv[1][strlen(argv[1]) - 1] == '_' &&
		     strncmp(argv[1], tests[i].name, strlen(argv[1])) == 0)) {
			harness_run(tests[i].name, tests[i].fn);
			ran = true;
		}
	}
	abisa_openssl_deinit(&ossl);
	if (!ran) {
		fprintf(stderr, "no test named %s\n", argv[1]);
		return 2;
	}
	return harness_done();
}
