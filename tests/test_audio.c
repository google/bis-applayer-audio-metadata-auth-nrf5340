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
 * Host tests of the receiver's USB audio logic: codec configuration and SDU
 * sequencing (logic/src/abisa_audio_in.c), the earbud model
 * (logic/src/abisa_earbud.c) and the PCM ring, drift-steering reader, gain and
 * meter (logic/src/abisa_pcm.c), plus liblc3 decoding through them.
 */
#include <math.h>
#include <stdlib.h>

#include "harness.h"
#include "lc3.h"
#include "abisa/abisa_audio_in.h"
#include "abisa/abisa_earbud.h"
#include "abisa/abisa_pcm.h"

/* ---- earbud model ---- */

static const struct abisa_earbud_cfg live_cfg = {
	.link_ms = 50,
	.stop_ms = ABISA_EAR_DRAIN,
	.start_ms = ABISA_EAR_LIVE,
	.join_ms = 20,
	.pd_ms = 40,
	.biginfo_timeout_ms = 500,
};

/* Poll every ms from *t to until; return the first change, or false. */
static bool poll_until(struct abisa_earbud *e, int64_t *t, int64_t until, struct abisa_earbud_event *ev)
{
	for (; *t <= until; (*t)++) {
		if (abisa_earbud_poll(e, *t, ev)) {
			return true;
		}
	}
	return false;
}

/* A stream starts at t0 and the earbud joins after the next BIGInfo at t0 + 30. */
static void join_at(struct abisa_earbud *e, int64_t t0)
{
	struct abisa_earbud_event ev;
	int64_t t = t0;

	CHECK(abisa_earbud_stream(e, true, t0, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_JOINING);
	CHECK(!abisa_earbud_playing(e));
	abisa_earbud_biginfo(e, t0 + 30);
	CHECK(poll_until(e, &t, t0 + 1000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_LISTENING);
	CHECK_EQ(ev.why, ABISA_EAR_WHY_JOINED);
	CHECK_EQ(ev.at_ms, t0 + 30 + 20 + 40);
	CHECK_EQ(ev.req_ms, t0);
}

static void test_earbud_join(void)
{
	struct abisa_earbud e;

	abisa_earbud_init(&e, &live_cfg);
	CHECK_EQ(e.state, ABISA_EAR_NO_STREAM);
	CHECK(!abisa_earbud_playing(&e));
	join_at(&e, 1000);
	CHECK(abisa_earbud_playing(&e));
	CHECK(abisa_earbud_bis_synced(&e));
	CHECK_EQ(e.starts, 1);
}

static void test_earbud_deauth_reauth(void)
{
	struct abisa_earbud e;
	struct abisa_earbud_event ev;
	int64_t t;

	abisa_earbud_init(&e, &live_cfg);
	join_at(&e, 0);

	/* BIS sync off at 1000 lands at 1050; the buffer drains for 40ms. */
	CHECK(!abisa_earbud_write(&e, false, true, 1000, &ev));
	t = 1000;
	CHECK(poll_until(&e, &t, 2000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_STOPPING);
	CHECK_EQ(ev.why, ABISA_EAR_WHY_BIS_OFF);
	CHECK_EQ(ev.at_ms, 1050);
	CHECK_EQ(ev.req_ms, 1000);
	CHECK(abisa_earbud_playing(&e));
	CHECK(!abisa_earbud_bis_synced(&e));
	CHECK(poll_until(&e, &t, 2000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_PA_ONLY);
	CHECK_EQ(ev.why, ABISA_EAR_WHY_DRAINED);
	CHECK_EQ(ev.at_ms, 1090);
	CHECK(!abisa_earbud_playing(&e));

	/* BIS sync on at 2000 lands at 2050; a BIGInfo before that is ignored. */
	CHECK(!abisa_earbud_write(&e, true, true, 2000, &ev));
	t = 2000;
	CHECK(poll_until(&e, &t, 2060, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_JOINING);
	CHECK_EQ(ev.at_ms, 2050);
	abisa_earbud_biginfo(&e, 2040);
	CHECK(!poll_until(&e, &t, 2200, &ev));
	abisa_earbud_biginfo(&e, 2210);
	t = 2201;
	CHECK(poll_until(&e, &t, 3000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_LISTENING);
	CHECK_EQ(ev.at_ms, 2210 + 20 + 40);
	CHECK_EQ(ev.req_ms, 2000);
	CHECK_EQ(e.stops, 1);
	CHECK_EQ(e.starts, 2);
}

static void test_earbud_writes_in_order(void)
{
	struct abisa_earbud e;
	struct abisa_earbud_event ev;
	int64_t t = 1000;

	abisa_earbud_init(&e, &live_cfg);
	join_at(&e, 0);
	/*
	 * Off, then on 10ms later: both reach the earbud, 50ms apart. Its
	 * 40ms buffer runs out before the second one lands.
	 */
	abisa_earbud_write(&e, false, true, 1000, NULL);
	abisa_earbud_write(&e, true, true, 1010, NULL);
	CHECK(poll_until(&e, &t, 2000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_STOPPING);
	CHECK_EQ(ev.at_ms, 1050);
	CHECK(poll_until(&e, &t, 2000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_PA_ONLY);
	CHECK_EQ(ev.at_ms, 1090);
	CHECK(poll_until(&e, &t, 2000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_JOINING);
	CHECK_EQ(ev.at_ms, 1100);
	CHECK_EQ(ev.req_ms, 1010);
	/* Off, on, off: the last desired state wins after the one in flight. */
	abisa_earbud_biginfo(&e, 1150);
	CHECK(poll_until(&e, &t, 2000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_LISTENING);
	abisa_earbud_write(&e, false, true, 3000, NULL);
	abisa_earbud_write(&e, true, true, 3001, NULL);
	abisa_earbud_write(&e, false, true, 3002, NULL);
	t = 3000;
	CHECK(poll_until(&e, &t, 4000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_STOPPING);
	CHECK(poll_until(&e, &t, 4000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_PA_ONLY);
	CHECK(!poll_until(&e, &t, 4000, &ev));
	CHECK(!e.want_bis);
}

static void test_earbud_fixed_delays(void)
{
	struct abisa_earbud_cfg cfg = live_cfg;
	struct abisa_earbud e;
	struct abisa_earbud_event ev;
	int64_t t;

	cfg.link_ms = 0;
	cfg.stop_ms = 0;
	cfg.start_ms = 300;
	abisa_earbud_init(&e, &cfg);
	CHECK(abisa_earbud_stream(&e, true, 0, &ev));
	t = 0;
	CHECK(poll_until(&e, &t, 1000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_LISTENING);
	CHECK_EQ(ev.at_ms, 300);
	/* No link delay and no drain: silent at once. */
	CHECK(abisa_earbud_write(&e, false, true, 1000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_PA_ONLY);
	CHECK(abisa_earbud_write(&e, true, true, 2000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_JOINING);
	t = 2000;
	CHECK(poll_until(&e, &t, 3000, &ev));
	CHECK_EQ(ev.at_ms, 2300);
}

static void test_earbud_biginfo_timeout(void)
{
	struct abisa_earbud e;
	struct abisa_earbud_event ev;
	int64_t t = 0;

	abisa_earbud_init(&e, &live_cfg);
	CHECK(abisa_earbud_stream(&e, true, 0, &ev));
	CHECK(poll_until(&e, &t, 5000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_LISTENING);
	CHECK_EQ(ev.why, ABISA_EAR_WHY_JOINED_NO_BIGINFO);
	CHECK_EQ(ev.at_ms, 500 + 20 + 40);
}

static void test_earbud_stream_loss(void)
{
	struct abisa_earbud e;
	struct abisa_earbud_event ev;
	int64_t t;

	abisa_earbud_init(&e, &live_cfg);
	join_at(&e, 0);
	CHECK(abisa_earbud_stream(&e, false, 1000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_NO_STREAM);
	CHECK_EQ(ev.why, ABISA_EAR_WHY_STREAM_LOST);
	CHECK(!abisa_earbud_playing(&e));
	/* Told BIS sync off while there is no stream: back to PA only. */
	CHECK(!abisa_earbud_write(&e, false, false, 1100, &ev));
	CHECK_EQ(e.state, ABISA_EAR_NO_STREAM);
	CHECK(abisa_earbud_stream(&e, true, 1200, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_PA_ONLY);
	/* An over-the-air write takes effect at once. */
	CHECK(abisa_earbud_write(&e, true, false, 1300, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_JOINING);
	CHECK_EQ(ev.req_ms, 1300);
	abisa_earbud_biginfo(&e, 1310);
	t = 1300;
	CHECK(poll_until(&e, &t, 2000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_LISTENING);
	CHECK_EQ(ev.at_ms, 1370);
	/* BIS sync off while joining aborts the join. */
	CHECK(abisa_earbud_stream(&e, false, 3000, NULL));
	CHECK(abisa_earbud_stream(&e, true, 3100, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_JOINING);
	CHECK(abisa_earbud_write(&e, false, false, 3110, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_PA_ONLY);
}

static void test_earbud_link_change_in_flight(void)
{
	struct abisa_earbud_cfg cfg = live_cfg;
	struct abisa_earbud e;
	struct abisa_earbud_event ev;
	int64_t t = 1000;

	abisa_earbud_init(&e, &live_cfg);
	join_at(&e, 0);
	abisa_earbud_write(&e, false, true, 1000, NULL);
	cfg.link_ms = 0;
	abisa_earbud_set_cfg(&e, &cfg);
	abisa_earbud_write(&e, true, true, 1010, NULL); /* behind the one in flight */
	CHECK(poll_until(&e, &t, 2000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_STOPPING);
	CHECK_EQ(ev.at_ms, 1050);
	CHECK(poll_until(&e, &t, 2000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_JOINING);
	CHECK_EQ(ev.at_ms, 1050);
	/* With no write in flight, the next one applies at once. */
	abisa_earbud_biginfo(&e, 1060);
	CHECK(poll_until(&e, &t, 2000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_LISTENING);
	CHECK(abisa_earbud_write(&e, false, true, 2000, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_STOPPING);
}

/* A write queued behind one that is due but not yet polled lands after it was made. */
static void test_earbud_latched_behind_due_flight(void)
{
	struct abisa_earbud_cfg cfg = live_cfg;
	struct abisa_earbud e;
	struct abisa_earbud_event ev;

	cfg.link_ms = 4;
	abisa_earbud_init(&e, &cfg);
	join_at(&e, 0);
	abisa_earbud_write(&e, false, true, 100, NULL); /* lands at 104 */
	abisa_earbud_write(&e, true, true, 200, NULL);  /* polled late: still queued */
	CHECK(abisa_earbud_poll(&e, 200, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_STOPPING);
	CHECK_EQ(ev.at_ms, 104);
	/* Its drain ends at 144, then the second write lands at 204, not 108. */
	CHECK(abisa_earbud_poll(&e, 200, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_PA_ONLY);
	CHECK(!abisa_earbud_poll(&e, 203, &ev));
	CHECK(abisa_earbud_poll(&e, 204, &ev));
	CHECK_EQ(ev.to, ABISA_EAR_JOINING);
	CHECK_EQ(ev.at_ms, 204);
	CHECK(ev.at_ms >= ev.req_ms);
}

/* ---- codec configuration and SDU sequencing ---- */

static void test_codec_cfg(void)
{
	/* 16 kHz, 10ms, front left, 40 octets; then a BIS that says 48 kHz. */
	static const uint8_t sg[] = {0x02, 0x01, 0x03, 0x02, 0x02, 0x01, 0x05, 0x03,
				     0x01, 0x00, 0x00, 0x00, 0x03, 0x04, 0x28, 0x00};
	static const uint8_t bis[] = {0x02, 0x01, 0x08};
	static const uint8_t two_ch[] = {0x05, 0x03, 0x03, 0x00, 0x00, 0x00};
	static const uint8_t two_blk[] = {0x02, 0x05, 0x02};
	static const uint8_t past_end[] = {0x02, 0x01, 0x03, 0x05, 0x04, 0x28};
	static const uint8_t bad_freq[] = {0x02, 0x01, 0x0e};
	struct abisa_codec_cfg c;

	abisa_codec_cfg_init(&c);
	CHECK_EQ(abisa_codec_cfg_check(&c, ABISA_CODING_FORMAT_LC3, 16000), ABISA_CODEC_NO_FREQ);
	CHECK_EQ(abisa_codec_cfg_parse(&c, sg, sizeof(sg)), 0);
	CHECK_EQ(c.sr_hz, 16000);
	CHECK_EQ(c.dt_us, 10000);
	CHECK_EQ(c.octets, 40);
	CHECK_EQ(c.channels, 1);
	CHECK_EQ(abisa_codec_cfg_check(&c, ABISA_CODING_FORMAT_LC3, 16000), ABISA_CODEC_OK);
	CHECK_EQ(abisa_codec_cfg_check(&c, 0xFF, 16000), ABISA_CODEC_NOT_LC3);
	CHECK_EQ(abisa_codec_cfg_parse(&c, bis, sizeof(bis)), 0);
	CHECK_EQ(c.sr_hz, 48000);
	CHECK_EQ(abisa_codec_cfg_check(&c, ABISA_CODING_FORMAT_LC3, 16000),
		 ABISA_CODEC_RATE_ABOVE_OUTPUT);
	CHECK_EQ(abisa_codec_cfg_check(&c, ABISA_CODING_FORMAT_LC3, 48000), ABISA_CODEC_OK);
	CHECK_EQ(abisa_codec_cfg_parse(&c, two_ch, sizeof(two_ch)), 0);
	CHECK_EQ(c.channels, 2);
	CHECK_EQ(abisa_codec_cfg_check(&c, ABISA_CODING_FORMAT_LC3, 48000), ABISA_CODEC_MULTI_FRAME);
	abisa_codec_cfg_init(&c);
	CHECK_EQ(abisa_codec_cfg_parse(&c, sg, sizeof(sg)), 0);
	CHECK_EQ(abisa_codec_cfg_parse(&c, two_blk, sizeof(two_blk)), 0);
	CHECK_EQ(abisa_codec_cfg_check(&c, ABISA_CODING_FORMAT_LC3, 16000), ABISA_CODEC_MULTI_FRAME);
	/* Malformed: an entry past the end, a frequency code out of range. */
	abisa_codec_cfg_init(&c);
	CHECK_EQ(abisa_codec_cfg_parse(&c, past_end, sizeof(past_end)), -1);
	CHECK_EQ(c.sr_hz, 16000); /* the entry before it still applies */
	CHECK_EQ(c.octets, 0);
	CHECK_EQ(abisa_codec_cfg_parse(&c, bad_freq, sizeof(bad_freq)), -1);
	CHECK_EQ(abisa_codec_cfg_check(&c, ABISA_CODING_FORMAT_LC3, 16000), ABISA_CODEC_NO_DURATION);
	c.dt_us = 10000;
	CHECK_EQ(abisa_codec_cfg_check(&c, ABISA_CODING_FORMAT_LC3, 16000), ABISA_CODEC_NO_OCTETS);
}

static void test_seq(void)
{
	struct abisa_seq s = {0};
	bool reset;

	CHECK_EQ(abisa_seq_next(&s, 100, 1000, 200, 10, &reset), 0);
	CHECK(!reset);
	CHECK_EQ(abisa_seq_next(&s, 101, 1010, 200, 10, &reset), 0);
	CHECK_EQ(abisa_seq_next(&s, 101, 1011, 200, 10, &reset), -1); /* repeat */
	CHECK_EQ(abisa_seq_next(&s, 99, 1012, 200, 10, &reset), -1);  /* older */
	CHECK_EQ(abisa_seq_next(&s, 104, 1040, 200, 10, &reset), 2);  /* 102, 103 lost */
	CHECK(!reset);
	/* Wrap of the 16-bit sequence number. */
	s.last = 65534;
	CHECK_EQ(abisa_seq_next(&s, 0, 1050, 200, 10, &reset), 1);
	/* A gap above the fill limit, and a pause: new timelines. */
	CHECK_EQ(abisa_seq_next(&s, 50, 1060, 200, 10, &reset), 0);
	CHECK(reset);
	CHECK_EQ(abisa_seq_next(&s, 51, 1300, 200, 10, &reset), 0);
	CHECK(reset);
	/* The 32-bit ms clock wraps. */
	s.last_ms = 0xFFFFFFF0u;
	CHECK_EQ(abisa_seq_next(&s, 52, 5, 200, 10, &reset), 0);
	CHECK(!reset);
}

/* ---- PCM ring and reader ---- */

#define RATE 16000
#define TAU  6.283185307179586
#define RING 4096

static int16_t ring_buf[RING];

static struct abisa_pcm_reader_cfg reader_cfg(void)
{
	struct abisa_pcm_reader_cfg c = {
		.target = 640,      /* 40ms */
		.max_excess = 1760, /* skip above 150ms */
		.rate_hz = RATE,
		.calls_per_s = 1000,
		.max_ppm = 2000,
	};
	return c;
}

static void test_ring_basics(void)
{
	struct abisa_pcm_ring q;
	struct abisa_pcm_reader rd;
	struct abisa_pcm_reader_cfg c = reader_cfg();
	int16_t in[160], out[16];

	for (int i = 0; i < 160; i++) {
		in[i] = (int16_t)(i * 100);
	}
	abisa_pcm_ring_init(&q, ring_buf, RING, 200);
	/* No reader yet: the producer discards. */
	CHECK(!abisa_pcm_ring_write(&q, in, 160, 1000));
	CHECK_EQ(q.discarded, 1);
	abisa_pcm_reader_init(&rd, &q, &c);
	CHECK(!abisa_pcm_reader_read(&rd, out, 16, 1000)); /* silence while priming */
	CHECK_EQ(out[0], 0);
	for (int k = 0; k < 4; k++) {
		CHECK(abisa_pcm_ring_write(&q, in, 160, 1000));
	}
	CHECK_EQ(abisa_pcm_ring_fill(&q), 640);
	/* At the target fill it plays, sample for sample (no correction yet). */
	CHECK(abisa_pcm_reader_read(&rd, out, 16, 1001));
	for (int i = 0; i < 16; i++) {
		CHECK_EQ(out[i], i * 100);
	}
	/* Overflow: what doesn't fit isn't written. */
	for (int k = 0; k < 30; k++) {
		abisa_pcm_ring_write(&q, in, 160, 1001);
	}
	CHECK(q.overflows > 0);
	CHECK(abisa_pcm_ring_fill(&q) <= RING);
}

static void test_reader_underrun_and_restart(void)
{
	struct abisa_pcm_ring q;
	struct abisa_pcm_reader rd;
	struct abisa_pcm_reader_cfg c = reader_cfg();
	int16_t in[160], out[16];
	int64_t t = 0;

	for (int i = 0; i < 160; i++) {
		in[i] = 1000;
	}
	abisa_pcm_ring_init(&q, ring_buf, RING, 200);
	abisa_pcm_reader_init(&rd, &q, &c);
	abisa_pcm_reader_read(&rd, out, 16, t);
	for (int k = 0; k < 4; k++) {
		CHECK(abisa_pcm_ring_write(&q, in, 160, t));
	}
	/* 640 samples last 40 reads of 16; the 41st underruns. */
	int audio = 0;

	for (int i = 0; i < 45; i++) {
		audio += abisa_pcm_reader_read(&rd, out, 16, ++t) ? 1 : 0;
	}
	CHECK(audio >= 38 && audio <= 40);
	CHECK_EQ(rd.underruns, 1);
	CHECK_EQ(out[0], 0);
	/*
	 * A pause in the reads while the producer keeps writing every 10ms:
	 * once the reads haven't moved for 200ms it discards; the reader then
	 * restarts from new audio.
	 */
	q.overflows = 0;
	for (int k = 0; k < 50; k++) {
		abisa_pcm_ring_write(&q, in, 160, t + 10 * k);
	}
	CHECK(q.discarded >= 25);
	t += 500;
	CHECK(!abisa_pcm_reader_read(&rd, out, 16, t));
	CHECK_EQ(rd.restarts, 1);
	CHECK(abisa_pcm_ring_write(&q, in, 160, t));
	/* Too full: it skips ahead to the target. */
	for (int k = 0; k < 20; k++) {
		abisa_pcm_ring_write(&q, in, 160, t);
	}
	CHECK(abisa_pcm_reader_read(&rd, out, 16, t + 1));
	CHECK_EQ(rd.skips, 1);
	CHECK(abisa_pcm_ring_fill(&q) <= c.target);
}

/* A write stamped earlier than the last read (another thread's clock) is fine. */
static void test_ring_write_older_than_read(void)
{
	struct abisa_pcm_ring q;
	struct abisa_pcm_reader rd;
	struct abisa_pcm_reader_cfg c = reader_cfg();
	int16_t in[160] = {0}, out[16];

	abisa_pcm_ring_init(&q, ring_buf, RING, 200);
	abisa_pcm_reader_init(&rd, &q, &c);
	abisa_pcm_reader_read(&rd, out, 16, 1001);
	CHECK(abisa_pcm_ring_write(&q, in, 160, 1000));
	CHECK_EQ(q.discarded, 0);
}

/* Counters near their wrap: samples near 2^32. */
static void test_ring_wrap(void)
{
	struct abisa_pcm_ring q;
	struct abisa_pcm_reader rd;
	struct abisa_pcm_reader_cfg c = reader_cfg();
	int16_t in[160], out[16];
	int64_t t = 0;
	int audio = 0;

	for (int i = 0; i < 160; i++) {
		in[i] = (int16_t)i;
	}
	abisa_pcm_ring_init(&q, ring_buf, RING, 200);
	q.w = q.r = 0xFFFFFF00u;
	abisa_pcm_reader_init(&rd, &q, &c);
	for (int k = 0; k < 2000; k++) {
		if (k % 10 == 0) {
			abisa_pcm_ring_write(&q, in, 160, t);
		}
		audio += abisa_pcm_reader_read(&rd, out, 16, t) ? 1 : 0;
		t++;
	}
	CHECK(q.w < 0x1000000u); /* wrapped */
	CHECK(audio > 1900);
	CHECK_EQ(rd.underruns, 0);
	CHECK_EQ(q.overflows, 0);
}

/* A simple deterministic generator for the jitter tests. */
static uint32_t lcg(uint32_t *s)
{
	*s = *s * 1664525u + 1013904223u;
	return *s >> 8;
}

/*
 * SDUs every 10ms (+-ppm) with +-3ms of jitter and the occasional 30ms
 * burst, each stamped 0.9ms before it is written (decode time, another
 * thread's clock); reads every 1ms with up to 0.9ms of lateness. After the
 * first second: no discard, overflow, underrun or skip.
 */
static void jitter_run(int ppm)
{
	struct abisa_pcm_ring q;
	struct abisa_pcm_reader rd;
	struct abisa_pcm_reader_cfg c = reader_cfg();
	int16_t in[160] = {0}, out[16];
	uint32_t s = 12345u + (uint32_t)ppm;
	double period_us = 10000.0 / (1.0 + ppm * 1e-6);
	int64_t next_p_us = 0, next_c_us = 0;
	uint32_t und0 = 0, skip0 = 0, disc0 = 0;
	int k = 0;

	abisa_pcm_ring_init(&q, ring_buf, RING, 200);
	abisa_pcm_reader_init(&rd, &q, &c);
	for (int64_t t_us = 0; t_us < 120LL * 1000000; t_us += 100) {
		if (t_us >= next_c_us) {
			abisa_pcm_reader_read(&rd, out, 16, t_us / 1000);
			next_c_us += 1000;
			next_c_us = (next_c_us / 1000) * 1000 + (int64_t)(lcg(&s) % 900);
		}
		if (t_us >= next_p_us) {
			abisa_pcm_ring_write(&q, in, 160, (t_us - 900) / 1000);
			k++;
			int64_t jit = (int64_t)(lcg(&s) % 6000) - 3000;

			if (k % 500 == 0) {
				jit += 30000; /* a burst: 3 SDUs late at once */
			}
			next_p_us = (int64_t)(k * period_us) + jit;
		}
		if (t_us == 1000000) {
			und0 = rd.underruns;
			skip0 = rd.skips;
			disc0 = q.discarded;
		}
	}
	CHECK_EQ(q.discarded, disc0);
	CHECK_EQ(q.overflows, 0);
	CHECK_EQ(rd.underruns, und0);
	CHECK_EQ(rd.skips, skip0);
}

static void test_reader_jitter(void)
{
	jitter_run(0);
	jitter_run(500);
	jitter_run(-500);
}

/* The target can move (to the presentation delay); the reader follows. */
static void test_reader_target_change(void)
{
	struct abisa_pcm_ring q;
	struct abisa_pcm_reader rd;
	struct abisa_pcm_reader_cfg c = reader_cfg();
	int16_t in[160] = {0}, out[16];
	int64_t t = 0;

	abisa_pcm_ring_init(&q, ring_buf, RING, 200);
	abisa_pcm_reader_init(&rd, &q, &c);
	abisa_pcm_reader_set_target(&rd, 1280); /* 80ms */
	for (int k = 0; k < 60000; k++) {
		if (k % 10 == 0) {
			abisa_pcm_ring_write(&q, in, 160, t);
		}
		abisa_pcm_reader_read(&rd, out, 16, t);
		t++;
	}
	CHECK(abisa_pcm_ring_fill(&q) > 1280 - 200 && abisa_pcm_ring_fill(&q) < 1280 + 200);
	CHECK_EQ(rd.underruns, 0);
}

/*
 * A producer clocked ppm off the consumer: 160 samples every 10ms of its
 * clock, read 16 per ms. After the reader locks: no underrun or skip, the fill
 * stays near the target, and the correction matches the offset.
 */
static void drift_run(int ppm, int minutes)
{
	struct abisa_pcm_ring q;
	struct abisa_pcm_reader rd;
	struct abisa_pcm_reader_cfg c = reader_cfg();
	int16_t in[160], out[16];
	double period_us = 10000.0 / (1.0 + ppm * 1e-6);
	double next_p = 0;
	int64_t end_us = (int64_t)minutes * 60 * 1000000;
	uint32_t fill_min = UINT32_MAX, fill_max = 0;
	uint32_t und0 = 0, skip0 = 0;
	int32_t prev_out = 0;
	bool first = true;
	uint32_t seq = 0;
	int64_t ppm_sum = 0, ppm_n = 0;

	abisa_pcm_ring_init(&q, ring_buf, RING, 200);
	abisa_pcm_reader_init(&rd, &q, &c);
	for (int64_t t_us = 0; t_us < end_us; t_us += 1000) {
		while (next_p <= (double)t_us) {
			/* A slow ramp, so that the output must rise smoothly too. */
			for (int i = 0; i < 160; i++) {
				in[i] = (int16_t)(((seq * 160 + (uint32_t)i) % 32768) - 16384);
			}
			seq++;
			abisa_pcm_ring_write(&q, in, 160, t_us / 1000);
			next_p += period_us;
		}
		bool audio = abisa_pcm_reader_read(&rd, out, 16, t_us / 1000);

		if (t_us >= end_us - 10 * 1000000) {
			ppm_sum += abisa_pcm_reader_ppm(&rd);
			ppm_n++;
		}

		if (t_us == 60 * 1000000) {
			und0 = rd.underruns;
			skip0 = rd.skips;
		}
		if (t_us >= 60 * 1000000) {
			uint32_t f = abisa_pcm_ring_fill(&q);

			fill_min = f < fill_min ? f : fill_min;
			fill_max = f > fill_max ? f : fill_max;
			CHECK(audio);
			for (int i = 0; i < 16 && audio; i++) {
				int32_t d = out[i] - prev_out;
				/* Interpolation splits the ramp's wrap into 2 steps. */
				bool wrap = prev_out > 16300 || out[i] < -16300;

				/* Otherwise steps of about 1. */
				if (!first && !wrap && (d < 0 || d > 2)) {
					fprintf(stderr, "ramp step %d at t=%lld\n", (int)d,
						(long long)t_us);
					CHECK(false);
					return;
				}
				prev_out = out[i];
				first = false;
			}
		}
	}
	CHECK_EQ(rd.underruns, und0);
	CHECK_EQ(rd.skips, skip0);
	CHECK(fill_min > c.target - 260);
	CHECK(fill_max < c.target + 260);
	/* Over the last 10 s the correction averages to the clock offset. */
	int32_t mean = (int32_t)(ppm_sum / (ppm_n ? ppm_n : 1));

	if (abs(mean - ppm) > 15) {
		fprintf(stderr, "drift %d ppm: mean correction %d, fill %u..%u\n", ppm, (int)mean,
			(unsigned int)fill_min, (unsigned int)fill_max);
		CHECK(false);
	}
}

static void test_reader_drift(void)
{
	drift_run(0, 3);
	drift_run(300, 5);
	drift_run(-300, 5);
	drift_run(1500, 5);
}

static void test_gain_and_meter(void)
{
	struct abisa_pcm_gain g;
	struct abisa_pcm_meter m = {0};
	int16_t mono[160], lr[320];

	for (int i = 0; i < 160; i++) {
		mono[i] = 16384;
	}
	abisa_pcm_gain_init(&g, true, 80);
	abisa_pcm_gated_stereo(&g, false, mono, lr, 160);
	/* The left channel ramps down over 80 samples; the right is untouched. */
	for (int i = 1; i < 160; i++) {
		CHECK(lr[2 * i] <= lr[2 * (i - 1)]);
		CHECK_EQ(lr[2 * i + 1], 16384);
	}
	CHECK(lr[0] > 16000);
	CHECK_EQ(lr[2 * 80], 0);
	abisa_pcm_gated_stereo(&g, true, mono, lr, 160);
	CHECK(lr[2 * 159] >= 16383);

	abisa_pcm_meter_add(&m, lr, 160);
	CHECK_EQ(m.frames, 160);
	CHECK_EQ(m.peak_r, 16384);
	/* Half scale is -6.02 dBFS; silence floors at -96. */
	CHECK(abs(abisa_pcm_rms_cdb(m.sum_r, m.frames) - (-602)) <= 2);
	CHECK_EQ(abisa_pcm_rms_cdb(0, 160), -9600);
	CHECK_EQ(abisa_pcm_rms_cdb(5, 0), -9600);
}

/* mu-law: every value round-trips within the codec's step, and is symmetric. */
static void test_ulaw(void)
{
	int worst = 0;

	for (int32_t v = -32768; v <= 32767; v++) {
		int16_t d = abisa_pcm_ulaw_decode(abisa_pcm_ulaw_encode((int16_t)v));
		int32_t err = abs(d - v);
		int32_t mag = abs(v) > 32635 ? 32635 : abs(v);
		/* The step is 2^(exponent+3); half a step of error at most, plus clipping. */
		int32_t lim = mag < 256 ? 8 : (mag / 16) + 8;

		if (err > lim + (abs(v) > 32635 ? abs(v) - 32635 : 0)) {
			worst = (int)v;
			break;
		}
	}
	CHECK_EQ(worst, 0);
	CHECK_EQ(abisa_pcm_ulaw_decode(abisa_pcm_ulaw_encode(0)), 0);
	CHECK_EQ(abisa_pcm_ulaw_encode(0), 0xFF);
	CHECK_EQ(abisa_pcm_ulaw_decode(abisa_pcm_ulaw_encode(1000)),
		 -abisa_pcm_ulaw_decode(abisa_pcm_ulaw_encode(-1000)));
}

/* ---- liblc3 through the ring: what the receiver does with each SDU ---- */

static void test_lc3_decode_path(void)
{
	lc3_encoder_mem_16k_t emem;
	lc3_decoder_mem_16k_t dmem;
	lc3_encoder_t enc = lc3_setup_encoder(10000, 16000, 0, &emem);
	lc3_decoder_t dec = lc3_setup_decoder(10000, 16000, 16000, &dmem);
	struct abisa_pcm_ring q;
	struct abisa_pcm_reader rd;
	struct abisa_pcm_reader_cfg c = reader_cfg();
	struct abisa_pcm_meter m = {0};
	struct abisa_pcm_gain g;
	int16_t pcm[160], out[16], lr[32];
	uint8_t sdu[40];
	int64_t t_ms = 0;

	CHECK(enc != NULL && dec != NULL);
	abisa_pcm_ring_init(&q, ring_buf, RING, 200);
	abisa_pcm_reader_init(&rd, &q, &c);
	abisa_pcm_gain_init(&g, true, 80);
	abisa_pcm_reader_read(&rd, out, 16, t_ms);
	for (int f = 0; f < 300; f++) {
		/* A 1 kHz tone at -12 dBFS; every 10th frame lost (concealed). */
		for (int i = 0; i < 160; i++) {
			pcm[i] = (int16_t)(8192.0 * sin(TAU * 1000.0 * (f * 160 + i) / 16000.0));
		}
		CHECK_EQ(lc3_encode(enc, LC3_PCM_FORMAT_S16, pcm, 1, sizeof(sdu), sdu), 0);
		int ret = lc3_decode(dec, (f % 10 == 9) ? NULL : sdu, sizeof(sdu),
				     LC3_PCM_FORMAT_S16, pcm, 1);

		CHECK(ret == 0 || ret == 1);
		CHECK(abisa_pcm_ring_write(&q, pcm, 160, t_ms));
		for (int k = 0; k < 10; k++) {
			bool audio = abisa_pcm_reader_read(&rd, out, 16, ++t_ms);

			abisa_pcm_gated_stereo(&g, true, out, lr, 16);
			if (audio && f > 50) {
				abisa_pcm_meter_add(&m, lr, 16);
			}
		}
	}
	CHECK(m.frames > 30000);
	/* A -12 dBFS peak sine is -15.05 dBFS RMS, on both channels. */
	CHECK(abs(abisa_pcm_rms_cdb(m.sum_l, m.frames) - (-1505)) <= 150);
	CHECK(abs(abisa_pcm_rms_cdb(m.sum_r, m.frames) - (-1505)) <= 150);
	CHECK_EQ(rd.underruns, 0);
}

int main(void)
{
	RUN(test_earbud_join);
	RUN(test_earbud_deauth_reauth);
	RUN(test_earbud_writes_in_order);
	RUN(test_earbud_fixed_delays);
	RUN(test_earbud_biginfo_timeout);
	RUN(test_earbud_stream_loss);
	RUN(test_earbud_link_change_in_flight);
	RUN(test_earbud_latched_behind_due_flight);
	RUN(test_codec_cfg);
	RUN(test_seq);
	RUN(test_ring_basics);
	RUN(test_reader_underrun_and_restart);
	RUN(test_ring_write_older_than_read);
	RUN(test_ring_wrap);
	RUN(test_reader_jitter);
	RUN(test_reader_target_change);
	RUN(test_reader_drift);
	RUN(test_gain_and_meter);
	RUN(test_ulaw);
	RUN(test_lc3_decode_path);
	return harness_done();
}
