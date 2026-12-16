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
 * USB audio out (CONFIG_ABISA_ASST_USB_AUDIO). The assistant decodes the stream
 * it verifies and plays it to a USB host as a stereo microphone:
 * - right: the received audio, all the time;
 * - left: the same audio as an earbud gated by this assistant would play it.
 *   The gate's decisions (deauthenticate, re-authenticate) go through the
 *   earbud model (logic/src/abisa_earbud.c): they reach the earbud after the
 *   assistant's link delay, its audio drains after BIS sync off, and it comes
 *   back after rejoining the BIG.
 *
 * Threads:
 * - the BT RX thread queues the SDUs of one BIS (asst_audio_sdu());
 * - a decode thread runs liblc3, concealing lost SDUs and sequence gaps, into
 *   a PCM ring (logic/src/abisa_pcm.c);
 * - the USB driver's work queue calls usb_data_request() at each start of
 *   frame while the host streams: it reads the ring, resampling by up to a
 *   few hundred ppm to follow the broadcaster's clock, applies the left
 *   channel's gain and sends the 1ms frame;
 * - a control thread runs the earbud model, the meter and the stat lines.
 * While no USB host streams, a 1 kHz clock thread of its own reads the ring
 * instead, so that the meter and captures work without a host.
 *
 * The ring steers to the BASE's presentation delay, so that the left
 * channel's silence starts at the same audio as an earbud's would.
 *
 * Captures (abisa audio grab) and continuous streaming (abisa stream on|off):
 * the stereo frames as sent, 16-bit or mu-law, are buffered in grab_buf and
 * sent on RTT channel 1, framed for tools/abisa_grab.py: "PGRB" header,
 * samples, "PGRE" and a CRC-32.
 */
#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/net_buf.h>
#include <zephyr/shell/shell.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/crc.h>
#include <zephyr/usb/usb_ch9.h>
#include <zephyr/usb/usb_device.h>
#include <zephyr/usb/class/usb_audio.h>
#include <zephyr/bluetooth/audio/audio.h>
#include <zephyr/bluetooth/audio/bap.h>
#include <zephyr/bluetooth/uuid.h>

#include <SEGGER_RTT.h>

#include "lc3.h"
#include "abisa/abisa_audio_in.h"
#include "abisa/abisa_earbud.h"
#include "abisa/abisa_pcm.h"
#include "abisa_common.h"
#include "asst.h"

#define MIC_NODE DT_NODELABEL(abisa_mic)
#if !DT_NODE_EXISTS(MIC_NODE)
#error "CONFIG_ABISA_ASST_USB_AUDIO needs the abisa_mic node: build with -DFILE_SUFFIX=usb"
#endif
BUILD_ASSERT(DT_PROP(MIC_NODE, resolution) == 16, "16-bit samples only");
BUILD_ASSERT(DT_PROP(MIC_NODE, channel_l) && DT_PROP(MIC_NODE, channel_r), "stereo only");

#define USB_RATE      DT_PROP(MIC_NODE, sample_rate_hz)
#define MS_SAMPLES    (USB_RATE / 1000)
#define FRAME_SAMPLES MS_SAMPLES        /* per 1ms USB frame */
#define FRAME_BYTES   (FRAME_SAMPLES * 4) /* stereo, 16-bit */
#define DEC_MAX       (USB_RATE / 100)  /* one 10ms LC3 frame at the USB rate */
#define RING_SAMPLES  (USB_RATE <= 16000 ? 4096 : (USB_RATE <= 32000 ? 8192 : 16384))
BUILD_ASSERT(USB_RATE % 1000 == 0, "the USB rate must be a whole number of samples per ms");

/* The ring's fill target follows the presentation delay, within these. */
#define TARGET_MIN_MS 20
#define TARGET_MAX_MS 100
#define EXCESS_MS     120 /* above target + this, the reader skips ahead */
BUILD_ASSERT((TARGET_MAX_MS + EXCESS_MS + 20) * MS_SAMPLES < RING_SAMPLES,
	     "the ring is too small for the largest target");
BUILD_ASSERT(CONFIG_ABISA_ASST_AUDIO_TARGET_MS >= TARGET_MIN_MS &&
	     CONFIG_ABISA_ASST_AUDIO_TARGET_MS <= TARGET_MAX_MS, "target out of range");

#define AUD_BIS         0   /* chans[0] in sync.c: the lowest synced BIS index */
#define AUD_MAX_SDU     160 /* largest LC3 frame of the BAP configurations */
#define AUD_Q           16
#define PLC_FILL_MAX    10  /* conceal at most this many missing SDUs in a row */
#define NEW_TIMELINE_MS 200
#define CTL_PERIOD_MS   5
#define METER_MS        100
#define STAT_MS         10000
#define IDLE_MS         200 /* no USB read for this long: the host stopped */
#define CLK_PERIOD_MS   5   /* the internal clock wakes this often */
#define CLK_CATCHUP_MAX 20  /* frames it makes up after a stall, at most */

#define GRAB_BYTES          (CONFIG_ABISA_ASST_AUDIO_GRAB_KB * 1024)
#define GRAB_RTT_CH         1
#define GRAB_RTT_BUF_SIZE   16384
#define GRAB_TIMEOUT_MS     10000 /* no room on RTT channel 1 for this long: no reader */
#define STREAM_CHUNK_MS     500
#define STREAM_CHUNK_FRAMES (STREAM_CHUNK_MS * MS_SAMPLES)
#define STREAM_CHUNK_BYTES  (STREAM_CHUNK_FRAMES * 2u) /* stereo mu-law */
#define STREAM_SLOTS        (GRAB_BYTES / STREAM_CHUNK_BYTES)
#define STREAM_START_WAIT   500  /* wait for header space before dropping a stream chunk */
#define STREAM_TIMEOUT_MS   2000 /* no progress mid-chunk for this long: drop */
BUILD_ASSERT(STREAM_SLOTS >= 2, "grab buffer needs at least 2 ping-pong stream slots");
BUILD_ASSERT(GRAB_RTT_BUF_SIZE - 1 >= 24 + STREAM_CHUNK_BYTES + 8,
	     "RTT channel 1 buffer must hold a full 500ms stereo mu-law chunk");

/* ---- stream configuration, from the BASE ---- */

struct aud_cfg {
	struct abisa_codec_cfg codec;
	uint8_t coding_format;
	uint8_t bis_index;  /* the BIS whose configuration this is */
	uint32_t pd_us;
	bool found;         /* from a BASE (else defaults) */
	bool parse_error;
};

static const struct aud_cfg default_cfg = {
	.codec = {.sr_hz = 16000, .dt_us = 10000, .octets = 40, .blocks = 1, .channels = 1},
	.coding_format = ABISA_CODING_FORMAT_LC3,
	.pd_us = 40000,
};

static struct k_spinlock cfg_lock;
static struct aud_cfg stream_cfg = default_cfg;
static atomic_t cfg_gen;
static atomic_ptr_t base_parsed_for; /* the PA sync whose BASE was parsed */

/* ---- SDUs from the BT RX thread ---- */

struct aud_sdu {
	uint32_t t_ms;
	uint16_t seq;
	uint8_t flags;
	uint8_t len;
	uint8_t data[AUD_MAX_SDU];
};

K_MSGQ_DEFINE(aud_q, sizeof(struct aud_sdu), AUD_Q, 4);

static atomic_t n_qdrop;

/* ---- decoder ---- */

static LC3_DECODER_MEM_T(10000, USB_RATE) dec_mem;
static lc3_decoder_t dec;
static uint32_t dec_samples;
static uint16_t dec_octets; /* expected SDU length, 0: any */
static atomic_t n_dec, n_plc, n_gap, n_reset, n_lc3err, n_unsup, n_badlen;

/* ---- PCM ring and USB output ---- */

static int16_t ring_buf[RING_SAMPLES];
static struct abisa_pcm_ring ring;
static struct abisa_pcm_reader reader;
static struct abisa_pcm_gain gain;     /* under out_lock */
static struct net_buf *pending;       /* USB callback only: a frame to send again */
static atomic_t left_on = ATOMIC_INIT(1);
static atomic_t usb_active;           /* the host selected the streaming setting */
static atomic_t n_sent, n_send_err, n_nobuf, ever_sent;
static atomic_t usb_last_ms;
static atomic_t usb_state;

NET_BUF_POOL_FIXED_DEFINE(usb_pool, 4, FRAME_BYTES, 0, NULL);

static const struct device *const mic_dev = DEVICE_DT_GET(MIC_NODE);

/* Test tone instead of the stream (abisa audio tone). */
static int16_t sine[256];
static atomic_t tone_hz;
static uint32_t tone_phase; /* under out_lock */

/* Meter, filled by the USB callback, drained by the control thread. */
static struct k_spinlock meter_lock;
static struct abisa_pcm_meter meter_cur;
static atomic_t meter_on;
static atomic_t last_l_cdb = ATOMIC_INIT(-9600), last_r_cdb = ATOMIC_INIT(-9600);

/* ---- earbud model, control thread ---- */

enum force_mode { FORCE_AUTO = 0, FORCE_ON, FORCE_OFF };

static K_MUTEX_DEFINE(ear_lock);
static struct abisa_earbud ear;
static struct abisa_earbud_cfg ear_cfg;
static bool pd_from_base = true;
static enum force_mode force = FORCE_AUTO;
static bool sent_bis = true; /* the desired BIS sync last written */
static atomic_t biginfo_ms32, biginfo_n;
static uint32_t biginfo_seen;
static atomic_t base_pd_ms = ATOMIC_INIT(40);
static struct abisa_earbud_event last_ev;
static bool have_last_ev;

/* ---- the BASE ---- */

struct base_walk {
	struct aud_cfg *c;
	const struct bt_bap_base_subgroup *best_sg;
	uint8_t best_index;
	const uint8_t *bis_data;
	uint8_t bis_len;
};

static bool bis_cb(const struct bt_bap_base_subgroup_bis *bis, void *user)
{
	struct base_walk *wk = user;

	if (wk->best_index == 0 || bis->index < wk->best_index) {
		wk->best_index = bis->index;
		wk->bis_data = bis->data;
		wk->bis_len = bis->data_len;
		wk->best_sg = NULL; /* set by subgroup_cb */
	}
	return true;
}

static bool subgroup_cb(const struct bt_bap_base_subgroup *sg, void *user)
{
	struct base_walk *wk = user;
	uint8_t before = wk->best_index;

	(void)bt_bap_base_subgroup_foreach_bis(sg, bis_cb, wk);
	if (wk->best_index != before) {
		wk->best_sg = sg;
	}
	return true;
}

/*
 * The configuration of the lowest BIS index (the one sync.c puts in
 * chans[0]): its subgroup's codec ID and configuration, then its own.
 */
static void base_read(const struct bt_bap_base *base, struct aud_cfg *c)
{
	struct base_walk wk = {.c = c};
	struct bt_bap_base_codec_id id;
	uint8_t *data;
	int len;

	(void)bt_bap_base_foreach_subgroup(base, subgroup_cb, &wk);
	if (wk.best_sg == NULL) {
		c->parse_error = true;
		return;
	}
	abisa_codec_cfg_init(&c->codec);
	c->bis_index = wk.best_index;
	if (bt_bap_base_get_subgroup_codec_id(wk.best_sg, &id) == 0) {
		c->coding_format = id.id;
	} else {
		c->parse_error = true;
	}
	len = bt_bap_base_get_subgroup_codec_data(wk.best_sg, &data);
	if (len < 0 || abisa_codec_cfg_parse(&c->codec, data, (size_t)len) != 0) {
		c->parse_error = true;
	}
	if (wk.bis_data != NULL && abisa_codec_cfg_parse(&c->codec, wk.bis_data, wk.bis_len) != 0) {
		c->parse_error = true;
	}
}

static bool base_cb(struct bt_data *d, void *user)
{
	struct aud_cfg *c = user;
	const struct bt_bap_base *base;
	int pd;

	if (d->type != BT_DATA_SVC_DATA16 || d->data_len < 2 ||
	    sys_get_le16(d->data) != BT_UUID_BASIC_AUDIO_VAL) {
		return true;
	}
	base = bt_bap_base_get_base_from_ad(d);
	if (base == NULL) {
		return false;
	}
	c->found = true;
	pd = bt_bap_base_get_pres_delay(base);
	if (pd >= 0) {
		c->pd_us = (uint32_t)pd;
	}
	base_read(base, c);
	return false;
}

static void aud_pa_recv(struct bt_le_per_adv_sync *sync,
			const struct bt_le_per_adv_sync_recv_info *info, struct net_buf_simple *buf)
{
	struct net_buf_simple_state st;
	struct aud_cfg c = default_cfg;

	ARG_UNUSED(info);
	if (atomic_ptr_get(&base_parsed_for) == sync || sync != asst_sync_pa()) {
		return;
	}
	net_buf_simple_save(buf, &st);
	bt_data_parse(buf, base_cb, &c);
	net_buf_simple_restore(buf, &st);
	if (!c.found) {
		return;
	}
	K_SPINLOCK(&cfg_lock) {
		stream_cfg = c;
	}
	atomic_set(&base_pd_ms, (atomic_val_t)(c.pd_us / 1000u));
	atomic_ptr_set(&base_parsed_for, sync);
	atomic_inc(&cfg_gen);
}

static void aud_biginfo(struct bt_le_per_adv_sync *sync, const struct bt_iso_biginfo *biginfo)
{
	ARG_UNUSED(biginfo);
	if (sync != asst_sync_pa()) {
		return;
	}
	atomic_set(&biginfo_ms32, (atomic_val_t)k_uptime_get_32());
	atomic_inc(&biginfo_n);
}

static void aud_pa_term(struct bt_le_per_adv_sync *sync,
			const struct bt_le_per_adv_sync_term_info *info)
{
	ARG_UNUSED(info);
	/* The next sync, even at the same address, parses its BASE again. */
	atomic_ptr_cas(&base_parsed_for, sync, NULL);
}

static struct bt_le_per_adv_sync_cb aud_pa_cb = {
	.recv = aud_pa_recv,
	.biginfo = aud_biginfo,
	.term = aud_pa_term,
};

/* ---- SDU intake (BT RX thread) ---- */

void asst_audio_sdu(uint8_t bis, const struct bt_iso_recv_info *info, const uint8_t *data,
		  uint16_t len)
{
	static struct aud_sdu s; /* BT RX thread only */

	if (bis != AUD_BIS) {
		return;
	}
	s.t_ms = k_uptime_get_32();
	s.seq = info->seq_num;
	s.flags = info->flags;
	if (len > AUD_MAX_SDU) {
		s.flags = 0; /* longer than any LC3 frame: conceal it */
		len = 0;
	}
	s.len = (uint8_t)len;
	if (len > 0) {
		memcpy(s.data, data, len);
	}
	if (k_msgq_put(&aud_q, &s, K_NO_WAIT) != 0) {
		atomic_inc(&n_qdrop);
	}
}

/* ---- decode thread ---- */

static uint32_t clamp_target_ms(uint32_t pd_ms)
{
	return CLAMP(pd_ms, TARGET_MIN_MS, TARGET_MAX_MS);
}

static void dec_setup(void)
{
	struct aud_cfg c;
	enum abisa_codec_verdict v;

	K_SPINLOCK(&cfg_lock) {
		c = stream_cfg;
	}
	dec = NULL;
	dec_samples = 0;
	dec_octets = 0;
	v = abisa_codec_cfg_check(&c.codec, c.coding_format, USB_RATE);
	if (v == ABISA_CODEC_OK && !c.parse_error) {
		dec = lc3_setup_decoder((int)c.codec.dt_us, (int)c.codec.sr_hz, USB_RATE, &dec_mem);
	}
	if (dec != NULL) {
		dec_samples = (uint32_t)lc3_frame_samples((int)c.codec.dt_us, USB_RATE);
		dec_octets = c.codec.octets;
		if (c.found) {
			abisa_pcm_reader_set_target(&reader,
						   clamp_target_ms(c.pd_us / 1000u) * MS_SAMPLES);
		}
	}
	abisa_log('A', "AUD",
		 "cfg=%s sr=%u dt=%u octets=%u bis=%u codec=%02x pd_us=%u base=%d err=%d "
		 "out=%u samples=%u",
		 dec != NULL ? "ok"
			     : (v != ABISA_CODEC_OK ? abisa_codec_verdict_str(v)
						   : (c.parse_error ? "parse_error" : "error")),
		 c.codec.sr_hz, c.codec.dt_us, c.codec.octets, c.bis_index, c.coding_format,
		 c.pd_us, c.found ? 1 : 0, c.parse_error ? 1 : 0, USB_RATE, dec_samples);
}

static void decode_one(const uint8_t *data, uint8_t len)
{
	static int16_t pcm[DEC_MAX];
	int ret = lc3_decode(dec, data, len, LC3_PCM_FORMAT_S16, pcm, 1);

	if (ret < 0) {
		atomic_inc(&n_lc3err);
		ret = lc3_decode(dec, NULL, 0, LC3_PCM_FORMAT_S16, pcm, 1);
		if (ret < 0) {
			memset(pcm, 0, sizeof(pcm));
		}
	}
	if (data == NULL || ret == 1) {
		atomic_inc(&n_plc);
	} else {
		atomic_inc(&n_dec);
	}
	(void)abisa_pcm_ring_write(&ring, pcm, dec_samples, k_uptime_get());
}

static void dec_thread(void *p1, void *p2, void *p3)
{
	struct aud_sdu s;
	struct abisa_seq seq = {0};
	atomic_val_t gen = -1;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		bool reset;
		int conceal;

		k_msgq_get(&aud_q, &s, K_FOREVER);
		if (atomic_get(&cfg_gen) != gen) {
			gen = atomic_get(&cfg_gen);
			dec_setup();
			seq.have = false;
		}
		if (dec == NULL) {
			atomic_inc(&n_unsup);
			continue;
		}
		conceal = abisa_seq_next(&seq, s.seq, s.t_ms, NEW_TIMELINE_MS, PLC_FILL_MAX, &reset);
		if (conceal < 0) {
			continue; /* a repeat, or out of order */
		}
		if (reset) {
			atomic_inc(&n_reset);
		}
		for (int k = 0; k < conceal; k++) {
			decode_one(NULL, 0);
		}
		atomic_add(&n_gap, conceal);

		bool valid = (s.flags & BT_ISO_FLAGS_VALID) != 0 && s.len > 0;

		if (valid && dec_octets != 0 && s.len != dec_octets) {
			atomic_inc(&n_badlen);
			valid = false;
		}
		decode_one(valid ? s.data : NULL, valid ? s.len : 0);
	}
}

K_THREAD_STACK_DEFINE(dec_stack, 4096);
static struct k_thread dec_thread_data;

/* ---- captures and continuous RTT channel 1 streaming ---- */

enum {
	GRAB_IDLE = 0,
	GRAB_ARMED,
	GRAB_FULL,
	GRAB_SENDING,
	GRAB_STREAM,
	GRAB_STREAM_STOPPING,
};

static uint8_t grab_buf[GRAB_BYTES] __aligned(4);
static uint8_t rtt1_buf[GRAB_RTT_BUF_SIZE];
static atomic_t grab_state;
static K_SEM_DEFINE(grab_sem, 0, 1);
/* Set by the shell before GRAB_ARMED; then the frame producer's until GRAB_FULL. */
static bool grab_ulaw;
static uint32_t grab_frames;
static uint32_t grab_pos;
static uint32_t grab_start_ms;
static uint32_t grab_seq;
/* Continuous stream ring inside grab_buf (shared under out_lock). */
static uint32_t stream_w;
static uint32_t stream_r;
static uint32_t stream_pos;
static uint32_t stream_cur_ms;
static bool stream_dropping;
static uint32_t stream_slot_ms[STREAM_SLOTS];
static uint32_t stream_slot_seq[STREAM_SLOTS];
static atomic_t stream_sent;
static atomic_t stream_dropped;

static uint32_t grab_max_frames(bool ulaw)
{
	return GRAB_BYTES / (ulaw ? 2u : 4u);
}

/* Under out_lock. Returns true when a capture or stream chunk is ready to send. */
static bool grab_take(const int16_t *lr, int64_t now)
{
	atomic_val_t st = atomic_get(&grab_state);
	uint32_t n;

	if (st == GRAB_ARMED) {
		if (grab_pos == 0) {
			grab_start_ms = (uint32_t)now;
		}
		n = MIN((uint32_t)FRAME_SAMPLES, grab_frames - grab_pos);
		if (grab_ulaw) {
			for (uint32_t i = 0; i < 2 * n; i++) {
				grab_buf[2 * grab_pos + i] = abisa_pcm_ulaw_encode(lr[i]);
			}
		} else {
			memcpy(&grab_buf[4 * grab_pos], lr, 4 * n);
		}
		grab_pos += n;
		if (grab_pos < grab_frames) {
			return false;
		}
		atomic_set(&grab_state, GRAB_FULL);
		return true;
	}
	if (st != GRAB_STREAM) {
		return false;
	}
	if (stream_pos == 0) {
		stream_cur_ms = (uint32_t)now;
		stream_dropping = (stream_w - stream_r) >= STREAM_SLOTS;
	}
	n = MIN((uint32_t)FRAME_SAMPLES, STREAM_CHUNK_FRAMES - stream_pos);
	if (!stream_dropping) {
		uint32_t idx = stream_w % STREAM_SLOTS;
		uint8_t *dst = &grab_buf[idx * STREAM_CHUNK_BYTES + 2u * stream_pos];

		for (uint32_t i = 0; i < 2 * n; i++) {
			dst[i] = abisa_pcm_ulaw_encode(lr[i]);
		}
	}
	stream_pos += n;
	if (stream_pos < STREAM_CHUNK_FRAMES) {
		return false;
	}
	stream_pos = 0;
	grab_seq++;
	if (stream_dropping) {
		stream_dropping = false;
		atomic_inc(&stream_dropped);
		return false;
	}
	stream_slot_ms[stream_w % STREAM_SLOTS] = stream_cur_ms;
	stream_slot_seq[stream_w % STREAM_SLOTS] = grab_seq;
	stream_w++;
	return true;
}

/* ---- the output frame, for USB or the internal clock ---- */

static struct k_spinlock out_lock; /* the reader, gain, tone and capture state */

/* One 1ms stereo frame of the output: left gated, right continuous. */
static void produce_frame(int16_t *lr, int64_t now)
{
	int16_t mono[FRAME_SAMPLES];
	uint32_t hz = (uint32_t)atomic_get(&tone_hz);
	bool filled = false;

	K_SPINLOCK(&out_lock) {
		if (hz != 0) {
			uint32_t inc = (uint32_t)(((uint64_t)hz << 32) / USB_RATE);

			for (int i = 0; i < FRAME_SAMPLES; i++) {
				mono[i] = sine[tone_phase >> 24];
				tone_phase += inc;
			}
		} else {
			(void)abisa_pcm_reader_read(&reader, mono, FRAME_SAMPLES, now);
		}
		abisa_pcm_gated_stereo(&gain, atomic_get(&left_on) != 0, mono, lr, FRAME_SAMPLES);
		K_SPINLOCK(&meter_lock) {
			abisa_pcm_meter_add(&meter_cur, lr, FRAME_SAMPLES);
		}
		filled = grab_take(lr, now);
	}
	if (filled) {
		k_sem_give(&grab_sem);
	}
}

/* ---- USB (the USB driver's work queue) ---- */

static void usb_data_request(const struct device *dev)
{
	int16_t lr[2 * FRAME_SAMPLES];
	int64_t now = k_uptime_get();
	struct net_buf *nb;

	if (atomic_get(&usb_active) == 0) {
		return;
	}
	atomic_set(&usb_last_ms, (atomic_val_t)(uint32_t)now);
	if (pending != NULL) {
		/* The last frame wasn't taken: send it now rather than lose it. */
		if (usb_audio_send(dev, pending, FRAME_BYTES) == 0) {
			pending = NULL;
			atomic_inc(&n_sent);
		} else {
			atomic_inc(&n_send_err);
		}
		return;
	}
	nb = net_buf_alloc(&usb_pool, K_NO_WAIT);
	if (nb == NULL) {
		atomic_inc(&n_nobuf);
		return;
	}
	produce_frame(lr, now);
	memcpy(nb->data, lr, FRAME_BYTES);
	if (usb_audio_send(dev, nb, FRAME_BYTES) != 0) {
		pending = nb;
		atomic_inc(&n_send_err);
		return;
	}
	atomic_inc(&n_sent);
	atomic_set(&ever_sent, 1);
}

static void usb_data_written(const struct device *dev, struct net_buf *buf, size_t size)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(size);
	net_buf_unref(buf);
}

static const struct usb_audio_ops usb_ops = {
	.data_request_cb = usb_data_request,
	.data_written_cb = usb_data_written,
};

static const char *usb_state_str(int s)
{
	switch (s) {
	case USB_DC_CONNECTED:
		return "connected";
	case USB_DC_CONFIGURED:
		return "configured";
	case USB_DC_DISCONNECTED:
		return "disconnected";
	case USB_DC_SUSPEND:
		return "suspended";
	case USB_DC_RESUME:
		return "resumed";
	case USB_DC_RESET:
		return "reset";
	default:
		return NULL;
	}
}

/* In the USB driver's work queue, like usb_data_request(). */
static void usb_status(enum usb_dc_status_code status, const uint8_t *param)
{
	const char *s;

	if (status == USB_DC_INTERFACE && param != NULL) {
		const struct usb_if_descriptor *ifd = (const void *)param;

		if (ifd->bInterfaceClass == USB_BCC_AUDIO &&
		    ifd->bInterfaceSubClass == USB_AUDIO_AUDIOSTREAMING) {
			bool on = ifd->bAlternateSetting != 0;

			atomic_set(&usb_active, on ? 1 : 0);
			if (!on && pending != NULL) {
				net_buf_unref(pending);
				pending = NULL;
			}
			abisa_log('A', "AUD", "usb=%s", on ? "streaming" : "stopped");
		}
		return;
	}
	s = usb_state_str((int)status);
	if (s == NULL) {
		return;
	}
	if (status == USB_DC_RESET || status == USB_DC_DISCONNECTED) {
		/* The class keeps the old setting; wait for the host to choose again. */
		atomic_set(&usb_active, 0);
		if (pending != NULL) {
			net_buf_unref(pending);
			pending = NULL;
		}
	}
	atomic_set(&usb_state, (atomic_val_t)status);
	abisa_log('A', "AUD", "usb=%s", s);
}

static bool usb_streaming(void)
{
	int32_t age = (int32_t)(k_uptime_get_32() - (uint32_t)atomic_get(&usb_last_ms));

	return atomic_get(&usb_active) != 0 && atomic_get(&ever_sent) != 0 && age < IDLE_MS;
}

/* ---- internal clock: the output's reader while no USB host streams ---- */

K_TIMER_DEFINE(clk_timer, NULL, NULL);

static void clk_thread(void *p1, void *p2, void *p3)
{
	int64_t t0 = k_uptime_ticks();
	uint64_t done = 0;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	/* Frames by elapsed ticks, so the average is exactly 1 kHz on our clock. */
	k_timer_start(&clk_timer, K_MSEC(CLK_PERIOD_MS), K_MSEC(CLK_PERIOD_MS));
	for (;;) {
		int16_t lr[2 * FRAME_SAMPLES];
		uint64_t due;

		k_timer_status_sync(&clk_timer);
		due = (uint64_t)(k_uptime_ticks() - t0) * 1000u / CONFIG_SYS_CLOCK_TICKS_PER_SEC;
		if (atomic_get(&usb_active) != 0) {
			done = due; /* USB clocks the output */
			continue;
		}
		if (due - done > CLK_CATCHUP_MAX) {
			done = due - CLK_CATCHUP_MAX;
		}
		while (done < due) {
			produce_frame(lr, k_uptime_get());
			done++;
		}
	}
}

K_THREAD_STACK_DEFINE(clk_stack, 1536);
static struct k_thread clk_thread_data;

/* ---- capture and stream sender: RTT channel 1 ---- */

static bool rtt1_send(const uint8_t *p, size_t n, size_t *sent, int timeout_ms, bool abort_on_stop)
{
	int64_t progress = k_uptime_get();

	while (n > 0) {
		unsigned int avail;
		unsigned int w;

		if (abort_on_stop && atomic_get(&grab_state) != GRAB_STREAM) {
			return false;
		}
		avail = SEGGER_RTT_GetAvailWriteSpace(GRAB_RTT_CH);
		if (avail == 0) {
			if (k_uptime_get() - progress > timeout_ms) {
				return false;
			}
			k_sleep(K_MSEC(2));
			continue;
		}
		w = SEGGER_RTT_Write(GRAB_RTT_CH, p, MIN(avail, n));
		p += w;
		n -= w;
		*sent += w;
		if (w != 0) {
			progress = k_uptime_get();
		}
	}
	return true;
}

static bool rtt1_send_frame(const uint8_t *body, uint32_t frames, bool ulaw, uint32_t start_ms,
			    uint32_t seq, size_t *sent, uint32_t *crc_out, int timeout_ms,
			    bool abort_on_stop)
{
	uint8_t head[24], tail[8];
	uint32_t bytes = frames * (ulaw ? 2u : 4u);
	uint32_t crc = crc32_ieee(body, bytes);

	*crc_out = crc;
	memcpy(head, "PGRB", 4);
	head[4] = 1; /* version */
	head[5] = ulaw ? 1 : 0;
	head[6] = 2; /* channels */
	head[7] = 0;
	sys_put_le32(USB_RATE, &head[8]);
	sys_put_le32(frames, &head[12]);
	sys_put_le32(start_ms, &head[16]);
	sys_put_le32(seq, &head[20]);
	memcpy(tail, "PGRE", 4);
	sys_put_le32(crc, &tail[4]);
	if (abort_on_stop) {
		int64_t wait_start = k_uptime_get();

		while (SEGGER_RTT_GetAvailWriteSpace(GRAB_RTT_CH) < sizeof(head)) {
			if (atomic_get(&grab_state) != GRAB_STREAM ||
			    k_uptime_get() - wait_start > STREAM_START_WAIT) {
				return false;
			}
			k_sleep(K_MSEC(2));
		}
	}
	return rtt1_send(head, sizeof(head), sent, timeout_ms, abort_on_stop) &&
	       rtt1_send(body, bytes, sent, timeout_ms, abort_on_stop) &&
	       rtt1_send(tail, sizeof(tail), sent, timeout_ms, abort_on_stop);
}

static void grab_thread(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		uint32_t crc = 0;
		size_t sent = 0;
		int64_t t0;
		bool ok;

		bool start_send = false;
		uint32_t seq = 0, start_ms = 0, frames = 0;
		bool ulaw = false;

		k_sem_take(&grab_sem, K_FOREVER);
		K_SPINLOCK(&out_lock) {
			if (atomic_cas(&grab_state, GRAB_FULL, GRAB_SENDING)) {
				seq = grab_seq;
				start_ms = grab_start_ms;
				frames = grab_frames;
				ulaw = grab_ulaw;
				start_send = true;
			}
		}
		if (start_send) {
			abisa_log('A', "AUD", "grab=captured seq=%u start_ms=%u frames=%u", seq,
				 start_ms, frames);
			t0 = k_uptime_get();
			ok = rtt1_send_frame(grab_buf, frames, ulaw, start_ms, seq, &sent, &crc,
					     GRAB_TIMEOUT_MS, false);
			if (ok) {
				abisa_log('A', "AUD",
					 "grab=sent seq=%u bytes=%u crc=%08x took_ms=%lld", seq,
					 (unsigned int)sent, crc,
					 (long long)(k_uptime_get() - t0));
			} else {
				abisa_log('A', "AUD", "grab=abort seq=%u why=no_reader sent=%u",
					 seq, (unsigned int)sent);
			}
			atomic_set(&grab_state, GRAB_IDLE);
			continue;
		}
		while (atomic_get(&grab_state) == GRAB_STREAM) {
			uint32_t idx = 0, start_ms = 0, seq = 0;
			bool have = false;

			K_SPINLOCK(&out_lock) {
				if (stream_r != stream_w) {
					idx = stream_r % STREAM_SLOTS;
					start_ms = stream_slot_ms[idx];
					seq = stream_slot_seq[idx];
					have = true;
				}
			}
			if (!have) {
				break;
			}
			sent = 0;
			ok = rtt1_send_frame(&grab_buf[idx * STREAM_CHUNK_BYTES],
					     STREAM_CHUNK_FRAMES, true, start_ms, seq, &sent, &crc,
					     STREAM_TIMEOUT_MS, true);
			K_SPINLOCK(&out_lock) {
				stream_r++;
			}
			if (ok) {
				atomic_inc(&stream_sent);
			} else if (atomic_get(&grab_state) == GRAB_STREAM) {
				atomic_inc(&stream_dropped);
			}
		}
		(void)atomic_cas(&grab_state, GRAB_STREAM_STOPPING, GRAB_IDLE);
	}
}

K_THREAD_STACK_DEFINE(grab_stack, 2048);
static struct k_thread grab_thread_data;

/* ---- control thread ---- */

static void log_event(const struct abisa_earbud_event *ev)
{
	abisa_log('A', "EAR", "st=%s from=%s why=%s d=%lld", abisa_earbud_state_str(ev->to),
		 abisa_earbud_state_str(ev->from), abisa_earbud_why_str(ev->why),
		 (long long)(ev->at_ms - ev->req_ms));
	last_ev = *ev;
	have_last_ev = true;
}

static void ear_step(int64_t now)
{
	struct abisa_earbud_event ev;
	uint32_t n = (uint32_t)atomic_get(&biginfo_n);
	/* Outside ear_lock: these take the gate's and the sync's locks. */
	bool gate_deauth = asst_gate_deauthenticated();
	/* A test tone stands for a stream, so that the gate can be tried without one. */
	bool have = asst_sync_state() == ASST_STREAMING || atomic_get(&tone_hz) != 0;
	bool want;

	k_mutex_lock(&ear_lock, K_FOREVER);
	/* Land what is due first, so that a new write queues behind it in order. */
	while (abisa_earbud_poll(&ear, now, &ev)) {
		log_event(&ev);
	}
	want = force == FORCE_ON ? true : (force == FORCE_OFF ? false : !gate_deauth);
	if (pd_from_base && ear_cfg.pd_ms != (uint32_t)atomic_get(&base_pd_ms)) {
		ear_cfg.pd_ms = (uint32_t)atomic_get(&base_pd_ms);
		abisa_earbud_set_cfg(&ear, &ear_cfg);
	}
	if (abisa_earbud_stream(&ear, have, now, &ev)) {
		log_event(&ev);
	}
	if (n != biginfo_seen) {
		uint32_t at32 = (uint32_t)atomic_get(&biginfo_ms32);

		biginfo_seen = n;
		abisa_earbud_biginfo(&ear, now - (int64_t)(uint32_t)((uint32_t)now - at32));
	}
	if (want != sent_bis) {
		sent_bis = want;
		abisa_log('A', "EAR", "act=write bis=%s src=%s", want ? "on" : "off",
			 force == FORCE_AUTO ? "gate" : "force");
		if (abisa_earbud_write(&ear, want, true, now, &ev)) {
			log_event(&ev);
		}
	}
	while (abisa_earbud_poll(&ear, now, &ev)) {
		log_event(&ev);
	}
	atomic_set(&left_on, abisa_earbud_playing(&ear) ? 1 : 0);
	k_mutex_unlock(&ear_lock);
}

static void fmt_cdb(char *out, size_t size, int32_t cdb)
{
	int32_t a = cdb < 0 ? -cdb : cdb;

	snprintk(out, size, "%s%d.%d", cdb < 0 ? "-" : "", (int)(a / 100), (int)(a % 100 / 10));
}

#define CNT(a) ((unsigned int)atomic_get(&(a)))
#define R_U32(x) ((unsigned int)__atomic_load_n(&(x), __ATOMIC_RELAXED))

static void emit_stat(void)
{
	char l[12], r[12];
	uint32_t fill = abisa_pcm_ring_fill(&ring);
	enum abisa_earbud_state st;
	uint32_t stops, starts;

	abisa_log('A', "AST",
		 "usb=%s sent=%u err=%u/%u fill_ms=%u ppm=%d und=%u skip=%u rst=%u ovf=%u disc=%u",
		 usb_streaming() ? "on" : "off", CNT(n_sent), CNT(n_send_err), CNT(n_nobuf),
		 (unsigned int)(fill / MS_SAMPLES), (int)abisa_pcm_reader_ppm(&reader),
		 R_U32(reader.underruns), R_U32(reader.skips), R_U32(reader.restarts),
		 R_U32(ring.overflows), R_U32(ring.discarded));
	abisa_log('A', "ADEC", "dec=%u plc=%u gap=%u reset=%u lc3err=%u badlen=%u unsup=%u qdrop=%u",
		 CNT(n_dec), CNT(n_plc), CNT(n_gap), CNT(n_reset), CNT(n_lc3err), CNT(n_badlen),
		 CNT(n_unsup), CNT(n_qdrop));
	k_mutex_lock(&ear_lock, K_FOREVER);
	st = ear.state;
	stops = ear.stops;
	starts = ear.starts;
	k_mutex_unlock(&ear_lock);
	fmt_cdb(l, sizeof(l), (int32_t)atomic_get(&last_l_cdb));
	fmt_cdb(r, sizeof(r), (int32_t)atomic_get(&last_r_cdb));
	abisa_log('A', "EAR", "act=stat st=%s stops=%u starts=%u l=%s r=%s",
		 abisa_earbud_state_str(st), stops, starts, l, r);
}

static void meter_step(void)
{
	struct abisa_pcm_meter m;

	K_SPINLOCK(&meter_lock) {
		m = meter_cur;
		memset(&meter_cur, 0, sizeof(meter_cur));
	}
	atomic_set(&last_l_cdb, abisa_pcm_rms_cdb(m.sum_l, m.frames));
	atomic_set(&last_r_cdb, abisa_pcm_rms_cdb(m.sum_r, m.frames));
	if (atomic_get(&meter_on) != 0) {
		char l[12], r[12];
		enum abisa_earbud_state st;

		fmt_cdb(l, sizeof(l), (int32_t)atomic_get(&last_l_cdb));
		fmt_cdb(r, sizeof(r), (int32_t)atomic_get(&last_r_cdb));
		k_mutex_lock(&ear_lock, K_FOREVER);
		st = ear.state;
		k_mutex_unlock(&ear_lock);
		abisa_log('A', "LVL", "l=%s r=%s ear=%s", l, r, abisa_earbud_state_str(st));
	}
}

static void ctl_thread(void *p1, void *p2, void *p3)
{
	int64_t next_meter = k_uptime_get() + METER_MS;
	int64_t next_stat = k_uptime_get() + STAT_MS;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		int64_t now = k_uptime_get();

		ear_step(now);
		if (now >= next_meter) {
			next_meter = now + METER_MS;
			meter_step();
		}
		if (now >= next_stat) {
			next_stat = now + STAT_MS;
			emit_stat();
		}
		k_sleep(K_MSEC(CTL_PERIOD_MS));
	}
}

K_THREAD_STACK_DEFINE(ctl_stack, 3072);
static struct k_thread ctl_thread_data;

/* ---- init ---- */

int asst_audio_init(void)
{
	struct abisa_pcm_reader_cfg rc = {
		.target = CONFIG_ABISA_ASST_AUDIO_TARGET_MS * MS_SAMPLES,
		.max_excess = EXCESS_MS * MS_SAMPLES,
		.rate_hz = USB_RATE,
		.calls_per_s = 1000,
		.max_ppm = 2000,
	};
	int err;

	for (int i = 0; i < 256; i++) {
		sine[i] = (int16_t)(8192.0f * sinf((float)i * 6.2831853f / 256.0f));
	}
	k_mutex_lock(&ear_lock, K_FOREVER);
	ear_cfg = (struct abisa_earbud_cfg){
		.link_ms = CONFIG_ABISA_ASST_AUDIO_LINK_MS,
		.stop_ms = ABISA_EAR_DRAIN,
		.start_ms = ABISA_EAR_LIVE,
		.join_ms = CONFIG_ABISA_ASST_AUDIO_JOIN_MS,
		.pd_ms = 40,
		.biginfo_timeout_ms = 500,
	};
	abisa_earbud_init(&ear, &ear_cfg);
	k_mutex_unlock(&ear_lock);
	abisa_pcm_ring_init(&ring, ring_buf, RING_SAMPLES, IDLE_MS);
	abisa_pcm_reader_init(&reader, &ring, &rc);
	abisa_pcm_gain_init(&gain, true, USB_RATE / 200); /* 5ms ramps */
	err = bt_le_per_adv_sync_cb_register(&aud_pa_cb);
	if (err != 0) {
		return err;
	}
	if (!device_is_ready(mic_dev)) {
		return -ENODEV;
	}
	usb_audio_register(mic_dev, &usb_ops);
	err = usb_enable(usb_status);
	if (err != 0) {
		return err;
	}
	k_thread_create(&dec_thread_data, dec_stack, K_THREAD_STACK_SIZEOF(dec_stack), dec_thread,
			NULL, NULL, NULL, K_PRIO_PREEMPT(3), K_FP_REGS, K_NO_WAIT);
	k_thread_name_set(&dec_thread_data, "audio_dec");
	k_thread_create(&ctl_thread_data, ctl_stack, K_THREAD_STACK_SIZEOF(ctl_stack), ctl_thread,
			NULL, NULL, NULL, K_PRIO_PREEMPT(4), K_FP_REGS, K_NO_WAIT);
	k_thread_name_set(&ctl_thread_data, "audio_ctl");
	k_thread_create(&clk_thread_data, clk_stack, K_THREAD_STACK_SIZEOF(clk_stack), clk_thread,
			NULL, NULL, NULL, K_PRIO_COOP(6), 0, K_NO_WAIT);
	k_thread_name_set(&clk_thread_data, "audio_clk");
	(void)SEGGER_RTT_ConfigUpBuffer(GRAB_RTT_CH, "abisa_grab", rtt1_buf, sizeof(rtt1_buf),
					SEGGER_RTT_MODE_NO_BLOCK_SKIP);
	k_thread_create(&grab_thread_data, grab_stack, K_THREAD_STACK_SIZEOF(grab_stack),
			grab_thread, NULL, NULL, NULL, K_PRIO_PREEMPT(10), 0, K_NO_WAIT);
	k_thread_name_set(&grab_thread_data, "audio_grab");
	abisa_log('A', "AUD", "act=init rate=%u target_ms=%u link_ms=%u", USB_RATE,
		 CONFIG_ABISA_ASST_AUDIO_TARGET_MS, CONFIG_ABISA_ASST_AUDIO_LINK_MS);
	return 0;
}

/* ---- shell ---- */

static void audio_status(const struct shell *sh)
{
	struct aud_cfg c;
	char l[12], r[12];
	uint32_t fill = abisa_pcm_ring_fill(&ring);
	const char *st = usb_state_str((int)atomic_get(&usb_state));

	K_SPINLOCK(&cfg_lock) {
		c = stream_cfg;
	}
	fmt_cdb(l, sizeof(l), (int32_t)atomic_get(&last_l_cdb));
	fmt_cdb(r, sizeof(r), (int32_t)atomic_get(&last_r_cdb));
	shell_print(sh, "usb: %s, %s, %u Hz stereo; frames sent %u, send errors %u, no buffer %u",
		    st ? st : "not attached", usb_streaming() ? "streaming" : "idle", USB_RATE,
		    CNT(n_sent), CNT(n_send_err), CNT(n_nobuf));
	shell_print(sh, "stream: BIS %u, codec %02x, %u Hz, %u us frames, %u octets, "
		    "presentation delay %u us%s%s",
		    c.bis_index, c.coding_format, c.codec.sr_hz, c.codec.dt_us, c.codec.octets,
		    c.pd_us, c.found ? "" : " (defaults: no BASE yet)",
		    c.parse_error ? " (BASE parse error)" : "");
	shell_print(sh, "decode: %u frames, %u concealed (%u for gaps), %u timeline resets, "
		    "%u errors, %u bad lengths, %u unsupported, %u queue drops",
		    CNT(n_dec), CNT(n_plc), CNT(n_gap), CNT(n_reset), CNT(n_lc3err), CNT(n_badlen),
		    CNT(n_unsup), CNT(n_qdrop));
	shell_print(sh, "buffer: %ums (target %u), correction %d ppm, underruns %u, skips %u, "
		    "restarts %u, overflows %u, discarded %u",
		    (unsigned int)(fill / MS_SAMPLES),
		    (unsigned int)(__atomic_load_n(&reader.target, __ATOMIC_ACQUIRE) / MS_SAMPLES),
		    (int)abisa_pcm_reader_ppm(&reader), R_U32(reader.underruns),
		    R_U32(reader.skips), R_U32(reader.restarts), R_U32(ring.overflows),
		    R_U32(ring.discarded));
	shell_print(sh, "levels (last 100ms): left %s dBFS, right %s dBFS; tone %u Hz, meter %s",
		    l, r, CNT(tone_hz), atomic_get(&meter_on) ? "on" : "off");
	atomic_val_t gst = atomic_get(&grab_state);
	const char *gst_str = gst == GRAB_IDLE
				      ? "idle"
				      : (gst == GRAB_ARMED
						 ? "capturing"
						 : (gst == GRAB_STREAM ||
								    gst == GRAB_STREAM_STOPPING
							    ? "streaming"
							    : "sending"));

	shell_print(sh, "output clock: %s; captures: %u, %s; stream: sent %u chunks, dropped %u",
		    atomic_get(&usb_active) ? "USB host" : "internal (no host streaming)",
		    grab_seq, gst_str, CNT(stream_sent), CNT(stream_dropped));
}

int asst_audio_cmd(const struct shell *sh, size_t argc, char **argv)
{
	if (argc == 1) {
		audio_status(sh);
		return 0;
	}
	if (strcmp(argv[1], "meter") == 0 && argc == 3) {
		bool on = strcmp(argv[2], "on") == 0;

		if (!on && strcmp(argv[2], "off") != 0) {
			shell_error(sh, "abisa audio meter on|off");
			return -EINVAL;
		}
		atomic_set(&meter_on, on ? 1 : 0);
		shell_print(sh, "meter %s", on ? "on" : "off");
		return 0;
	}
	if (strcmp(argv[1], "tone") == 0 && argc == 3) {
		uint32_t hz = 0;

		if (strcmp(argv[2], "off") != 0) {
			char *end;
			unsigned long v = strtoul(argv[2], &end, 10);

			if (*argv[2] == '\0' || *end != '\0' || v < 20 || v > USB_RATE / 2) {
				shell_error(sh, "abisa audio tone <20..%u Hz>|off", USB_RATE / 2);
				return -EINVAL;
			}
			hz = (uint32_t)v;
		}
		atomic_set(&tone_hz, (atomic_val_t)hz);
		if (hz != 0) {
			shell_print(sh, "tone %u Hz instead of the stream", hz);
		} else {
			shell_print(sh, "tone off");
		}
		return 0;
	}
	if (strcmp(argv[1], "grab") == 0 && (argc == 3 || argc == 4)) {
		bool ulaw = argc == 4 && strcmp(argv[3], "ulaw") == 0;
		uint32_t max_ms;
		char *end;
		unsigned long ms;

		if (argc == 4 && !ulaw && strcmp(argv[3], "pcm") != 0) {
			goto usage;
		}
		max_ms = grab_max_frames(ulaw) / MS_SAMPLES;
		ms = strtoul(argv[2], &end, 10);
		if (*argv[2] == '\0' || *end != '\0' || ms == 0 || ms > max_ms) {
			shell_error(sh, "abisa audio grab <1..%ums> [pcm|ulaw] (ulaw: up to %ums)",
				    grab_max_frames(false) / MS_SAMPLES,
				    grab_max_frames(true) / MS_SAMPLES);
			return -EINVAL;
		}
		atomic_val_t prev;
		uint32_t seq = 0;

		K_SPINLOCK(&out_lock) {
			prev = atomic_get(&grab_state);
			if (prev == GRAB_IDLE) {
				grab_ulaw = ulaw;
				grab_frames = (uint32_t)ms * MS_SAMPLES;
				grab_pos = 0;
				seq = ++grab_seq;
				atomic_set(&grab_state, GRAB_ARMED);
			}
		}
		if (prev != GRAB_IDLE) {
			shell_error(sh, prev == GRAB_STREAM
						? "streaming is active; run abisa stream off first"
						: "a capture is still in progress");
			return -EBUSY;
		}
		abisa_log('A', "AUD", "grab=armed seq=%u fmt=%s ms=%lu", seq,
			 ulaw ? "ulaw" : "pcm", ms);
		shell_print(sh, "capturing %lums (%s); it goes out on RTT channel 1 when done", ms,
			    ulaw ? "mu-law" : "16-bit");
		return 0;
	}
usage:
	shell_error(sh, "abisa audio [meter on|off | tone <hz>|off | grab <ms> [pcm|ulaw]]");
	return -EINVAL;
}

int asst_stream_cmd(const struct shell *sh, size_t argc, char **argv)
{
	if (argc == 1) {
		shell_print(sh, "stream: %s, sent %u chunks, dropped %u "
				"(%ums stereo mu-law @ %u Hz, RTT ch%d)",
			    atomic_get(&grab_state) == GRAB_STREAM ? "on" : "off",
			    CNT(stream_sent), CNT(stream_dropped), STREAM_CHUNK_MS, USB_RATE,
			    GRAB_RTT_CH);
		return 0;
	}
	if (argc == 2 && strcmp(argv[1], "on") == 0) {
		atomic_val_t st;

		K_SPINLOCK(&out_lock) {
			st = atomic_get(&grab_state);
			if (st == GRAB_IDLE) {
				stream_w = 0;
				stream_r = 0;
				stream_pos = 0;
				stream_dropping = false;
				atomic_set(&stream_sent, 0);
				atomic_set(&stream_dropped, 0);
				atomic_set(&grab_state, GRAB_STREAM);
			}
		}
		if (st == GRAB_STREAM) {
			shell_print(sh, "stream already on (sent %u chunks, dropped %u)",
				    CNT(stream_sent), CNT(stream_dropped));
			return 0;
		}
		if (st != GRAB_IDLE) {
			shell_error(sh, st == GRAB_STREAM_STOPPING
						? "the last stream is still stopping; try again"
						: "a capture is still in progress");
			return -EBUSY;
		}
		abisa_log('A', "AUD", "stream=on fmt=ulaw ch=2 rate=%u chunk_ms=%u", USB_RATE,
			 STREAM_CHUNK_MS);
		shell_print(sh, "streaming %ums stereo mu-law chunks at %u Hz on RTT channel %d",
			    STREAM_CHUNK_MS, USB_RATE, GRAB_RTT_CH);
		return 0;
	}
	if (argc == 2 && strcmp(argv[1], "off") == 0) {
		if (atomic_cas(&grab_state, GRAB_STREAM, GRAB_STREAM_STOPPING)) {
			k_sem_give(&grab_sem);
			for (int i = 0; i < 100 && atomic_get(&grab_state) == GRAB_STREAM_STOPPING;
			     i++) {
				k_sleep(K_MSEC(2));
			}
			abisa_log('A', "AUD", "stream=off sent=%u dropped=%u", CNT(stream_sent),
				 CNT(stream_dropped));
		}
		shell_print(sh, "stream off: sent %u chunks, dropped %u", CNT(stream_sent),
			    CNT(stream_dropped));
		return 0;
	}
	shell_error(sh, "usage: abisa stream [on | off]");
	return -EINVAL;
}

static void earbud_status(const struct shell *sh)
{
	struct abisa_earbud e;
	struct abisa_earbud_cfg cfg;
	struct abisa_earbud_event ev;
	bool have_ev, from_base;
	enum force_mode f;
	char stop[16], start[16];

	k_mutex_lock(&ear_lock, K_FOREVER);
	e = ear;
	cfg = ear_cfg;
	ev = last_ev;
	have_ev = have_last_ev;
	from_base = pd_from_base;
	f = force;
	k_mutex_unlock(&ear_lock);

	if (cfg.stop_ms < 0) {
		snprintk(stop, sizeof(stop), "drain");
	} else {
		snprintk(stop, sizeof(stop), "%dms", (int)cfg.stop_ms);
	}
	if (cfg.start_ms < 0) {
		snprintk(start, sizeof(start), "live");
	} else {
		snprintk(start, sizeof(start), "%dms", (int)cfg.start_ms);
	}
	shell_print(sh, "earbud: %s (left channel %s), BIS sync %s, mode self, %s",
		    abisa_earbud_state_str(e.state), abisa_earbud_playing(&e) ? "plays" : "quiet",
		    e.want_bis ? "on" : "off",
		    f == FORCE_AUTO ? "following the gate"
				    : (f == FORCE_ON ? "forced on" : "forced off"));
	shell_print(sh, "timing: link %ums, stop %s, start %s, join %ums, presentation delay "
		    "%ums%s, BIGInfo timeout %ums",
		    cfg.link_ms, stop, start, cfg.join_ms, cfg.pd_ms,
		    from_base ? " (from the BASE)" : "", cfg.biginfo_timeout_ms);
	shell_print(sh, "stops %u, starts %u", e.stops, e.starts);
	if (have_ev) {
		shell_print(sh, "last: %s -> %s (%s) %lldms after its cause, at %lld",
			    abisa_earbud_state_str(ev.from), abisa_earbud_state_str(ev.to),
			    abisa_earbud_why_str(ev.why), (long long)(ev.at_ms - ev.req_ms),
			    (long long)ev.at_ms);
	}
}

static bool parse_ms(const char *s, uint32_t max, uint32_t *out)
{
	char *end;
	unsigned long v;

	if (*s == '\0' || *s == '-') {
		return false;
	}
	v = strtoul(s, &end, 10);
	if (*end != '\0' || v > max) {
		return false;
	}
	*out = (uint32_t)v;
	return true;
}

int asst_earbud_cmd(const struct shell *sh, size_t argc, char **argv)
{
	const char *key, *val;
	uint32_t v = 0;
	bool ok = true;

	if (argc == 1) {
		earbud_status(sh);
		return 0;
	}
	if (argc != 3) {
		goto usage;
	}
	key = argv[1];
	val = argv[2];
	/* Parse first; change the model under its lock; print after. */
	if (strcmp(key, "force") == 0) {
		enum force_mode f;

		if (strcmp(val, "on") == 0) {
			f = FORCE_ON;
		} else if (strcmp(val, "off") == 0) {
			f = FORCE_OFF;
		} else if (strcmp(val, "auto") == 0) {
			f = FORCE_AUTO;
		} else {
			goto usage;
		}
		k_mutex_lock(&ear_lock, K_FOREVER);
		force = f;
		k_mutex_unlock(&ear_lock);
	} else if (strcmp(key, "pd") == 0 && strcmp(val, "base") == 0) {
		k_mutex_lock(&ear_lock, K_FOREVER);
		pd_from_base = true;
		ear_cfg.pd_ms = (uint32_t)atomic_get(&base_pd_ms);
		abisa_earbud_set_cfg(&ear, &ear_cfg);
		k_mutex_unlock(&ear_lock);
	} else if (strcmp(key, "stop") == 0 && strcmp(val, "drain") == 0) {
		k_mutex_lock(&ear_lock, K_FOREVER);
		ear_cfg.stop_ms = ABISA_EAR_DRAIN;
		abisa_earbud_set_cfg(&ear, &ear_cfg);
		k_mutex_unlock(&ear_lock);
	} else if (strcmp(key, "start") == 0 && strcmp(val, "live") == 0) {
		k_mutex_lock(&ear_lock, K_FOREVER);
		ear_cfg.start_ms = ABISA_EAR_LIVE;
		abisa_earbud_set_cfg(&ear, &ear_cfg);
		k_mutex_unlock(&ear_lock);
	} else {
		uint32_t max = strcmp(key, "start") == 0 ? 10000 : (strcmp(key, "stop") == 0 ? 5000
										     : 2000);

		if (strcmp(key, "link") != 0 && strcmp(key, "join") != 0 &&
		    strcmp(key, "stop") != 0 && strcmp(key, "start") != 0 &&
		    strcmp(key, "pd") != 0) {
			goto usage;
		}
		if (!parse_ms(val, max, &v)) {
			shell_error(sh, "expected a number of ms up to %u", max);
			return -EINVAL;
		}
		k_mutex_lock(&ear_lock, K_FOREVER);
		if (strcmp(key, "link") == 0) {
			ear_cfg.link_ms = v;
		} else if (strcmp(key, "join") == 0) {
			ear_cfg.join_ms = v;
		} else if (strcmp(key, "stop") == 0) {
			ear_cfg.stop_ms = (int32_t)v;
		} else if (strcmp(key, "start") == 0) {
			ear_cfg.start_ms = (int32_t)v;
		} else if (strcmp(key, "pd") == 0) {
			pd_from_base = false;
			ear_cfg.pd_ms = v;
		} else {
			ok = false;
		}
		if (ok) {
			abisa_earbud_set_cfg(&ear, &ear_cfg);
		}
		k_mutex_unlock(&ear_lock);
		if (!ok) {
			goto usage;
		}
	}
	earbud_status(sh);
	return 0;
usage:
	shell_error(sh, "abisa earbud [force on|off|auto | link <ms> | stop <ms>|drain | "
			"start <ms>|live | join <ms> | pd <ms>|base]");
	return -EINVAL;
}
