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
 * The earbud's audio. It decodes the lowest BIS it is synced to with liblc3,
 * as an earbud does before playing it, concealing lost SDUs, and measures
 * the result: while streaming, a stat line every CONFIG_ABISA_EB_STAT_MS with
 * the frames decoded and concealed and the level, and one when the stream
 * stops.
 *
 * With CONFIG_ABISA_EB_USB_AUDIO (-DFILE_SUFFIX=usb) it also plays the audio
 * to a USB host on the nRF5340's own USB port, as a stereo microphone with
 * the earbud's audio on both channels: silence while the earbud is out of
 * the BIG, its audio while it plays. The decoder feeds a PCM ring
 * (logic/src/abisa_pcm.c); the USB driver's work queue reads it at each start
 * of frame while the host streams, resampling by up to 2000 ppm to keep the
 * ring at CONFIG_ABISA_EB_AUDIO_TARGET_MS, since the broadcaster's clock and
 * the host's differ. After a pause it waits for that much audio again.
 *
 * With CONFIG_ABISA_EB_RTT_STREAM (also enabled by -DFILE_SUFFIX=usb),
 * "abisa stream on|off" streams continuous 500ms mono mu-law chunks at 16 kHz
 * over SEGGER RTT channel 1 using the same PGRB/PGRE framing as the assistant's
 * "abisa audio grab" / "abisa stream" (tools/abisa_grab.py). It uses its own
 * independent PCM ring and 1 kHz clock so USB audio is unaffected, outputting
 * zeroed silence while the BIG is stopped so captures stay time-aligned.
 *
 * Threads: the Bluetooth RX thread queues each SDU (eb_audio_sdu()); the
 * decode thread does the rest; with USB, the USB work queue sends the frames;
 * with RTT streaming, a 1 kHz clock thread fills 500ms chunks and a sender
 * thread drains them to RTT channel 1.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/bluetooth/hci_types.h>
#include <zephyr/bluetooth/iso.h>

#include "lc3.h"
#include "abisa/abisa_audio_in.h"
#include "abisa/abisa_pcm.h"
#include "earbud.h"

#if defined(CONFIG_ABISA_EB_USB_AUDIO)
#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/net_buf.h>
#include <zephyr/usb/usb_ch9.h>
#include <zephyr/usb/usb_device.h>
#include <zephyr/usb/class/usb_audio.h>

#define MIC_NODE DT_NODELABEL(eb_mic)
#if !DT_NODE_EXISTS(MIC_NODE)
#error "CONFIG_ABISA_EB_USB_AUDIO needs the eb_mic node: build with -DFILE_SUFFIX=usb"
#endif
BUILD_ASSERT(DT_PROP(MIC_NODE, resolution) == 16, "16-bit samples only");
BUILD_ASSERT(DT_PROP(MIC_NODE, channel_l) && DT_PROP(MIC_NODE, channel_r), "stereo only");

#define OUT_RATE     DT_PROP(MIC_NODE, sample_rate_hz) /* the decoder's output rate */
#define MS_SAMPLES   (OUT_RATE / 1000)
#define FRAME_BYTES  (MS_SAMPLES * 4) /* one 1ms USB frame, stereo, 16-bit */
#define RING_SAMPLES (OUT_RATE <= 16000 ? 4096 : (OUT_RATE <= 32000 ? 8192 : 16384))
#define EXCESS_MS    120 /* above target + this, the reader skips ahead */
#define IDLE_MS      200 /* no USB read for this long: the host stopped */
BUILD_ASSERT(OUT_RATE % 1000 == 0, "the USB rate must be a whole number of samples per ms");
BUILD_ASSERT((CONFIG_ABISA_EB_AUDIO_TARGET_MS + EXCESS_MS + 20) * MS_SAMPLES < RING_SAMPLES,
	     "the ring is too small for the target");

static int16_t ring_buf[RING_SAMPLES];
static struct abisa_pcm_ring ring;
static struct abisa_pcm_reader reader;
static struct net_buf *pending; /* USB work queue only: a frame to send again */
static atomic_t usb_active;     /* the host selected the streaming setting */
static atomic_t usb_state = ATOMIC_INIT(-1);
static atomic_t n_sent, n_send_err, n_nobuf;
static int usb_err;

NET_BUF_POOL_FIXED_DEFINE(usb_pool, 4, FRAME_BYTES, 0, NULL);

static const struct device *const mic_dev = DEVICE_DT_GET(MIC_NODE);
#elif defined(CONFIG_ABISA_EB_RTT_STREAM)
#define OUT_RATE 16000
#else
#define OUT_RATE 0 /* decode at the stream's own rate */
#endif

#if defined(CONFIG_ABISA_EB_RTT_STREAM)
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/crc.h>
#include <SEGGER_RTT.h>

#define STREAM_RATE          OUT_RATE
#define STREAM_MS_SAMPLES    (STREAM_RATE / 1000)
#define STREAM_RING_SAMPLES  (STREAM_RATE <= 16000 ? 4096 : (STREAM_RATE <= 32000 ? 8192 : 16384))
#define STREAM_EXCESS_MS     120
#define STREAM_IDLE_MS       200
#define STREAM_CHUNK_MS      500
#define STREAM_CHUNK_FRAMES  (STREAM_CHUNK_MS * STREAM_MS_SAMPLES)
#define STREAM_CHUNK_BYTES   STREAM_CHUNK_FRAMES /* mono mu-law: 1 byte per frame */
#define STREAM_SLOTS         4                   /* 2.0 s of chunk buffering */
#define STREAM_RTT_CH        1
#define STREAM_RTT_BUF_SIZE  16384
#define STREAM_CLK_PERIOD_MS 5
#define STREAM_CLK_CATCHUP   20
#define STREAM_START_WAIT    500
#define STREAM_TIMEOUT_MS    2000
BUILD_ASSERT(STREAM_RATE == 16000, "RTT stream expects 16 kHz output");
BUILD_ASSERT((CONFIG_ABISA_EB_AUDIO_TARGET_MS + STREAM_EXCESS_MS + 20) * STREAM_MS_SAMPLES <
		     STREAM_RING_SAMPLES,
	     "the stream PCM ring is too small for the target");
BUILD_ASSERT(STREAM_RTT_BUF_SIZE - 1 >= 24 + STREAM_CHUNK_BYTES + 8,
	     "RTT channel 1 buffer must hold a full 500ms mono mu-law chunk");

enum { STREAM_OFF = 0, STREAM_ON, STREAM_STOPPING };

static int16_t stream_ring_buf[STREAM_RING_SAMPLES];
static struct abisa_pcm_ring stream_ring;
static struct abisa_pcm_reader stream_reader;
static uint8_t stream_buf[STREAM_SLOTS][STREAM_CHUNK_BYTES] __aligned(4);
static uint32_t stream_slot_ms[STREAM_SLOTS];
static uint32_t stream_slot_seq[STREAM_SLOTS];
static uint8_t rtt1_buf[STREAM_RTT_BUF_SIZE];
static struct k_spinlock stream_lock;
static uint32_t stream_w;
static uint32_t stream_r;
static uint32_t stream_seq;
static atomic_t stream_state;
static atomic_t stream_clk_running;
static atomic_t stream_sent;
static atomic_t stream_dropped;
static K_SEM_DEFINE(stream_start_sem, 0, 1);
static K_SEM_DEFINE(stream_send_sem, 0, 1);
K_TIMER_DEFINE(stream_clk_timer, NULL, NULL);
#endif /* CONFIG_ABISA_EB_RTT_STREAM */

#define AUD_MAX_SDU     160 /* larger than any LC3 frame the earbud accepts (155) */
#define AUD_Q           16
#define DEC_MAX         480 /* samples of a 10ms frame at 48 kHz */
#define PLC_FILL_MAX    10  /* conceal at most this many missing SDUs in a row */
#define NEW_TIMELINE_MS 200
#define MARK_STOP       0xFF /* an aud_sdu flags value: the stream stopped */

struct aud_sdu {
	uint32_t t_ms;
	uint32_t gen; /* cfg_gen on MARK_STOP to ignore stale stops after rapid restart */
	uint16_t seq;
	uint8_t flags;
	uint8_t len;
	uint8_t data[AUD_MAX_SDU];
};

K_MSGQ_DEFINE(aud_q, sizeof(struct aud_sdu), AUD_Q, 4);

struct aud_cfg {
	uint32_t sr_hz;
	uint32_t dt_us;
	uint16_t octets;
	uint8_t blocks;
	uint8_t channels;
	uint8_t coding;
};

struct aud_win {
	uint32_t sdus;
	uint32_t dec;     /* decoded */
	uint32_t plc;     /* concealed: lost, not valid, or failed to decode */
	uint32_t gap;     /* of those, for sequence gaps */
	uint32_t lc3err;
	uint32_t badlen;
	uint32_t unsup;   /* SDUs of a stream it can't decode */
	uint64_t sum;     /* squares of the decoded samples */
	uint32_t samples;
	uint32_t peak;
};

static struct k_spinlock cfg_lock;
static struct aud_cfg next_cfg;
static atomic_t cfg_gen; /* 0 = unused; valid stream generations are >= 1 */
static atomic_t streaming;
static atomic_t stop_pending; /* 0 = none, else the cfg_gen being stopped */
static atomic_t stat_ms = ATOMIC_INIT(CONFIG_ABISA_EB_STAT_MS);
static atomic_t n_qdrop;

/* Decode thread only, except the totals the shell reads under tot_lock. */
static lc3_decoder_mem_48k_t dec_mem;
static lc3_decoder_t dec;
static int dec_samples;
static uint16_t dec_octets;
static struct aud_cfg cur_cfg;
static struct aud_win win;
static int64_t win_start_ms;
static struct k_spinlock tot_lock;
static struct aud_win tot;
static int32_t last_rms_cdb = -9600;
static uint8_t led_frames; /* counts decoded LC3 frames for LED2 ~5 Hz pulse */

void eb_audio_start(const struct eb_codec_cfg *cfg)
{
	struct aud_cfg c = {.blocks = 1, .channels = 1};

	if (cfg != NULL) {
		c.coding = cfg->coding;
		c.sr_hz = cfg->sr_hz;
		c.dt_us = cfg->dt_us;
		c.octets = cfg->octets;
		c.blocks = cfg->blocks > 0 ? cfg->blocks : 1;
		c.channels = cfg->channels > 0 ? cfg->channels : 1;
	}
	K_SPINLOCK(&cfg_lock) {
		next_cfg = c;
	}
	if (atomic_inc(&cfg_gen) + 1 == 0) {
		(void)atomic_inc(&cfg_gen);
	}
	atomic_set(&stop_pending, 0);
	atomic_set(&streaming, 1);
}

void eb_audio_stop(void)
{
	if (atomic_cas(&streaming, 1, 0)) {
		atomic_val_t g = atomic_get(&cfg_gen);
		struct aud_sdu s = {.flags = MARK_STOP, .gen = (uint32_t)g};

		atomic_set(&stop_pending, g);
		(void)k_msgq_put(&aud_q, &s, K_NO_WAIT); /* best-effort wakeup */
	}
	/* Clear LED2 after clearing streaming so decode_one() cannot re-pulse it. */
	eb_led_set(1, false);
}

void eb_audio_sdu(const struct bt_iso_recv_info *info, const uint8_t *data, uint16_t len)
{
	static struct aud_sdu s; /* Bluetooth RX thread only */

	s.t_ms = k_uptime_get_32();
	s.seq = info->seq_num;
	s.flags = (uint8_t)(info->flags & (BT_ISO_FLAGS_VALID | BT_ISO_FLAGS_ERROR |
					  BT_ISO_FLAGS_LOST));
	if (len > AUD_MAX_SDU) {
		s.flags = 0; /* longer than any frame it decodes: conceal it */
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

void eb_audio_stat_ms(uint32_t ms)
{
	atomic_set(&stat_ms, (atomic_val_t)ms);
}

/* "-23.4" from centi-dB. */
static void fmt_db(char *buf, size_t len, int32_t cdb)
{
	int32_t d = cdb / 10;

	snprintk(buf, len, "%s%d.%d", d < 0 ? "-" : "", abs(d) / 10, abs(d) % 10);
}

static void win_add(struct aud_win *to, const struct aud_win *w)
{
	to->sdus += w->sdus;
	to->dec += w->dec;
	to->plc += w->plc;
	to->gap += w->gap;
	to->lc3err += w->lc3err;
	to->badlen += w->badlen;
	to->unsup += w->unsup;
	to->sum += w->sum;
	to->samples += w->samples;
	to->peak = MAX(to->peak, w->peak);
}

static void stat_line(const char *act, int64_t now)
{
	char rms[12];
	char usb[64] = "";
	int32_t cdb = abisa_pcm_rms_cdb(win.sum, win.samples);

	if (win.sdus == 0 && win.unsup == 0) {
		return;
	}
	fmt_db(rms, sizeof(rms), cdb);
#if defined(CONFIG_ABISA_EB_USB_AUDIO)
	snprintk(usb, sizeof(usb), " usb=%s fill_ms=%u ppm=%d und=%u",
		 atomic_get(&usb_active) ? "on" : "off",
		 (unsigned int)(abisa_pcm_ring_fill(&ring) / MS_SAMPLES),
		 (int)abisa_pcm_reader_ppm(&reader),
		 (unsigned int)__atomic_load_n(&reader.underruns, __ATOMIC_RELAXED));
#endif
	eb_log("AUD", "act=%s ms=%lld sdus=%u dec=%u plc=%u gap=%u lc3err=%u badlen=%u unsup=%u "
		      "qdrop=%ld rms=%s peak=%u%s",
	       act, (long long)(now - win_start_ms), win.sdus, win.dec, win.plc, win.gap,
	       win.lc3err, win.badlen, win.unsup, (long)atomic_get(&n_qdrop), rms, win.peak, usb);
	K_SPINLOCK(&tot_lock) {
		win_add(&tot, &win);
		last_rms_cdb = cdb;
	}
	memset(&win, 0, sizeof(win));
	win_start_ms = now;
}

static void dec_setup(void)
{
	struct aud_cfg c;
	uint32_t out;
	bool ok;

	K_SPINLOCK(&cfg_lock) {
		c = next_cfg;
	}
	cur_cfg = c;
	dec = NULL;
	dec_samples = 0;
	dec_octets = 0;
	led_frames = 0;
	out = OUT_RATE != 0 ? OUT_RATE : c.sr_hz;
	/* liblc3 decodes to its own rate or a higher one (USB: only upsampling). */
	ok = c.coding == BT_HCI_CODING_FORMAT_LC3 && c.sr_hz != 0 && c.dt_us != 0 &&
	     c.octets != 0 && c.octets <= AUD_MAX_SDU && c.blocks == 1 && c.channels == 1 &&
	     c.sr_hz <= out;
	if (ok) {
		dec = lc3_setup_decoder((int)c.dt_us, (int)c.sr_hz, (int)out, &dec_mem);
	}
	if (dec != NULL) {
		dec_samples = lc3_frame_samples((int)c.dt_us, (int)out);
		dec_octets = c.octets;
	}
	eb_log("AUD", "act=start cfg=%s codec=%02x sr=%u dt=%u octets=%u blocks=%u ch=%u "
		      "samples=%d out=%u",
	       dec != NULL ? "ok" : "unsupported", c.coding, c.sr_hz, c.dt_us, c.octets, c.blocks,
	       c.channels, dec_samples, out);
}

static void decode_one(const uint8_t *data, uint8_t len)
{
	static int16_t pcm[DEC_MAX];
	int ret = lc3_decode(dec, data, len, LC3_PCM_FORMAT_S16, pcm, 1);

	if (ret < 0) {
		win.lc3err++;
		ret = lc3_decode(dec, NULL, 0, LC3_PCM_FORMAT_S16, pcm, 1);
		if (ret < 0) {
			memset(pcm, 0, sizeof(pcm));
		}
	}
	if (data == NULL || ret != 0) {
		win.plc++;
	} else {
		win.dec++;
	}
	for (int i = 0; i < dec_samples && i < DEC_MAX; i++) {
		int32_t v = pcm[i];
		uint32_t a = (uint32_t)(v < 0 ? -v : v);

		win.sum += (uint64_t)((int64_t)v * v);
		win.peak = MAX(win.peak, a);
	}
	win.samples += (uint32_t)dec_samples;
	if (atomic_get(&streaming) != 0) {
		if (led_frames == 0) {
			eb_led_pulse(1, 50); /* LED2: ~5 Hz pulse (every 20 x 10ms frames) */
			if (atomic_get(&streaming) == 0) {
				eb_led_set(1, false);
			}
		}
		if (++led_frames >= 20) {
			led_frames = 0;
		}
	}
#if defined(CONFIG_ABISA_EB_USB_AUDIO) || defined(CONFIG_ABISA_EB_RTT_STREAM)
	int64_t now_ms = k_uptime_get();
	uint32_t n_pcm = (uint32_t)MIN(dec_samples, DEC_MAX);
#endif
#if defined(CONFIG_ABISA_EB_USB_AUDIO)
	(void)abisa_pcm_ring_write(&ring, pcm, n_pcm, now_ms);
#endif
#if defined(CONFIG_ABISA_EB_RTT_STREAM)
	(void)abisa_pcm_ring_write(&stream_ring, pcm, n_pcm, now_ms);
#endif
}

static void dec_thread(void *p1, void *p2, void *p3)
{
	struct aud_sdu s;
	struct abisa_seq seq = {0};
	atomic_val_t gen = -1;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	win_start_ms = k_uptime_get();
	for (;;) {
		int err = k_msgq_get(&aud_q, &s, K_MSEC(200));
		int64_t now = k_uptime_get();
		uint32_t period = (uint32_t)atomic_get(&stat_ms);

		if (err == 0 && s.flags == MARK_STOP) {
			if (s.gen != 0u && s.gen == (uint32_t)atomic_get(&cfg_gen) &&
			    atomic_cas(&stop_pending, (atomic_val_t)s.gen, 0)) {
				eb_led_set(1, false);
				stat_line("stop", now);
				gen = -1; /* the next start sets the decoder up again */
			}
			continue;
		}
		if (err == 0) {
			bool reset;
			int conceal;

			if (atomic_get(&cfg_gen) != gen) {
				gen = atomic_get(&cfg_gen);
				dec_setup();
				seq.have = false;
				memset(&win, 0, sizeof(win));
				win_start_ms = now;
			}
			win.sdus++;
			if (dec == NULL) {
				win.unsup++;
			} else {
				conceal = abisa_seq_next(&seq, s.seq, s.t_ms, NEW_TIMELINE_MS, PLC_FILL_MAX,
							&reset);
				if (conceal >= 0) {
					bool valid = (s.flags & BT_ISO_FLAGS_VALID) != 0 && s.len > 0;

					for (int k = 0; k < conceal; k++) {
						decode_one(NULL, 0);
					}
					win.gap += (uint32_t)conceal;
					if (valid && s.len != dec_octets) {
						win.badlen++;
						valid = false;
					}
					decode_one(valid ? s.data : NULL, valid ? s.len : 0);
				}
			}
		}
		atomic_val_t sp = atomic_get(&stop_pending);

		if (k_msgq_num_used_get(&aud_q) == 0 && sp != 0 && sp == atomic_get(&cfg_gen) &&
		    atomic_cas(&stop_pending, sp, 0)) {
			eb_led_set(1, false);
			stat_line("stop", now);
			gen = -1;
			continue;
		}
		if (period != 0 && now - win_start_ms >= (int64_t)period) {
			stat_line("stat", now);
			win_start_ms = now;
		}
	}
}

K_THREAD_STACK_DEFINE(dec_stack, 4096);
static struct k_thread dec_thread_data;

#if defined(CONFIG_ABISA_EB_USB_AUDIO)
/* ---- USB (the USB driver's work queue) ---- */

static void usb_data_request(const struct device *dev)
{
	int16_t mono[MS_SAMPLES];
	struct net_buf *nb;
	int16_t *lr;

	if (atomic_get(&usb_active) == 0) {
		return;
	}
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
	(void)abisa_pcm_reader_read(&reader, mono, MS_SAMPLES, k_uptime_get());
	lr = (int16_t *)nb->data;
	for (int i = 0; i < MS_SAMPLES; i++) {
		lr[2 * i] = mono[i];
		lr[2 * i + 1] = mono[i];
	}
	if (usb_audio_send(dev, nb, FRAME_BYTES) != 0) {
		pending = nb;
		atomic_inc(&n_send_err);
		return;
	}
	atomic_inc(&n_sent);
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

static void drop_pending(void)
{
	if (pending != NULL) {
		net_buf_unref(pending);
		pending = NULL;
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
			if (!on) {
				drop_pending();
			}
			eb_log("AUD", "usb=%s", on ? "streaming" : "stopped");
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
		drop_pending();
	}
	atomic_set(&usb_state, (atomic_val_t)status);
	eb_log("AUD", "usb=%s", s);
}

static int usb_init(void)
{
	const struct abisa_pcm_reader_cfg rc = {
		.target = CONFIG_ABISA_EB_AUDIO_TARGET_MS * MS_SAMPLES,
		.max_excess = EXCESS_MS * MS_SAMPLES,
		.rate_hz = OUT_RATE,
		.calls_per_s = 1000,
		.max_ppm = 2000,
	};

	abisa_pcm_ring_init(&ring, ring_buf, RING_SAMPLES, IDLE_MS);
	abisa_pcm_reader_init(&reader, &ring, &rc);
	if (!device_is_ready(mic_dev)) {
		return -ENODEV;
	}
	usb_audio_register(mic_dev, &usb_ops);
	return usb_enable(usb_status);
}
#endif /* CONFIG_ABISA_EB_USB_AUDIO */

#if defined(CONFIG_ABISA_EB_RTT_STREAM)
/* ---- continuous RTT channel 1 streaming (independent PCM ring & 1 kHz clock) ---- */

static void stream_clk_thread(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		int64_t t0;
		uint64_t done = 0;
		uint32_t pos = 0;
		uint32_t cur_ms = 0;
		bool dropping = false;

		k_sem_take(&stream_start_sem, K_FOREVER);
		if (atomic_get(&stream_state) != STREAM_ON) {
			continue;
		}
		atomic_set(&stream_clk_running, 1);
		stream_reader.started = false; /* start clean from newest audio */
		t0 = k_uptime_ticks();
		k_timer_start(&stream_clk_timer, K_MSEC(STREAM_CLK_PERIOD_MS),
			      K_MSEC(STREAM_CLK_PERIOD_MS));
		while (atomic_get(&stream_state) == STREAM_ON) {
			uint64_t due;

			k_timer_status_sync(&stream_clk_timer);
			if (atomic_get(&stream_state) != STREAM_ON) {
				break;
			}
			due = (uint64_t)(k_uptime_ticks() - t0) * 1000u /
			      CONFIG_SYS_CLOCK_TICKS_PER_SEC;
			if (due - done > STREAM_CLK_CATCHUP) {
				done = due - STREAM_CLK_CATCHUP;
			}
			while (done < due && atomic_get(&stream_state) == STREAM_ON) {
				int16_t mono[STREAM_MS_SAMPLES];
				int64_t now = k_uptime_get();
				uint32_t idx = 0;
				bool ready = false;

				(void)abisa_pcm_reader_read(&stream_reader, mono, STREAM_MS_SAMPLES,
							   now);
				if (pos == 0) {
					cur_ms = (uint32_t)now;
					K_SPINLOCK(&stream_lock) {
						dropping = (stream_w - stream_r) >= STREAM_SLOTS;
						idx = stream_w % STREAM_SLOTS;
					}
				} else {
					K_SPINLOCK(&stream_lock) {
						idx = stream_w % STREAM_SLOTS;
					}
				}
				if (!dropping) {
					uint8_t *dst = &stream_buf[idx][pos];

					for (int i = 0; i < STREAM_MS_SAMPLES; i++) {
						dst[i] = abisa_pcm_ulaw_encode(mono[i]);
					}
				}
				pos += STREAM_MS_SAMPLES;
				if (pos >= STREAM_CHUNK_FRAMES) {
					pos = 0;
					K_SPINLOCK(&stream_lock) {
						stream_seq++;
						if (dropping) {
							dropping = false;
							atomic_inc(&stream_dropped);
						} else {
							uint32_t slot = stream_w % STREAM_SLOTS;

							stream_slot_ms[slot] = cur_ms;
							stream_slot_seq[slot] = stream_seq;
							stream_w++;
							ready = true;
						}
					}
					if (ready) {
						k_sem_give(&stream_send_sem);
					}
				}
				done++;
			}
		}
		k_timer_stop(&stream_clk_timer);
		atomic_set(&stream_clk_running, 0);
	}
}

static bool rtt1_send(const uint8_t *p, size_t n)
{
	int64_t progress = k_uptime_get();

	while (n > 0) {
		unsigned int avail;
		unsigned int w;

		if (atomic_get(&stream_state) != STREAM_ON) {
			return false;
		}
		avail = SEGGER_RTT_GetAvailWriteSpace(STREAM_RTT_CH);
		if (avail == 0) {
			if (k_uptime_get() - progress > STREAM_TIMEOUT_MS) {
				return false;
			}
			k_sleep(K_MSEC(2));
			continue;
		}
		w = SEGGER_RTT_Write(STREAM_RTT_CH, p, MIN(avail, n));
		p += w;
		n -= w;
		if (w != 0) {
			progress = k_uptime_get();
		}
	}
	return true;
}

static bool send_stream_chunk(const uint8_t *body, uint32_t start_ms, uint32_t seq)
{
	uint8_t head[24], tail[8];
	uint32_t crc = crc32_ieee(body, STREAM_CHUNK_BYTES);
	int64_t wait_start = k_uptime_get();

	memcpy(head, "PGRB", 4);
	head[4] = 1; /* version */
	head[5] = 1; /* format: G.711 mu-law */
	head[6] = 1; /* channels: mono */
	head[7] = 0;
	sys_put_le32(STREAM_RATE, &head[8]);
	sys_put_le32(STREAM_CHUNK_FRAMES, &head[12]);
	sys_put_le32(start_ms, &head[16]);
	sys_put_le32(seq, &head[20]);
	memcpy(tail, "PGRE", 4);
	sys_put_le32(crc, &tail[4]);
	while (SEGGER_RTT_GetAvailWriteSpace(STREAM_RTT_CH) < sizeof(head)) {
		if (atomic_get(&stream_state) != STREAM_ON ||
		    k_uptime_get() - wait_start > STREAM_START_WAIT) {
			return false;
		}
		k_sleep(K_MSEC(2));
	}
	return rtt1_send(head, sizeof(head)) && rtt1_send(body, STREAM_CHUNK_BYTES) &&
	       rtt1_send(tail, sizeof(tail));
}

static void stream_send_thread(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		k_sem_take(&stream_send_sem, K_FOREVER);
		while (atomic_get(&stream_state) == STREAM_ON) {
			uint32_t idx = 0, start_ms = 0, seq = 0;
			bool have = false;
			bool ok;

			K_SPINLOCK(&stream_lock) {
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
			ok = send_stream_chunk(stream_buf[idx], start_ms, seq);
			K_SPINLOCK(&stream_lock) {
				stream_r++;
			}
			if (ok) {
				atomic_inc(&stream_sent);
			} else if (atomic_get(&stream_state) == STREAM_ON) {
				atomic_inc(&stream_dropped);
			}
		}
		(void)atomic_cas(&stream_state, STREAM_STOPPING, STREAM_OFF);
	}
}

K_THREAD_STACK_DEFINE(stream_clk_stack, 1536);
static struct k_thread stream_clk_data;
K_THREAD_STACK_DEFINE(stream_send_stack, 2048);
static struct k_thread stream_send_data;

static void rtt_stream_init(void)
{
	const struct abisa_pcm_reader_cfg rc = {
		.target = CONFIG_ABISA_EB_AUDIO_TARGET_MS * STREAM_MS_SAMPLES,
		.max_excess = STREAM_EXCESS_MS * STREAM_MS_SAMPLES,
		.rate_hz = STREAM_RATE,
		.calls_per_s = 1000,
		.max_ppm = 2000,
	};

	abisa_pcm_ring_init(&stream_ring, stream_ring_buf, STREAM_RING_SAMPLES, STREAM_IDLE_MS);
	abisa_pcm_reader_init(&stream_reader, &stream_ring, &rc);
	(void)SEGGER_RTT_ConfigUpBuffer(STREAM_RTT_CH, "abisa_grab", rtt1_buf, sizeof(rtt1_buf),
					SEGGER_RTT_MODE_NO_BLOCK_SKIP);
	k_thread_create(&stream_clk_data, stream_clk_stack, K_THREAD_STACK_SIZEOF(stream_clk_stack),
			stream_clk_thread, NULL, NULL, NULL, K_PRIO_PREEMPT(4), 0, K_NO_WAIT);
	k_thread_name_set(&stream_clk_data, "aud_sclk");
	k_thread_create(&stream_send_data, stream_send_stack,
			K_THREAD_STACK_SIZEOF(stream_send_stack), stream_send_thread, NULL, NULL,
			NULL, K_PRIO_PREEMPT(10), 0, K_NO_WAIT);
	k_thread_name_set(&stream_send_data, "aud_srtt");
}

int eb_stream_set(bool on)
{
	if (on) {
		atomic_val_t st;
		bool clk_busy = false;
		bool started_now = false;

		K_SPINLOCK(&stream_lock) {
			st = atomic_get(&stream_state);
			clk_busy = atomic_get(&stream_clk_running) != 0;
			if (st == STREAM_OFF && !clk_busy) {
				stream_w = 0;
				stream_r = 0;
				atomic_set(&stream_sent, 0);
				atomic_set(&stream_dropped, 0);
				atomic_set(&stream_state, STREAM_ON);
				started_now = true;
			}
		}
		if (st == STREAM_ON) {
			return 0;
		}
		if (!started_now) {
			return -EBUSY;
		}
		k_sem_give(&stream_start_sem);
		eb_log("AUD", "stream=on fmt=ulaw ch=1 rate=%u chunk_ms=%u", STREAM_RATE,
		       STREAM_CHUNK_MS);
		return 0;
	}
	if (atomic_cas(&stream_state, STREAM_ON, STREAM_STOPPING)) {
		k_sem_give(&stream_send_sem);
		for (int i = 0; i < 100 && (atomic_get(&stream_state) == STREAM_STOPPING ||
					    atomic_get(&stream_clk_running) != 0);
		     i++) {
			k_sleep(K_MSEC(2));
		}
		eb_log("AUD", "stream=off sent=%u dropped=%u",
		       (unsigned int)atomic_get(&stream_sent),
		       (unsigned int)atomic_get(&stream_dropped));
	}
	return 0;
}

bool eb_stream_on(void)
{
	return atomic_get(&stream_state) == STREAM_ON;
}

void eb_stream_stats(uint32_t *sent, uint32_t *dropped)
{
	if (sent != NULL) {
		*sent = (uint32_t)atomic_get(&stream_sent);
	}
	if (dropped != NULL) {
		*dropped = (uint32_t)atomic_get(&stream_dropped);
	}
}
#else
int eb_stream_set(bool on)
{
	ARG_UNUSED(on);
	return -ENOTSUP;
}

bool eb_stream_on(void)
{
	return false;
}

void eb_stream_stats(uint32_t *sent, uint32_t *dropped)
{
	if (sent != NULL) {
		*sent = 0;
	}
	if (dropped != NULL) {
		*dropped = 0;
	}
}
#endif /* CONFIG_ABISA_EB_RTT_STREAM */

void eb_audio_init(void)
{
#if defined(CONFIG_ABISA_EB_USB_AUDIO)
	usb_err = usb_init();
	eb_log("AUD", "act=usb_init rate=%u target_ms=%u err=%d", OUT_RATE,
	       CONFIG_ABISA_EB_AUDIO_TARGET_MS, usb_err);
#endif
#if defined(CONFIG_ABISA_EB_RTT_STREAM)
	rtt_stream_init();
#endif
	k_thread_create(&dec_thread_data, dec_stack, K_THREAD_STACK_SIZEOF(dec_stack), dec_thread,
			NULL, NULL, NULL, K_PRIO_PREEMPT(6), K_FP_REGS, K_NO_WAIT);
	k_thread_name_set(&dec_thread_data, "aud");
}

void eb_audio_status(eb_print_fn print, void *ctx)
{
	struct aud_win t;
	struct aud_cfg c;
	int32_t cdb;
	char rms[12];

	K_SPINLOCK(&tot_lock) {
		t = tot;
		cdb = last_rms_cdb;
	}
	K_SPINLOCK(&cfg_lock) {
		c = next_cfg;
	}
	fmt_db(rms, sizeof(rms), cdb);
	print(ctx, "audio: %s, sr %u dt %u octets %u, sdus %u dec %u plc %u gap %u lc3err %u "
		   "badlen %u unsup %u qdrop %ld, last rms %s dBFS",
	      atomic_get(&streaming) ? "streaming" : "stopped", c.sr_hz, c.dt_us, c.octets,
	      t.sdus, t.dec, t.plc, t.gap, t.lc3err, t.badlen, t.unsup, (long)atomic_get(&n_qdrop),
	      rms);
#if defined(CONFIG_ABISA_EB_USB_AUDIO)
	const char *st = usb_state_str((int)atomic_get(&usb_state));

	print(ctx, "usb: %s, %s, %u Hz stereo; init %d; frames sent %ld, send errors %ld, "
		   "no buffer %ld; buffer %ums (target %u), %d ppm, underruns %u, skips %u",
	      st != NULL ? st : "not attached", atomic_get(&usb_active) ? "streaming" : "idle",
	      OUT_RATE, usb_err, (long)atomic_get(&n_sent), (long)atomic_get(&n_send_err),
	      (long)atomic_get(&n_nobuf), (unsigned int)(abisa_pcm_ring_fill(&ring) / MS_SAMPLES),
	      CONFIG_ABISA_EB_AUDIO_TARGET_MS, (int)abisa_pcm_reader_ppm(&reader),
	      (unsigned int)__atomic_load_n(&reader.underruns, __ATOMIC_RELAXED),
	      (unsigned int)__atomic_load_n(&reader.skips, __ATOMIC_RELAXED));
#endif
#if defined(CONFIG_ABISA_EB_RTT_STREAM)
	print(ctx, "rtt_stream: %s, %u Hz mono mu-law (%ums chunks, ch%d); sent %u, dropped %u; "
		   "buffer %ums, %d ppm, underruns %u, skips %u",
	      atomic_get(&stream_state) == STREAM_ON ? "on" : "off", STREAM_RATE, STREAM_CHUNK_MS,
	      STREAM_RTT_CH, (unsigned int)atomic_get(&stream_sent),
	      (unsigned int)atomic_get(&stream_dropped),
	      (unsigned int)(abisa_pcm_ring_fill(&stream_ring) / STREAM_MS_SAMPLES),
	      (int)abisa_pcm_reader_ppm(&stream_reader),
	      (unsigned int)__atomic_load_n(&stream_reader.underruns, __ATOMIC_RELAXED),
	      (unsigned int)__atomic_load_n(&stream_reader.skips, __ATOMIC_RELAXED));
#endif
}
