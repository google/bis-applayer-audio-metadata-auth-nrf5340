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
 * Controller-clocked audio (docs/broadcaster.md): the LC3 encoders, the BIS
 * streams and the TX thread. Each sent callback wakes
 * the TX thread, which lets the engine top the controller queue up to 2 (or
 * 3) SDUs. The SoftDevice Controller runs in time-of-arrival mode: sequence
 * number 0 and no timestamp, so each SDU goes into the next event that has
 * no data. A 10ms timeout keeps time while the queue is intentionally empty
 * (suspends, injected late slips). This thread never calls crypto.
 */
#include <errno.h>

#include <zephyr/bluetooth/audio/bap.h>
#include <zephyr/bluetooth/iso.h>
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/printk.h>

#include "lc3.h"
#include "abisa_common.h"
#include "tx.h"

#define TX_STACK_SIZE 8192
#define POOL_COUNT    ((ABISA_TX_MAX_DEPTH + 1) * TX_NUM_BIS)

BUILD_ASSERT(CONFIG_BT_ISO_TX_BUF_COUNT >= POOL_COUNT, "CONFIG_BT_ISO_TX_BUF_COUNT too small");
BUILD_ASSERT(CONFIG_BT_ISO_TX_MTU >= TX_SDU_LEN, "CONFIG_BT_ISO_TX_MTU too small");
BUILD_ASSERT(CONFIG_BT_BAP_BROADCAST_SRC_STREAM_COUNT >= TX_NUM_BIS, "too few BAP streams");

NET_BUF_POOL_FIXED_DEFINE(tx_pool, POOL_COUNT, BT_ISO_SDU_BUF_SIZE(CONFIG_BT_ISO_TX_MTU),
			  CONFIG_BT_CONN_TX_USER_DATA_SIZE, NULL);

static struct bt_bap_stream streams[TX_NUM_BIS];
static lc3_encoder_t encoders[TX_NUM_BIS];
static lc3_encoder_mem_16k_t encoder_mem[TX_NUM_BIS];
static struct abisa_signal tx_signal; /* guarded by engine_lock */

#define ALL_BIS_MASK  ((atomic_val_t)((1u << TX_NUM_BIS) - 1u))

static K_MUTEX_DEFINE(engine_lock);
static K_SEM_DEFINE(tx_sem, 0, 1);
static K_SEM_DEFINE(start_sem, 0, 1);
static atomic_t completions;
static atomic_t started_mask; /* bit b set while BIS b is streaming */

static void stream_started(struct bt_bap_stream *stream)
{
	int b = (int)(stream - streams);

	if (b < 0 || b >= TX_NUM_BIS) {
		return;
	}
	atomic_val_t prev = atomic_or(&started_mask, (atomic_val_t)BIT(b));

	if (((prev | (atomic_val_t)BIT(b)) & ALL_BIS_MASK) == ALL_BIS_MASK &&
	    (prev & ALL_BIS_MASK) != ALL_BIS_MASK) {
		abisa_log('T', "INF", "kind=streaming bis=%u", (unsigned int)TX_NUM_BIS);
		k_sem_give(&start_sem);
	}
}

static void stream_stopped(struct bt_bap_stream *stream, uint8_t reason)
{
	int b = (int)(stream - streams);

	if (b >= 0 && b < TX_NUM_BIS) {
		atomic_and(&started_mask, ~(atomic_val_t)BIT(b));
	}
	abisa_log('T', "ERR", "what=stream_stopped reason=%u", (unsigned int)reason);
}

/* One completion per frame slot: BIS 0's (all BISes go out in the same event). */
static void stream_sent(struct bt_bap_stream *stream)
{
	if (stream == &streams[0]) {
		atomic_inc(&completions);
		k_sem_give(&tx_sem);
	}
}

static struct bt_bap_stream_ops stream_ops = {
	.started = stream_started,
	.stopped = stream_stopped,
	.sent = stream_sent,
};

int audio_tx_init(void)
{
	enum abisa_signal_mode mode = ABISA_SIGNAL_VARIED;

	if (IS_ENABLED(CONFIG_ABISA_TX_SIGNAL_TONE)) {
		mode = ABISA_SIGNAL_TONE;
	} else if (IS_ENABLED(CONFIG_ABISA_TX_SIGNAL_SILENCE)) {
		mode = ABISA_SIGNAL_SILENCE;
	} else if (IS_ENABLED(CONFIG_ABISA_TX_SIGNAL_PATTERN)) {
		mode = ABISA_SIGNAL_PATTERN;
	}
	if (abisa_signal_init(&tx_signal, mode, CONFIG_ABISA_TX_TONE_HZ) != 0) {
		return -EINVAL;
	}
	for (int b = 0; b < TX_NUM_BIS; b++) {
		encoders[b] = lc3_setup_encoder(TX_SDU_US, ABISA_SIGNAL_RATE_HZ, 0, &encoder_mem[b]);
		if (encoders[b] == NULL) {
			return -EINVAL;
		}
		bt_bap_stream_cb_register(&streams[b], &stream_ops);
	}
	return 0;
}

struct bt_bap_stream *audio_tx_stream(uint8_t bis)
{
	return &streams[bis];
}

void audio_tx_lock(void *user)
{
	ARG_UNUSED(user);
	k_mutex_lock(&engine_lock, K_FOREVER);
}

void audio_tx_unlock(void *user)
{
	ARG_UNUSED(user);
	k_mutex_unlock(&engine_lock);
}

/* Engine port, engine lock held. */
int audio_tx_encode(void *user, uint32_t ordinal, uint8_t bis, uint8_t *out, uint16_t len)
{
	int16_t pcm[ABISA_SIGNAL_FRAME_SAMPLES];

	ARG_UNUSED(user);
	/* A second BIS plays a distant part of the same signal. */
	abisa_signal_frame(&tx_signal, ordinal ^ (bis != 0 ? 0x40000000u : 0u), pcm);
	return lc3_encode(encoders[bis], LC3_PCM_FORMAT_S16, pcm, 1, len, out) == 0 ? 0 : -EIO;
}

/* Engine port, engine lock held: one SDU per BIS, time-of-arrival mode. */
int audio_tx_send(void *user, const struct abisa_buf *sdus, uint8_t num_bis)
{
	struct net_buf *bufs[ABISA_MAX_BIS];

	ARG_UNUSED(user);
	if (num_bis == 0 || num_bis > TX_NUM_BIS) {
		return -EINVAL;
	}
	/* Pre-allocate all BIS buffers up front so pool exhaustion is atomic. */
	for (uint8_t b = 0; b < num_bis; b++) {
		bufs[b] = net_buf_alloc(&tx_pool, K_NO_WAIT);
		if (bufs[b] == NULL) {
			for (uint8_t j = 0; j < b; j++) {
				net_buf_unref(bufs[j]);
			}
			return -ENOBUFS;
		}
		net_buf_reserve(bufs[b], BT_ISO_CHAN_SEND_RESERVE);
		net_buf_add_mem(bufs[b], sdus[b].p, sdus[b].len);
	}
	for (uint8_t b = 0; b < num_bis; b++) {
		int err = bt_bap_stream_send(&streams[b], bufs[b], 0);

		if (err != 0) {
			for (uint8_t j = b; j < num_bis; j++) {
				net_buf_unref(bufs[j]);
			}
			if (b == 0) {
				return err;
			}
			/* BIS 0 is already queued and will raise stream_sent: keep
			 * the engine's in-flight count aligned with BIS 0. */
			abisa_log('T', "ERR", "what=send_bis bis=%u err=%d", (unsigned int)b, err);
			return 0;
		}
	}
	return 0;
}

void audio_tx_set_signal(const struct abisa_signal *s)
{
	k_mutex_lock(&engine_lock, K_FOREVER);
	tx_signal = *s;
	k_mutex_unlock(&engine_lock);
}

void audio_tx_get_signal(struct abisa_signal *s)
{
	k_mutex_lock(&engine_lock, K_FOREVER);
	*s = tx_signal;
	k_mutex_unlock(&engine_lock);
}

static void tx_thread(void *p1, void *p2, void *p3)
{
	uint32_t handled = 0, since_sync = 0;
	int64_t deadline;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	k_sem_take(&start_sem, K_FOREVER);
	abisa_tx_start(&g_tx, tx_now_us());
	deadline = tx_now_us() + TX_SDU_US;
	for (;;) {
		if ((atomic_get(&started_mask) & ALL_BIS_MASK) != ALL_BIS_MASK) {
			/* Pause until all BIS streams are running again. */
			k_sem_take(&start_sem, K_FOREVER);
			deadline = tx_now_us() + TX_SDU_US;
			continue;
		}
		int64_t now = tx_now_us();
		int64_t wait = deadline - now;
		uint32_t done;
		bool any = false;

		if (wait > TX_SDU_US) {
			wait = TX_SDU_US; /* the 10ms idle clock */
		}
		/* Always block a little: this cooperative thread must never spin, or the
		 * BT threads that deliver the completions it waits for can't run. */
		(void)k_sem_take(&tx_sem, wait > 0 ? K_USEC(wait) : K_TICKS(1));
		now = tx_now_us();
		done = (uint32_t)atomic_get(&completions);
		while (handled != done) {
			handled++;
			since_sync++;
			any = true;
			abisa_tx_on_sent(&g_tx, now);
		}
		/* TX slip monitor: the BIG anchor of the last SDU sent, after the refill. */
		if (any && CONFIG_ABISA_TX_SYNC_EVERY > 0 && since_sync >= CONFIG_ABISA_TX_SYNC_EVERY) {
			struct bt_iso_tx_info info;

			since_sync = 0;
			if (bt_bap_stream_get_tx_sync(&streams[0], &info) == 0) {
				abisa_tx_tx_sync(&g_tx, now, info.ts);
			}
		}
		deadline = abisa_tx_tick(&g_tx, now);
	}
}

K_THREAD_DEFINE(tx_tid, TX_STACK_SIZE, tx_thread, NULL, NULL, NULL, CONFIG_ABISA_TX_THREAD_PRIO, 0,
		0);
