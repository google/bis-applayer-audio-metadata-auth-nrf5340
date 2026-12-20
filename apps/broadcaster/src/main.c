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
 * abisa broadcaster: an LE Audio broadcast source (BAP, one subgroup, LC3
 * 16_2_1) whose periodic advertising carries ABISA payloads signed over its
 * own LC3 frames, with fault injection for testing receivers. Bluetooth
 * setup follows Zephyr's bap_broadcast_source sample; the network core runs
 * the SoftDevice Controller (NCS ipc_radio).
 */
#include <errno.h>
#include <string.h>

#include <zephyr/bluetooth/audio/audio.h>
#include <zephyr/bluetooth/audio/bap.h>
#include <zephyr/bluetooth/audio/bap_lc3_preset.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/gap.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <zephyr/sys/printk.h>

#include "abisa_common.h"
#include "tx.h"

#define EXT_ADV_INTERVAL 0x0080 /* 80ms, in 0.625ms units */

#if CONFIG_ABISA_TX_BROADCAST_ID != 0 && !defined(CONFIG_ABISA_TX_RESUME)
/* After a restart, receivers that remember the ID would take the payloads for replays. */
#warning "Fixed Broadcast ID without CONFIG_ABISA_TX_RESUME"
#endif

struct abisa_tx g_tx;

static struct bt_bap_lc3_preset preset = BT_BAP_LC3_BROADCAST_PRESET_16_2_1(
	BT_AUDIO_LOCATION_MONO_AUDIO, BT_AUDIO_CONTEXT_TYPE_UNSPECIFIED);
static struct bt_bap_broadcast_source *source;
static struct bt_le_ext_adv *adv;
static uint32_t broadcast_id;

/* The PA interval (1.25ms units) and whether periodic advertising was started; adv, these, the
 * PA parameter/enable calls, and PA data writes are serialized by pa_writer_lock(). */
static uint16_t pa_units;
static bool pa_wanted;

int64_t tx_now_us(void)
{
	return (int64_t)k_ticks_to_us_floor64(k_uptime_ticks());
}

const char *tx_broadcast_name(void)
{
	return CONFIG_ABISA_TX_BROADCAST_NAME;
}

uint32_t tx_broadcast_id(void)
{
	return broadcast_id;
}

uint16_t tx_pa_units(void)
{
	uint16_t units;

	pa_writer_lock();
	units = pa_units;
	pa_writer_unlock();
	return units;
}

int tx_adv_hci_handle(uint8_t *handle)
{
	int err;

	pa_writer_lock();
	err = adv != NULL ? bt_hci_get_adv_handle(adv, handle) : -EAGAIN;
	pa_writer_unlock();
	return err;
}

/*
 * A new PA interval, live: the controller only takes new periodic advertising parameters while
 * periodic advertising is off, so stop it, set them and start it again (with the old interval if
 * the new one was refused). The BIG keeps running. Before the advertising set exists (radio off,
 * or during setup) the interval is only noted for the setup: -EAGAIN.
 */
int tx_adv_set_pa_interval(uint16_t units)
{
	int err = 0, err_start = 0;

	pa_writer_lock();
	if (adv == NULL) {
		pa_units = units;
		pa_writer_unlock();
		return -EAGAIN;
	}
	if (pa_wanted) {
		err = bt_le_per_adv_stop(adv);
		if (err != 0 && err != -EALREADY) {
			pa_writer_unlock();
			abisa_log('T', "ERR", "what=pa_stop err=%d", err);
			return err;
		}
	}
	err = bt_le_per_adv_set_param(adv,
				      BT_LE_PER_ADV_PARAM(units, units, BT_LE_PER_ADV_OPT_NONE));
	if (err == 0) {
		pa_units = units;
	}
	if (pa_wanted) {
		err_start = bt_le_per_adv_start(adv);
		if (err_start == -EALREADY) {
			err_start = 0;
		}
	}
	pa_writer_unlock();
	if (err != 0) {
		abisa_log('T', "ERR", "what=pa_param err=%d units=%u", err, (unsigned int)units);
	}
	if (err_start != 0) {
		abisa_log('T', "ERR", "what=pa_restart err=%d", err_start);
	}
	return err != 0 ? err : err_start;
}

/* Engine port: one log line, prefixed with the engine's uptime in ms. */
static void port_log(void *user, int64_t now_us, const char *line)
{
	uint64_t ms = now_us > 0 ? (uint64_t)now_us / 1000ULL : 0ULL;

	ARG_UNUSED(user);
	printk("%llu %s\n", (unsigned long long)ms, line);
}

#if defined(CONFIG_THREAD_RUNTIME_STATS)
/* Engine port: CPU load since the last call (the STAT line, every 10 s), in percent. */
static int port_cpu_percent(void *user)
{
	static uint64_t last_all, last_busy;
	k_thread_runtime_stats_t st;
	uint64_t all, busy;

	ARG_UNUSED(user);
	if (k_thread_runtime_stats_all_get(&st) != 0) {
		return -1;
	}
	all = st.execution_cycles - last_all;
	busy = st.total_cycles - last_busy;
	last_all = st.execution_cycles;
	last_busy = st.total_cycles;
	return all != 0 ? (int)(busy * 100u / all) : -1;
}
#endif

static const struct abisa_tx_port port = {
	.encode = audio_tx_encode,
	.send = audio_tx_send,
	.write_pa = pa_writer_write,
	.log = port_log,
	.wake_writer = pa_writer_wake,
	.lock = audio_tx_lock,
	.unlock = audio_tx_unlock,
#if defined(CONFIG_THREAD_RUNTIME_STATS)
	.cpu_percent = port_cpu_percent,
#endif
};

static int create_source(void)
{
	struct bt_bap_broadcast_source_stream_param stream_params[TX_NUM_BIS];
	struct bt_bap_broadcast_source_subgroup_param subgroup = {
		.params_count = TX_NUM_BIS,
		.params = stream_params,
		.codec_cfg = &preset.codec_cfg,
	};
	struct bt_bap_broadcast_source_param param = {
		.params_count = 1,
		.params = &subgroup,
		.qos = &preset.qos,
		.packing = BT_ISO_PACKING_SEQUENTIAL,
		.encryption = false,
	};

	for (int b = 0; b < TX_NUM_BIS; b++) {
		stream_params[b].stream = audio_tx_stream((uint8_t)b);
		stream_params[b].data = NULL;
		stream_params[b].data_len = 0;
	}
	return bt_bap_broadcast_source_create(&param, &source);
}

static int setup_advertising(void)
{
	NET_BUF_SIMPLE_DEFINE(announcement, BT_UUID_SIZE_16 + BT_AUDIO_BROADCAST_ID_SIZE);
	NET_BUF_SIMPLE_DEFINE(base, 128);
	struct bt_data ext_ad[3];
	int err;

	pa_writer_lock();
	err = bt_le_ext_adv_create(BT_LE_ADV_PARAM(BT_LE_ADV_OPT_EXT_ADV, EXT_ADV_INTERVAL,
						   EXT_ADV_INTERVAL, NULL),
				   NULL, &adv);
	if (err != 0) {
		pa_writer_unlock();
		abisa_log('T', "ERR", "what=ext_adv_create err=%d", err);
		return err;
	}
	err = bt_le_per_adv_set_param(adv, BT_LE_PER_ADV_PARAM(pa_units, pa_units,
								 BT_LE_PER_ADV_OPT_NONE));
	pa_writer_unlock();
	if (err != 0) {
		abisa_log('T', "ERR", "what=per_adv_param err=%d", err);
		goto err_unwind;
	}
	tx_power_adv_ready(); /* extended and periodic advertising */
	err = create_source();
	if (err != 0) {
		abisa_log('T', "ERR", "what=source_create err=%d", err);
		goto err_unwind;
	}
	err = bt_bap_broadcast_source_get_id(source, &broadcast_id);
	if (err != 0) {
		abisa_log('T', "ERR", "what=broadcast_id err=%d", err);
		goto err_unwind;
	}
	if (CONFIG_ABISA_TX_BROADCAST_ID != 0) {
		/* Ours to choose: the announcement and the payloads both carry it. */
		broadcast_id = CONFIG_ABISA_TX_BROADCAST_ID;
	}
	abisa_log('T', "INF", "kind=broadcast_id bid=%06x name=\"%s\" fixed=%d",
		 (unsigned int)broadcast_id, CONFIG_ABISA_TX_BROADCAST_NAME,
		 CONFIG_ABISA_TX_BROADCAST_ID != 0 ? 1 : 0);

	/* Extended advertising: Broadcast Audio Announcement and Broadcast Name. */
	net_buf_simple_add_le16(&announcement, BT_UUID_BROADCAST_AUDIO_VAL);
	net_buf_simple_add_le24(&announcement, broadcast_id);
	ext_ad[0] = (struct bt_data){
		.type = BT_DATA_SVC_DATA16,
		.data_len = (uint8_t)announcement.len,
		.data = announcement.data,
	};
	ext_ad[1] = (struct bt_data)BT_DATA(BT_DATA_BROADCAST_NAME, CONFIG_ABISA_TX_BROADCAST_NAME,
					    sizeof(CONFIG_ABISA_TX_BROADCAST_NAME) - 1);
	ext_ad[2] = (struct bt_data)BT_DATA(BT_DATA_NAME_COMPLETE, CONFIG_BT_DEVICE_NAME,
					    sizeof(CONFIG_BT_DEVICE_NAME) - 1);
	err = bt_le_ext_adv_set_data(adv, ext_ad, ARRAY_SIZE(ext_ad), NULL, 0);
	if (err != 0) {
		abisa_log('T', "ERR", "what=ext_adv_data err=%d", err);
		goto err_unwind;
	}

	/* Periodic advertising: the BASE, then the ABISA AD once payloads start. */
	err = bt_bap_broadcast_source_get_base(source, &base);
	if (err != 0) {
		abisa_log('T', "ERR", "what=base err=%d", err);
		goto err_unwind;
	}
	/* base.len + 2 is the full BASE AD (length + Service Data - 16-bit UUID (0x16) + data).
	 * TX_AD_MAX is the larger ABISA AD of the 2 payload versions, its length octet included
	 * (98 octets for the default B=1 with N=2 in version 2 or N=4 in version 1; 136 octets
	 * total in normal operation). The trailing + 1 accounts for the "abisa fault malformed
	 * len+1" (ABISA_TX_MAL_LEN_PLUS) fault injector in abisa_tx.c, which appends 1 extra 0x00
	 * octet to trip the assistant's AD-length check (137 octets max). Fail fast if the
	 * combined AdvData exceeds the 218-octet unchained AUX_SYNC_IND budget.
	 */
	size_t pa_max = base.len + 2u + TX_AD_MAX + 1u;
	if (pa_max > 218u) {
		abisa_log('T', "ERR", "what=pa_size pa_max=%u limit=218", (unsigned int)pa_max);
		err = -EMSGSIZE;
		goto err_unwind;
	}
	err = pa_writer_set_base(adv, base.data, base.len);
	if (err != 0) {
		abisa_log('T', "ERR", "what=pa_base err=%d", err);
		goto err_unwind;
	}
	abisa_log('T', "INF", "kind=base len=%u pa_max=%u", (unsigned int)(base.len + 2),
		 (unsigned int)pa_max);
	return 0;

err_unwind:
	if (source != NULL) {
		(void)bt_bap_broadcast_source_delete(source);
		source = NULL;
	}
	pa_writer_lock();
	pa_wanted = false;
	if (adv != NULL) {
		(void)bt_le_ext_adv_delete(adv);
		adv = NULL;
	}
	pa_writer_unlock();
	return err;
}

static int start_engine(bool can_sign)
{
	uint32_t ts_base = 0;
	uint16_t first_counter = 0;
	bool resumed = true;

	BUILD_ASSERT(TX_NUM_BIS * TX_V1_N <= ABISA_V1_MAX_HASHES,
		     "B x N version 1 hashes don't fit in one payload");
	BUILD_ASSERT(TX_NUM_BIS * TX_V2_N <= ABISA_V2_MAX_HASHES,
		     "B x N version 2 hashes don't fit in one payload");
	BUILD_ASSERT(TX_V2_N <= ABISA_V2_BUILD_WINDOWS &&
			     TX_V2_N * ABISA_V2_FRAMES_PER_WINDOW * TX_SDU_LEN <=
				     ABISA_V2_BUILD_OCTETS,
		     "the builder can't buffer that many version 2 windows");
	/* 36 + 2 x B octets: the BASE AD (base.len + 2) that create_source() yields for B BISes;
	 * setup_advertising() checks the real size at run time. */
	BUILD_ASSERT(36u + 2u * TX_NUM_BIS + TX_AD_MAX + 1u <= 218u,
		     "BASE + ABISA AD (+1 malformed test) exceeds 218-octet unchained AUX_SYNC_IND");
	if (IS_ENABLED(CONFIG_ABISA_TX_RESUME)) {
		/* Without a saved limit for this boot, don't sign: hashing stays off until a save
		 * succeeds (resume.c). */
		resumed = tx_resume_load(&ts_base, &first_counter);
	}

	struct abisa_tx_cfg cfg = {
		.port = &port,
		.user = NULL,
		.crypto = pa_writer_crypto(),
		.broadcast_id = broadcast_id,
		.num_bis = TX_NUM_BIS,
		.proto = CONFIG_ABISA_TX_PROTO,
		.hashes_per_bis = TX_V1_N,
		.v2_windows_per_bis = TX_V2_N,
		.sdu_len = TX_SDU_LEN,
		.sdu_interval_us = TX_SDU_US,
		.queue_depth = CONFIG_ABISA_TX_QUEUE_DEPTH,
		.sent_lag = CONFIG_ABISA_TX_SENT_LAG,
		.ctlr_depth = CONFIG_ABISA_TX_CTLR_DEPTH,
		.slip_phase_us = CONFIG_ABISA_TX_SLIP_PHASE_US,
		.spacing_ms = CONFIG_ABISA_TX_SPACING_MS,
		.first_counter = first_counter,
		.ts_base = ts_base,
		.hash_on = can_sign && resumed,
		.lag_on = true,
	};
	int err = abisa_tx_init(&g_tx, &cfg);

	if (err != 0) {
		abisa_log('T', "ERR", "what=engine_init err=%d", err);
		return -EINVAL;
	}
	abisa_tx_set_log_frames(&g_tx, IS_ENABLED(CONFIG_ABISA_TX_LOG_FRAMES));
	abisa_led_set(2, !(can_sign && resumed)); /* LED3: hash off */
	if (IS_ENABLED(CONFIG_ABISA_TX_RESUME)) {
		tx_resume_start();
	}
	pa_writer_run();
	return 0;
}

int main(void)
{
	bool can_sign;
	int err;

	abisa_led_init();
	abisa_common_banner("broadcaster");

	err = pa_writer_start();
	can_sign = pa_writer_can_sign();
	if (!can_sign) {
		abisa_log('T', "ERR", "what=crypto err=%d action=not_signing", err);
	}
	err = audio_tx_init();
	if (err != 0) {
		abisa_log('T', "ERR", "what=lc3_init err=%d", err);
		return 0;
	}
	uint16_t loaded_pa = tx_pa_load();

	pa_writer_lock();
	pa_units = loaded_pa;
	pa_writer_unlock();
	tx_power_load();
	if (tx_radio_off_load()) {
		/* abisa radio off: no Bluetooth at all, so the network core stays in reset. The
		 * shell stays up for abisa radio on. */
		abisa_log('T', "INF", "kind=radio state=off");
		return 0;
	}
	err = bt_enable(NULL);
	if (err != 0) {
		abisa_log('T', "ERR", "what=bt_enable err=%d", err);
		return 0;
	}
	if (setup_advertising() != 0 || start_engine(can_sign) != 0) {
		return 0;
	}
	err = bt_le_ext_adv_start(adv, BT_LE_EXT_ADV_START_DEFAULT);
	if (err == 0) {
		/* With the BIG created under the same lock, an abisa pa can't stop the train midway. */
		pa_writer_lock();
		err = bt_le_per_adv_start(adv);
		pa_wanted = err == 0;
		if (err == 0) {
			err = bt_bap_broadcast_source_start(source, adv);
		}
		pa_writer_unlock();
	}
	if (err != 0) {
		abisa_log('T', "ERR", "what=start err=%d", err);
		return 0;
	}

	/* LEDs: LED1 streaming, LED4 a fault armed or active. LED2 (PA writes)
	 * and LED3 (hash off) are driven where those happen. */
	for (bool big_power = false;;) {
		struct abisa_tx_status st;

		abisa_tx_get_status(&g_tx, &st);
		if (st.started && !big_power) {
			tx_power_big_ready(); /* the BIG is up and sending */
			big_power = true;
		}
		abisa_led_set(0, st.started && !st.suspended);
		abisa_led_set(3, st.txf != ABISA_TXF_NONE || st.paf != ABISA_TXF_NONE ||
					st.suspended);
		k_sleep(K_MSEC(200));
	}
	return 0;
}
