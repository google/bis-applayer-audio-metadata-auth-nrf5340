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
 * Timestamps and counters that keep climbing across restarts
 * (CONFIG_ABISA_TX_RESUME). Each save writes limits that nothing the
 * broadcaster sends before its next save will reach (abisa_tx_resume_limits()),
 * and after a restart it starts at them. It saves at boot, before the first
 * payload, then whenever abisa_tx_resume_due() says so, checked every 250ms:
 * with gaps of 10, 60 and 300 s (about 10, 70 and 370 s after boot), then
 * every CONFIG_ABISA_TX_RESUME_S, and sooner when faults move the counter
 * ahead of the clock. Short boots thus move timestamps and counters on by
 * little. With a fixed Broadcast ID, receivers that remember the ID read a
 * restart as a pause, never as a replay.
 *
 * Until a save has succeeded this boot, the broadcaster doesn't sign: it
 * keeps hashing off (the placeholder AD carries no timestamp or counter).
 * Only erasing the settings partition loses the limits; the next boot then
 * starts at CONFIG_ABISA_TX_TS_FIRST.
 */
#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/settings/settings.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/atomic.h>
#include <zephyr/sys/util.h>

#include "abisa/abisa_tx.h"
#include "abisa_common.h"
#include "tx.h"

/*
 * One payload covers N windows of 5 frames (payload version 1) or of 10
 * (version 2): the counter allowance takes the shorter of the two periods,
 * as "abisa proto" may switch the version at any time.
 */
#define PERIOD_US TX_PERIOD_MIN_US
/*
 * A version 2 timestamp may run 1 s ahead of the clock (it moves on when the
 * 8-bit counter wraps within a second), so it may reach the saved limit
 * itself. The next boot starts this far past the limit: every timestamp it
 * sends is then newer than any sent before.
 */
#define TS_AHEAD_S 2u

/*
 * The checks and saves run on their own preemptible queue below the PA
 * writer, which preempts them between flash operations. The app core stalls
 * while the flash writes (about 0.2ms a save); when NVS garbage-collects (a
 * page erase, every 200 or so saves) it stalls for about 90ms, which costs
 * at most 1 coalesced payload. Partial erase stays off (prj.conf): it made
 * the erase drag on for seconds.
 */
#define SAVE_STACK_SIZE 2048
#define SAVE_PRIO       10
/*
 * Well inside the margins of abisa_tx_resume_due() (a check and its save within
 * 5 s of the previous check, at most 32 payloads of fault drift in that time):
 * between 2 checks the clock adds 2 payloads at most, and the shell lets
 * counter-moving faults through at most every 500ms (11 payloads each).
 */
#define CHECK_MS        250
#define FORCED_MAX      1000u

static void check_fn(struct k_work *w);
static void forced_fn(struct k_work *w);

K_THREAD_STACK_DEFINE(save_stack, SAVE_STACK_SIZE);
static struct k_work_q save_q;
static K_WORK_DELAYABLE_DEFINE(check_work, check_fn);
static K_WORK_DEFINE(forced_work, forced_fn);
static atomic_t forced_left;
static atomic_t forced_busy; /* 1 from tx_resume_save_now() until forced_fn() returns */
static atomic_t started;

/* Guarded by res_lock (never held across settings_save_one() or abisa_tx_get_status();
 * strict lock order when calling into the engine is res_lock -> engine_lock). */
static K_MUTEX_DEFINE(res_lock);
static struct tx_resume_info rs;
static bool limit_passed;
static bool hash_user_off;
static bool forced_quiet;
static uint32_t last_us;

static int resume_set(const char *key, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	uint8_t rec[ABISA_TX_RESUME_REC_LEN] = {0};
	ssize_t n;

	if (strcmp(key, "resume") != 0) {
		return -ENOENT;
	}
	n = read_cb(cb_arg, rec, MIN(len, sizeof(rec)));
	if (n < 0 || abisa_tx_resume_decode(rec, (size_t)n, &rs.ts_limit, &rs.ctr_limit,
					   &rs.version, &rs.seq) != 0) {
		/* Not a record we can read: we start as if nothing was saved, and overwrite it. */
		abisa_log('T', "ERR", "what=resume_record len=%u read=%d", (unsigned int)len, (int)n);
		return 0;
	}
	rs.loaded = true;
	return 0;
}

SETTINGS_STATIC_HANDLER_DEFINE(abisa_tx_resume, "abisa/tx", NULL, resume_set, NULL, NULL);

static uint32_t ts_now(void)
{
	uint32_t base;

	k_mutex_lock(&res_lock, K_FOREVER);
	base = rs.ts_base;
	k_mutex_unlock(&res_lock);
	return (uint32_t)(tx_now_us() / 1000000) + base;
}

static int resume_save(uint32_t ts, uint16_t ctr, const char *why)
{
	uint32_t saves, old_ts_lim, seq, gap, ts_limit, us, fails = 0;
	uint16_t old_ctr_lim, ctr_limit;
	bool quiet;
	uint8_t rec[ABISA_TX_RESUME_REC_LEN];
	int64_t t0;
	int err;

	k_mutex_lock(&res_lock, K_FOREVER);
	saves = rs.saves;
	old_ts_lim = rs.ts_limit;
	old_ctr_lim = rs.ctr_limit;
	seq = rs.seq;
	quiet = forced_quiet;
	k_mutex_unlock(&res_lock);

	gap = abisa_tx_resume_gap(saves, CONFIG_ABISA_TX_RESUME_S);
	t0 = tx_now_us();
	abisa_tx_resume_limits(ts, ctr, gap, PERIOD_US, &ts_limit, &ctr_limit);
	abisa_tx_resume_keep_ahead(&ts_limit, &ctr_limit, old_ts_lim, old_ctr_lim);
	/* The sequence number makes every record differ, so the store writes each one. */
	abisa_tx_resume_encode(ts_limit, ctr_limit, seq + 1u, rec);
	err = settings_save_one("abisa/tx/resume", rec, sizeof(rec));
	us = (uint32_t)(tx_now_us() - t0);

	k_mutex_lock(&res_lock, K_FOREVER);
	rs.last_err = err;
	if (err != 0) {
		/* The limits in flash stand; the next check tries again. */
		rs.failures++;
		fails = rs.failures;
		k_mutex_unlock(&res_lock);
		if (fails == 1u || fails % 60u == 0u) {
			abisa_log('T', "ERR", "what=resume_save why=%s err=%d fails=%u", why, err,
				 fails);
		}
		return err;
	}
	rs.ts_limit = ts_limit;
	rs.ctr_limit = ctr_limit;
	rs.seq++;
	seq = rs.seq;
	rs.saves++;
	limit_passed = false;
	last_us = us;
	k_mutex_unlock(&res_lock);

	/* A forced burst logs only its slow saves (and a summary), so as not to flood the log. */
	if (!quiet || us > 5000u) {
		abisa_log('T', "INF",
			 "kind=resume_save why=%s ts=%u ctr=%u ts_lim=%u ctr_lim=%u gap=%u seq=%u "
			 "us=%u",
			 why, ts, (unsigned int)ctr, ts_limit, (unsigned int)ctr_limit, gap, seq,
			 us);
	}
	return 0;
}

/* After the first good save of a boot whose boot save failed: now we can sign. */
static void release_hash(void)
{
	bool released = false;

	k_mutex_lock(&res_lock, K_FOREVER);
	if (!rs.hash_held) {
		k_mutex_unlock(&res_lock);
		return;
	}
	rs.hash_held = false;
	if (!hash_user_off && pa_writer_can_sign()) {
		abisa_tx_set_hash(&g_tx, tx_now_us(), true);
		abisa_led_set(2, false);
		released = true;
	}
	k_mutex_unlock(&res_lock);
	if (released) {
		abisa_log('T', "INF", "kind=resume_hash_on");
	}
}

static void check_fn(struct k_work *w)
{
	struct abisa_tx_status st;
	uint32_t ts = ts_now();
	uint32_t ts_lim;
	uint16_t ctr_lim;
	bool hash_held, log_limit = false;
	int due;

	ARG_UNUSED(w);
	abisa_tx_get_status(&g_tx, &st);
	k_mutex_lock(&res_lock, K_FOREVER);
	ts_lim = rs.ts_limit;
	ctr_lim = rs.ctr_limit;
	hash_held = rs.hash_held;
	if (!limit_passed && !hash_held &&
	    ((int32_t)(ts_lim - ts) <= 0 ||
	     (int16_t)(uint16_t)(ctr_lim - st.building_counter) <= 0)) {
		/* Only if saves keep failing: a restart could now repeat what was sent. */
		limit_passed = true;
		log_limit = true;
	}
	k_mutex_unlock(&res_lock);
	if (log_limit) {
		abisa_log('T', "ERR", "what=resume_limit ts=%u ctr=%u ts_lim=%u ctr_lim=%u", ts,
			 (unsigned int)st.building_counter, ts_lim, (unsigned int)ctr_lim);
	}
	due = abisa_tx_resume_due(ts, st.building_counter, ts_lim, ctr_lim, PERIOD_US);
	if (hash_held || due != 0) {
		bool drift = due == ABISA_TX_RESUME_DUE_CTR;

		if (resume_save(ts, st.building_counter,
				hash_held ? "retry" : drift ? "drift" : "time") == 0) {
			if (drift) {
				k_mutex_lock(&res_lock, K_FOREVER);
				rs.drift_saves++;
				k_mutex_unlock(&res_lock);
			}
			release_hash();
		}
	}
	k_work_schedule_for_queue(&save_q, &check_work, K_MSEC(CHECK_MS));
}

static void forced_fn(struct k_work *w)
{
	struct abisa_tx_status st;
	uint32_t done = 0, slowest = 0, seq, fails;
	int64_t t0 = tx_now_us();

	ARG_UNUSED(w);
	k_mutex_lock(&res_lock, K_FOREVER);
	forced_quiet = true;
	k_mutex_unlock(&res_lock);
	while (atomic_get(&forced_left) > 0) {
		atomic_dec(&forced_left);
		abisa_tx_get_status(&g_tx, &st);
		if (resume_save(ts_now(), st.building_counter, "cmd") == 0) {
			release_hash();
		}
		done++;
		k_mutex_lock(&res_lock, K_FOREVER);
		slowest = MAX(slowest, last_us);
		k_mutex_unlock(&res_lock);
		/* Let every other thread run between saves, the logger and the shell included. */
		k_msleep(1);
	}
	k_mutex_lock(&res_lock, K_FOREVER);
	forced_quiet = false;
	seq = rs.seq;
	fails = rs.failures;
	k_mutex_unlock(&res_lock);
	abisa_log('T', "INF", "kind=resume_burst saves=%u ms=%u slowest_us=%u seq=%u fails=%u", done,
		 (uint32_t)((tx_now_us() - t0) / 1000), slowest, seq, fails);
	atomic_set(&forced_busy, 0);
}

/* Erase the settings partition, for a store that can't be mounted. */
static int erase_settings(void)
{
	const struct flash_area *fa;
	int err = flash_area_open(FIXED_PARTITION_ID(storage_partition), &fa);

	if (err == 0) {
		err = flash_area_erase(fa, 0, fa->fa_size);
		flash_area_close(fa);
	}
	return err;
}

bool tx_resume_load(uint32_t *ts_base, uint16_t *first_counter)
{
	int err = settings_subsys_init();
	int save = -EIO;

	BUILD_ASSERT(CONFIG_ABISA_TX_RESUME_S >= 10, "save interval");
	if (err != 0) {
		/* Nothing to resume from in a store we can't read; without one, every boot would
		 * start again at CONFIG_ABISA_TX_TS_FIRST. */
		int erase = erase_settings();

		abisa_log('T', "ERR", "what=resume_init err=%d erase=%d", err, erase);
		if (erase == 0) {
			err = settings_subsys_init();
		}
	}
	if (err == 0) {
		err = settings_load_subtree("abisa/tx");
	}
	rs.load_err = err;
	if (!rs.loaded) {
		rs.ts_limit = CONFIG_ABISA_TX_TS_FIRST;
		rs.ctr_limit = 0u;
		rs.version = 0u;
	}
	rs.ts_base = rs.ts_limit + TS_AHEAD_S;
	rs.first_ctr = rs.ctr_limit;
	*ts_base = rs.ts_base;
	*first_counter = rs.first_ctr;
	if (CONFIG_ABISA_TX_RESUME_S > abisa_tx_resume_max_gap_s(PERIOD_US)) {
		abisa_log('T', "INF", "kind=resume_gap_cut max_s=%u",
			 abisa_tx_resume_max_gap_s(PERIOD_US));
	}
	abisa_log('T', "INF", "kind=resume saved=%d v=%u seq=%u ts_base=%u ctr=%u err=%d",
		 rs.loaded ? 1 : 0, (unsigned int)rs.version, rs.seq, rs.ts_base,
		 (unsigned int)rs.first_ctr, err);
	/* Before the first payload, so that the limits cover all of this boot. */
	for (int i = 0; i < 3 && save != 0; i++) {
		if (i > 0) {
			k_msleep(20);
		}
		save = resume_save(ts_now(), rs.first_ctr, "boot");
	}
	rs.hash_held = save != 0;
	if (rs.hash_held) {
		abisa_log('T', "ERR", "what=resume_boot_save err=%d action=hash_off", save);
	}
	return save == 0;
}

void tx_resume_start(void)
{
	k_work_queue_start(&save_q, save_stack, K_THREAD_STACK_SIZEOF(save_stack), SAVE_PRIO,
			   &(struct k_work_queue_config){.name = "abisa_save"});
	atomic_set(&started, 1);
	k_work_schedule_for_queue(&save_q, &check_work, K_MSEC(CHECK_MS));
}

int tx_resume_save_now(uint32_t n)
{
	int err;

	if (n == 0u || n > FORCED_MAX) {
		return -EINVAL;
	}
	if (!atomic_get(&started)) {
		return -EAGAIN;
	}
	if (!atomic_cas(&forced_busy, 0, 1)) {
		return -EBUSY;
	}
	atomic_set(&forced_left, (atomic_val_t)n);
	err = k_work_submit_to_queue(&save_q, &forced_work);
	if (err < 0) {
		atomic_set(&forced_left, 0);
		atomic_set(&forced_busy, 0);
		return err;
	}
	return 0;
}

bool tx_resume_holding_hash(void)
{
	bool held;

	k_mutex_lock(&res_lock, K_FOREVER);
	held = rs.hash_held;
	k_mutex_unlock(&res_lock);
	return held;
}

int tx_resume_set_hash(bool on)
{
	k_mutex_lock(&res_lock, K_FOREVER);
	if (on && rs.hash_held) {
		k_mutex_unlock(&res_lock);
		return -EPERM;
	}
	hash_user_off = !on;
	abisa_tx_set_hash(&g_tx, tx_now_us(), on);
	abisa_led_set(2, !on);
	k_mutex_unlock(&res_lock);
	return 0;
}

void tx_resume_status(struct tx_resume_info *info)
{
	k_mutex_lock(&res_lock, K_FOREVER);
	*info = rs;
	k_mutex_unlock(&res_lock);
}
