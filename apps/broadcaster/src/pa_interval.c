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
 * abisa pa [<ms> | default]: the periodic advertising interval, changed at
 * runtime. A new interval is kept in settings (abisa/pa/interval, in 1.25ms
 * units) for later boots, then goes live (main.c): periodic advertising stops,
 * takes the interval and starts again, since the controller refuses the change
 * while it runs. The BIG keeps running; receivers lose PA sync and find the new
 * train through the extended advertising. Without a saved interval the build's
 * CONFIG_ABISA_TX_PA_INTERVAL_MS (100ms) applies, and "default" goes back to it.
 */
#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/settings/settings.h>

#include "abisa_common.h"
#include "tx.h"

#define KEY "abisa/pa/interval"

/* Guards saved_units and serializes tx_pa_change() (lock order: pa_cfg_lock -> pa_writer_lock). */
static K_MUTEX_DEFINE(pa_cfg_lock);
static uint16_t saved_units; /* 0: nothing saved */

/* Bounds-check a PA interval in 1.25ms units against the supported range. */
static bool valid(uint16_t units)
{
	return units >= abisa_tx_pa_units(ABISA_TX_PA_MIN_MS) &&
	       units <= abisa_tx_pa_units(ABISA_TX_PA_MAX_MS);
}

/* Settings loader callback for abisa/pa/interval. */
static int pa_set(const char *key, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	uint16_t v = 0;

	if (strcmp(key, "interval") != 0) {
		return -ENOENT;
	}
	if (len == sizeof(v) && read_cb(cb_arg, &v, sizeof(v)) == sizeof(v) && valid(v)) {
		k_mutex_lock(&pa_cfg_lock, K_FOREVER);
		saved_units = v;
		k_mutex_unlock(&pa_cfg_lock);
	}
	return 0;
}

SETTINGS_STATIC_HANDLER_DEFINE(abisa_pa, "abisa/pa", NULL, pa_set, NULL, NULL);

/* Build-time default PA interval converted to 1.25ms units. */
uint16_t tx_pa_default_units(void)
{
	return abisa_tx_pa_units(CONFIG_ABISA_TX_PA_INTERVAL_MS);
}

/* Load persisted PA interval from NVS at boot, falling back to build default. */
uint16_t tx_pa_load(void)
{
	uint16_t units;
	bool saved;
	char ms[16];

	/* A store that can't be read leaves the build's interval; resume.c deals with the store. */
	if (settings_subsys_init() == 0) {
		(void)settings_load_subtree("abisa/pa");
	}
	k_mutex_lock(&pa_cfg_lock, K_FOREVER);
	saved = saved_units != 0u;
	units = saved ? saved_units : tx_pa_default_units();
	k_mutex_unlock(&pa_cfg_lock);
	abisa_tx_pa_format(units, ms, sizeof(ms));
	abisa_log('T', "INF", "kind=pa_interval us=%u ms=%s src=%s",
		 (unsigned int)units * ABISA_TX_PA_UNIT_US, ms, saved ? "saved" : "build");
	return units;
}

/* Return whether a PA interval is saved in NVS (if not, the build default applies). */
bool tx_pa_saved(void)
{
	bool saved;

	k_mutex_lock(&pa_cfg_lock, K_FOREVER);
	saved = saved_units != 0u;
	k_mutex_unlock(&pa_cfg_lock);
	return saved;
}

/* Persist (or delete) a PA interval and apply it live to the advertising set. */
int tx_pa_change(uint16_t units, bool to_default, int *live_err)
{
	char ms[16];
	int err, live;

	*live_err = -EINVAL;
	if (!valid(units)) {
		return -EINVAL;
	}
	/* Serialize dual-shell updates so NVS and the live controller interval stay in sync. */
	k_mutex_lock(&pa_cfg_lock, K_FOREVER);
	/* Saved first: if the live change is refused, it still applies after a reboot. */
	if (to_default) {
		err = settings_delete(KEY);
	} else {
		err = settings_save_one(KEY, &units, sizeof(units));
	}
	if (err == 0) {
		saved_units = to_default ? 0u : units;
	}
	live = tx_adv_set_pa_interval(units);
	k_mutex_unlock(&pa_cfg_lock);
	abisa_tx_pa_format(units, ms, sizeof(ms));
	abisa_log('T', "INF", "kind=pa_interval us=%u ms=%s src=%s live=%d save=%d",
		 (unsigned int)units * ABISA_TX_PA_UNIT_US, ms, to_default ? "default" : "cmd", live,
		 err);
	*live_err = live;
	return err;
}
