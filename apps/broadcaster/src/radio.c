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
 * abisa radio off|on: a broadcaster that stays silent, across resets too,
 * until told otherwise. The setting (abisa/radio/off) is read at boot; with it
 * set, the app never enables Bluetooth, so the network core stays in reset
 * and nothing transmits, while the shell and the debug port stay available.
 * Changing it reboots. This is the way to quiet the lab broadcaster: erasing
 * its firmware instead leaves the app core's debug port closed (AP-Protect),
 * and only a full recover, which also erases the saved resume limits, opens
 * it again.
 */
#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/reboot.h>

#include "abisa_common.h"
#include "tx.h"

static bool radio_off;

/* Settings loader callback for abisa/radio/off. */
static int radio_set(const char *key, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	uint8_t v = 0;

	if (strcmp(key, "off") != 0) {
		return -ENOENT;
	}
	if (len == sizeof(v) && read_cb(cb_arg, &v, sizeof(v)) == sizeof(v)) {
		radio_off = v != 0u;
	}
	return 0;
}

SETTINGS_STATIC_HANDLER_DEFINE(abisa_radio, "abisa/radio", NULL, radio_set, NULL, NULL);

/* Load persisted radio-off state at boot before bt_enable(). */
bool tx_radio_off_load(void)
{
	/* A store that can't be read leaves the radio on; resume.c deals with the store. */
	if (settings_subsys_init() == 0) {
		(void)settings_load_subtree("abisa/radio");
	}
	return radio_off;
}

/* Return whether the broadcaster booted with radio disabled. */
bool tx_radio_is_off(void)
{
	return radio_off;
}

/* Persist radio off/on in NVS and cold-reboot so the netcore state takes effect. */
int tx_radio_set(bool off)
{
	const uint8_t v = off ? 1u : 0u;
	int err = settings_save_one("abisa/radio/off", &v, sizeof(v));

	abisa_log('T', "INF", "kind=radio state=%s err=%d action=reboot", off ? "off" : "on", err);
	if (err != 0) {
		return err;
	}
	k_msleep(100); /* let the log out */
	sys_reboot(SYS_REBOOT_COLD);
	return 0;
}
