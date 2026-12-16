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
 * ABISA assistant: verifies an ABISA broadcast and gates BASS-capable earbuds
 * with the ABISA deauthenticate model. See docs/verifier.md.
 */
#include <zephyr/kernel.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/settings/settings.h>

#include "abisa_common.h"
#include "asst.h"

int main(void)
{
	int err;

	abisa_led_init();
	abisa_common_banner("assistant");
	/* Start the verifier thread: it runs the crypto self-tests before handling any event. */
	asst_pipe_start();

	err = bt_enable(NULL);
	if (err != 0) {
		abisa_log('A', "SYNC", "bt_enable=error err=%d", err);
		return 0;
	}
	/* Restore persisted target filters and bonded earbud keys from NVS. */
	if (IS_ENABLED(CONFIG_SETTINGS)) {
		settings_load();
	}
	asst_sync_init();
	err = asst_gate_init();
	if (err != 0) {
		abisa_log('A', "GATE", "act=init err=%d", err);
	}
	if (IS_ENABLED(CONFIG_ABISA_ASST_USB_AUDIO)) {
		err = asst_audio_init();
		if (err != 0) {
			abisa_log('A', "AUD", "act=init err=%d", err);
		}
	}
	/*
	 * Start bonded earbud reconnection before broadcast scanning. When a
	 * connection initiation is pending, gate.c starts the broadcast scan once
	 * that initiation completes or times out.
	 */
	if (IS_ENABLED(CONFIG_ABISA_ASST_GATE)) {
		asst_gate_buds_connect(); /* bonded buds, if any */
	}
	if (!asst_gate_creating()) {
		asst_sync_start();
	}
	return 0;
}
