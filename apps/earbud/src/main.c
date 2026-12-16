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
 * abisa earbud: an LE Audio Broadcast Sink with a BASS server, which a
 * Broadcast Assistant (the abisa assistant's earbud gate) drives: it bonds
 * with the assistant, follows its receive state into a broadcast, and joins
 * or leaves the BIG as the assistant asks. See README.md.
 */
#include <stdarg.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/settings/settings.h>
#include <dk_buttons_and_leds.h>

#include "earbud.h"

/* Log one line prefixed with 64-bit uptime in ms, side character, and tag. */
void eb_logc(char side, const char *tag, const char *fmt, ...)
{
	char line[200];
	int n = snprintk(line, sizeof(line), "%llu %c %s ", (unsigned long long)k_uptime_get(),
			 side, tag);
	va_list ap;

	if (n < 0 || n >= (int)sizeof(line)) {
		return;
	}
	va_start(ap, fmt);
	vsnprintk(line + n, sizeof(line) - (size_t)n, fmt, ap);
	va_end(ap);
	printk("%s\n", line);
}

static const uint8_t led_ids[4] = {DK_LED1, DK_LED2, DK_LED3, DK_LED4};
static struct k_work_delayable led_off_work[4];
static atomic_t led_lit; /* bit i: LED i+1 lit */

/* Update the mirrored LED bitmask read by status queries. */
static void led_mark(int led, bool on)
{
	if (on) {
		atomic_or(&led_lit, BIT(led));
	} else {
		atomic_and(&led_lit, ~BIT(led));
	}
}

/* Delayed work callback turning off a pulsed LED. */
static void led_off(struct k_work *w)
{
	struct k_work_delayable *d = k_work_delayable_from_work(w);
	int led = (int)(d - led_off_work);

	dk_set_led(led_ids[led], 0);
	led_mark(led, false);
}

/* Initialize DK LEDs and their pulse-off work items. */
int eb_led_init(void)
{
	for (int i = 0; i < 4; i++) {
		k_work_init_delayable(&led_off_work[i], led_off);
	}
	return dk_leds_init();
}

/* Drive a DK LED steadily on or off, canceling any pending pulse. */
void eb_led_set(int led, bool on)
{
	if (led >= 0 && led < 4) {
		(void)k_work_cancel_delayable(&led_off_work[led]);
		dk_set_led(led_ids[led], on ? 1 : 0);
		led_mark(led, on);
	}
}

/* Light a DK LED for ms milliseconds, extending any pulse already running. */
void eb_led_pulse(int led, int ms)
{
	if (led >= 0 && led < 4) {
		dk_set_led(led_ids[led], 1);
		led_mark(led, true);
		k_work_reschedule(&led_off_work[led], K_MSEC(ms));
	}
}

/* Return the current 4-bit LED state mask for shell diagnostics. */
uint32_t eb_led_lit(void)
{
	return (uint32_t)atomic_get(&led_lit);
}

/* Boot sequence: init LEDs/audio, enable BT, restore NVS bonds, start BASS server. */
int main(void)
{
	bt_addr_le_t addrs[1];
	size_t n = ARRAY_SIZE(addrs);
	char a[BT_ADDR_LE_STR_LEN] = "?";
	int err;

	(void)eb_led_init();
	eb_logc('#', "BOOT", "app=earbud build=%s %s name=\"%s\" location=%x max_bis=%d", __DATE__,
		__TIME__, CONFIG_BT_DEVICE_NAME, CONFIG_ABISA_EB_LOCATION, CONFIG_ABISA_EB_MAX_BIS);
	eb_audio_init();
	err = bt_enable(NULL);
	if (err != 0) {
		eb_log("ERR", "what=bt_enable err=%d", err);
		return 0;
	}
	if (IS_ENABLED(CONFIG_SETTINGS)) {
		settings_load();
	}
	bt_id_get(addrs, &n);
	if (n > 0) {
		bt_addr_le_to_str(&addrs[0], a, sizeof(a));
	}
	eb_logc('#', "BOOT", "addr=%s", a);
	err = eb_bud_init();
	if (err != 0) {
		eb_log("ERR", "what=bud_init err=%d", err);
	}
	return 0;
}
