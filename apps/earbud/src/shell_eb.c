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
 * The earbud's "abisa" shell commands.
 */
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/shell/shell.h>

#include "earbud.h"

/* Strict base-10 unsigned parser rejecting signs, whitespace, or overflow. */
static bool parse_u32(const char *s, uint32_t max_val, uint32_t *out)
{
	char *end = NULL;
	unsigned long v;

	if (s == NULL || !isdigit((unsigned char)*s)) {
		return false;
	}
	errno = 0;
	v = strtoul(s, &end, 10);
	if (errno != 0 || end == s || *end != '\0' || v > max_val) {
		return false;
	}
	*out = (uint32_t)v;
	return true;
}

/* Print callback adapter passed to subsystem status formatters. */
static void sh_print(void *ctx, const char *fmt, ...)
{
	const struct shell *sh = ctx;
	char line[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintk(line, sizeof(line), fmt, ap);
	va_end(ap);
	shell_print(sh, "%s", line);
}

/* Print earbud identity, BASS receive states, BIG sync, and audio decoder status. */
static int cmd_status(const struct shell *sh, size_t argc, char **argv)
{
	ARG_UNUSED(argc);
	ARG_UNUSED(argv);
	shell_print(sh, "abisa earbud; name \"%s\", location %x, max BIS %d", CONFIG_BT_DEVICE_NAME,
		    CONFIG_ABISA_EB_LOCATION, CONFIG_ABISA_EB_MAX_BIS);
	eb_bud_status(sh_print, (void *)sh);
	eb_audio_status(sh_print, (void *)sh);
	return 0;
}

/* Query or toggle connectable advertising for Broadcast Assistants. */
static int cmd_adv(const struct shell *sh, size_t argc, char **argv)
{
	int err = 0;

	if (argc >= 2 && strcmp(argv[1], "on") == 0) {
		err = eb_adv_set(true);
	} else if (argc >= 2 && strcmp(argv[1], "off") == 0) {
		err = eb_adv_set(false);
	} else if (argc >= 2) {
		shell_error(sh, "usage: abisa adv [on | off]");
		return -EINVAL;
	}
	shell_print(sh, "advertising %s%s", eb_adv_on() ? "on" : "off", err != 0 ? " (error)" : "");
	return err;
}

/* Disconnect all assistants and erase persisted SMP bonds. */
static int cmd_unpair(const struct shell *sh, size_t argc, char **argv)
{
	int err;

	ARG_UNUSED(argc);
	ARG_UNUSED(argv);
	err = eb_unpair();
	shell_print(sh, "bonds deleted, assistants disconnected (err %d)", err);
	return err;
}

/* Set periodic audio statistics log interval (0 disables periodic lines). */
static int cmd_stat(const struct shell *sh, size_t argc, char **argv)
{
	uint32_t ms = 0;

	if (argc < 2) {
		shell_error(sh, "usage: abisa stat <ms> (0: off)");
		return -EINVAL;
	}
	if (!parse_u32(argv[1], 600000u, &ms)) {
		shell_error(sh, "stat period: 0..600000ms");
		return -EINVAL;
	}
	eb_audio_stat_ms(ms);
	shell_print(sh, "audio stat lines every %ums%s", (unsigned int)ms,
		    ms == 0 ? " (off)" : "");
	return 0;
}

/* Query or toggle continuous 500ms mono mu-law capture streaming on RTT ch1. */
static int cmd_stream(const struct shell *sh, size_t argc, char **argv)
{
	uint32_t sent = 0, dropped = 0;
	int err;

	if (!IS_ENABLED(CONFIG_ABISA_EB_RTT_STREAM)) {
		shell_error(sh, "not built (CONFIG_ABISA_EB_RTT_STREAM=n)");
		return -ENOTSUP;
	}
	if (argc == 1) {
		eb_stream_stats(&sent, &dropped);
		shell_print(sh, "stream: %s, sent %u chunks, dropped %u "
				"(500ms mono mu-law @ 16000 Hz, RTT ch1)",
			    eb_stream_on() ? "on" : "off", sent, dropped);
		return 0;
	}
	if (argc == 2 && strcmp(argv[1], "on") == 0) {
		if (eb_stream_on()) {
			eb_stream_stats(&sent, &dropped);
			shell_print(sh, "stream already on (sent %u chunks, dropped %u)", sent,
				    dropped);
			return 0;
		}
		err = eb_stream_set(true);
		if (err != 0) {
			shell_error(sh, "stream on failed (err %d)", err);
			return err;
		}
		shell_print(sh, "streaming 500ms mono mu-law chunks at 16000 Hz on RTT channel 1");
		return 0;
	}
	if (argc == 2 && strcmp(argv[1], "off") == 0) {
		(void)eb_stream_set(false);
		eb_stream_stats(&sent, &dropped);
		shell_print(sh, "stream off: sent %u chunks, dropped %u", sent, dropped);
		return 0;
	}
	shell_error(sh, "usage: abisa stream [on | off]");
	return -EINVAL;
}

SHELL_STATIC_SUBCMD_SET_CREATE(
	abisa_cmds,
	SHELL_CMD(status, NULL, "BASS receive states, BIG and audio state", cmd_status),
	SHELL_CMD(adv, NULL, "[on | off]: connectable advertising for assistants", cmd_adv),
	SHELL_CMD(unpair, NULL, "Delete all bonds and disconnect assistants", cmd_unpair),
	SHELL_CMD(stat, NULL, "<ms>: audio stat line period while streaming (0: off)", cmd_stat),
	SHELL_CMD(stream, NULL, "[on | off]: continuous 500ms mono mu-law RTT ch1 stream",
		  cmd_stream),
	SHELL_SUBCMD_SET_END);

SHELL_CMD_REGISTER(abisa, &abisa_cmds, "abisa earbud commands", NULL);
