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
 * Assistant shell: "abisa ..." commands.
 */
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/shell/shell.h>

#include "abisa_common.h"
#include "asst.h"

/* Strict unsigned integer parser rejecting leading signs, whitespace, or overflow. */
static bool parse_u32(const char *s, int base, uint32_t max_val, uint32_t *out)
{
	char *end = NULL;
	unsigned long v;

	if (s == NULL || (base == 16 ? !isxdigit((unsigned char)*s) : !isdigit((unsigned char)*s))) {
		return false;
	}
	errno = 0;
	v = strtoul(s, &end, base);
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
	char line[200];
	va_list ap;

	va_start(ap, fmt);
	vsnprintk(line, sizeof(line), fmt, ap);
	va_end(ap);
	shell_print(sh, "%s", line);
}

/* Print combined sync, PA watch, verifier, and earbud gate state. */
static int cmd_status(const struct shell *sh, size_t argc, char **argv)
{
	ARG_UNUSED(argc);
	ARG_UNUSED(argv);
	struct asst_source s;

	asst_sync_source(&s);
	shell_print(sh, "abisa assistant; company 0x%04x, test key %s",
		    (unsigned int)ABISA_COMPANY_ID,
		    abisa_common_test_key() ? "TRUSTED" : "off");
	shell_print(sh, "sync: %s, bid %06x, name \"%s\", BASE BISes %u, synced %u (mask %x)",
		    asst_sync_state_str(asst_sync_state()), s.broadcast_id, s.name,
		    s.base_bis_count, s.synced_bis, s.synced_mask);
	asst_sync_scan_status(sh_print, (void *)sh);
	asst_sync_paw_status(sh_print, (void *)sh);
	asst_pipe_status(sh_print, (void *)sh);
	asst_gate_status(sh_print, (void *)sh);
	return 0;
}

/* Show or update the persisted broadcast target filter and trigger a rescan. */
static int cmd_target(const struct shell *sh, size_t argc, char **argv)
{
	if (argc < 2) {
		char t[48];

		asst_sync_target_str(t, sizeof(t));
		shell_print(sh, "target %s", t);
		return 0;
	}
	if (strcmp(argv[1], "default") == 0) {
		asst_sync_target_default();
	} else if (strcmp(argv[1], "any") == 0) {
		asst_sync_set_target("", false, 0);
	} else if (argc >= 3 && strcmp(argv[1], "name") == 0) {
		asst_sync_set_target(argv[2], false, 0);
	} else if (argc >= 3 && strcmp(argv[1], "id") == 0) {
		uint32_t bid = 0;

		if (!parse_u32(argv[2], 16, 0xFFFFFFu, &bid)) {
			shell_error(sh, "invalid 24-bit hex broadcast id");
			return -EINVAL;
		}
		asst_sync_set_target("", true, bid);
	} else {
		shell_error(sh, "usage: abisa target [name <substring> | id <hex> | any | default]");
		return -EINVAL;
	}
	shell_print(sh, "rescanning");
	return 0;
}

/* Stop the scan behind sync.c's back to exercise scan-watchdog recovery. */
static int cmd_scanstall(const struct shell *sh, size_t argc, char **argv)
{
	ARG_UNUSED(argc);
	ARG_UNUSED(argv);
	int err = asst_sync_scan_stall_test();

	if (err != 0) {
		shell_error(sh, "not scanning (or err %d)", err);
		return err;
	}
	shell_print(sh, "scan stopped behind the assistant's back; the watchdog should restart it");
	return 0;
}

/* Clear verifier counters/replay history and PA watch totals. */
static int cmd_reset(const struct shell *sh, size_t argc, char **argv)
{
	ARG_UNUSED(argc);
	ARG_UNUSED(argv);
	asst_pipe_reset();
	asst_sync_paw_clear();
	shell_print(sh, "counts and replay memory cleared");
	return 0;
}

/* Configure artificial SDU/PA loss or outage bursts for channel-stress testing. */
static int cmd_rxdrop(const struct shell *sh, size_t argc, char **argv)
{
	uint32_t val = 0;

	if (!IS_ENABLED(CONFIG_ABISA_ASST_TEST_LOSS)) {
		shell_error(sh, "not built (CONFIG_ABISA_ASST_TEST_LOSS=n)");
		return -ENOTSUP;
	}
	if (argc >= 2 && strcmp(argv[1], "off") == 0) {
		asst_pipe_set_drop(0, 0, 0);
	} else if (argc >= 3 && strcmp(argv[1], "sdu") == 0 &&
		   parse_u32(argv[2], 10, 1000u, &val)) {
		asst_pipe_set_drop((uint16_t)val, 0, 0);
	} else if (argc >= 3 && strcmp(argv[1], "pa") == 0 &&
		   parse_u32(argv[2], 10, 1000u, &val)) {
		asst_pipe_set_drop(0, (uint16_t)val, 0);
	} else if (argc >= 3 && strcmp(argv[1], "burst") == 0 &&
		   parse_u32(argv[2], 10, 600000u, &val)) {
		asst_pipe_set_drop(0, 0, val);
	} else {
		shell_error(sh, "usage: abisa rxdrop sdu <0..1000> | pa <0..1000> | burst <ms> | off");
		return -EINVAL;
	}
	return 0;
}

/* Toggle per-SDU/PA intake trace logging on the verifier thread. */
static int cmd_trace(const struct shell *sh, size_t argc, char **argv)
{
	bool on;
	int err;

	if (argc >= 2 && strcmp(argv[1], "on") == 0) {
		on = true;
	} else if (argc >= 2 && strcmp(argv[1], "off") == 0) {
		on = false;
	} else {
		shell_error(sh, "usage: abisa trace on | off");
		return -EINVAL;
	}
	err = asst_pipe_set_trace(on);
	if (err == -ENOTSUP) {
		shell_error(sh, "not built (CONFIG_ABISA_ASST_TRACE=n)");
		return err;
	}
	shell_print(sh, "trace %s", on ? "on" : "off");
	return 0;
}

/* Toggle per-payload hex hash lines (A PAYH) for offline comparison. */
static int cmd_log(const struct shell *sh, size_t argc, char **argv)
{
	bool on;

	if (argc < 3 || strcmp(argv[1], "hashes") != 0) {
		shell_error(sh, "usage: abisa log hashes on | off");
		return -EINVAL;
	}
	if (strcmp(argv[2], "on") == 0) {
		on = true;
	} else if (strcmp(argv[2], "off") == 0) {
		on = false;
	} else {
		shell_error(sh, "usage: abisa log hashes on | off");
		return -EINVAL;
	}
	asst_pipe_set_log_hashes(on);
	shell_print(sh, "hash log %s", on ? "on" : "off");
	return 0;
}

/* Discover, pair, reconnect, or unpair BASS-capable earbuds. */
static int cmd_buds(const struct shell *sh, size_t argc, char **argv)
{
	int err;

	if (argc >= 2 && strcmp(argv[1], "scan") == 0) {
		err = asst_gate_buds_scan(true);
	} else if (argc >= 3 && strcmp(argv[1], "pair") == 0) {
		char addr[48];

		/* "abisa buds pair AA:BB:CC:DD:EE:FF random" or "... (random)" */
		snprintk(addr, sizeof(addr), "%s %s", argv[2], argc >= 4 ? argv[3] : "random");
		err = asst_gate_buds_pair(addr);
	} else if (argc >= 2 && strcmp(argv[1], "connect") == 0) {
		err = asst_gate_buds_connect();
	} else if (argc >= 2 && strcmp(argv[1], "forget") == 0) {
		err = asst_gate_buds_forget();
	} else {
		shell_error(sh, "usage: abisa buds scan | pair <addr> [random|public] | connect | forget");
		return -EINVAL;
	}
	if (err != 0) {
		shell_error(sh, "error %d", err);
	}
	return err;
}

/* Enable, disable, or display the BASS earbud gate state. */
static int cmd_gate(const struct shell *sh, size_t argc, char **argv)
{
	if (argc >= 2 && strcmp(argv[1], "on") == 0) {
		asst_gate_enable(true);
	} else if (argc >= 2 && strcmp(argv[1], "off") == 0) {
		asst_gate_enable(false);
	} else {
		asst_gate_status(sh_print, (void *)sh);
	}
	return 0;
}

#if defined(CONFIG_ABISA_ASST_USB_AUDIO)
#define ABISA_AUDIO_CMDS                                                                            \
	SHELL_CMD(audio, NULL, "[meter on|off | tone <hz>|off | grab <ms> [pcm|ulaw]]: USB audio", \
		  asst_audio_cmd),                                                                  \
	SHELL_CMD(earbud, NULL,                                                                    \
		  "[force on|off|auto | link <ms> | stop <ms>|drain | start <ms>|live | "           \
		  "join <ms> | pd <ms>|base]: the gated left channel",                             \
		  asst_earbud_cmd),                                                                 \
	SHELL_CMD(stream, NULL, "[on | off]: continuous 500ms stereo mu-law RTT ch1 stream",       \
		  asst_stream_cmd),
#else
#define ABISA_AUDIO_CMDS
#endif

SHELL_STATIC_SUBCMD_SET_CREATE(abisa_cmds,
	SHELL_CMD(status, NULL, "Sync, verifier and gate state", cmd_status),
	SHELL_CMD(target, NULL, "[name <substring> | id <hex> | any | default]: kept across resets",
		  cmd_target),
	SHELL_CMD(reset, NULL, "Clear the counts and the replay memory", cmd_reset),
	SHELL_CMD(scanstall, NULL, "Test: stop the scan behind the assistant's back", cmd_scanstall),
	SHELL_CMD(rxdrop, NULL, "Loss injection: sdu <pm> | pa <pm> | burst <ms> | off", cmd_rxdrop),
	SHELL_CMD(log, NULL, "hashes on | off (per-payload hex hashes)", cmd_log),
	SHELL_CMD(trace, NULL, "on | off (intake trace)", cmd_trace),
	SHELL_CMD(buds, NULL, "scan | pair <addr> [random|public] | connect | forget", cmd_buds),
	SHELL_CMD(gate, NULL, "on | off | (status)", cmd_gate),
	ABISA_AUDIO_CMDS
	SHELL_SUBCMD_SET_END);

SHELL_CMD_REGISTER(abisa, &abisa_cmds, "ABISA assistant", NULL);
