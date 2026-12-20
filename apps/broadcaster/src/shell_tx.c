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
 * The "abisa" shell (docs/broadcaster.md): status, hash, payload
 * version, signal, lag, spacing, fault injection and frame logging.
 */
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/shell/shell.h>
#include <zephyr/sys/printk.h>

#include "abisa_common.h"
#include "tx.h"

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

/* Parse literal "on" / "off" shell switches. */
static int parse_on_off(const struct shell *sh, const char *arg, bool *on)
{
	if (strcmp(arg, "on") == 0) {
		*on = true;
	} else if (strcmp(arg, "off") == 0) {
		*on = false;
	} else {
		shell_error(sh, "expected on or off");
		return -EINVAL;
	}
	return 0;
}

/* Format a fault slot's status string for shell display. */
static const char *fault_state(enum abisa_tx_fault_kind kind, bool active)
{
	if (kind == ABISA_TXF_NONE) {
		return "none";
	}
	return active ? "active" : "armed";
}

/* One role's TX power for printing: its level, "not up yet" or the error. */
static const char *txp_role(char *buf, size_t size, int err, int8_t dbm)
{
	if (err == 0) {
		snprintk(buf, size, "%+d dBm", dbm);
	} else if (err == -EAGAIN) {
		snprintk(buf, size, "not up yet");
	} else {
		snprintk(buf, size, "error %d", err);
	}
	return buf;
}

/* The payload version being built: its hash, windows and payload period. */
static void print_proto(const struct shell *sh, const struct abisa_tx_status *st)
{
	const bool v2 = st->proto == ABISA_VERSION_2;

	shell_print(sh, "payload version %u (%s, %u x %ums windows per BIS, %ums payloads)",
		    st->proto, v2 ? "salted SHA-256" : "AES-CMAC", st->hashes_per_bis,
		    (unsigned int)(abisa_frames_per_window(st->proto) * TX_SDU_US / 1000u),
		    (unsigned int)(st->frames_per_payload * TX_SDU_US / 1000u));
}

/* Print broadcaster runtime, PA, radio, resume, and fault-injector status. */
static int cmd_status(const struct shell *sh, size_t argc, char **argv)
{
	struct abisa_tx_status st;
	struct abisa_signal sig;
	char sd[32], pa[16];

	ARG_UNUSED(argc);
	ARG_UNUSED(argv);
	if (tx_radio_is_off()) {
		shell_print(sh, "radio off: not broadcasting, also after a reset (abisa radio on)");
		return 0;
	}
	abisa_tx_get_status(&g_tx, &st);
	audio_tx_get_signal(&sig);
	abisa_signal_describe(&sig, sd, sizeof(sd));

	shell_print(sh, "name \"%s\", Broadcast ID %06x, B=%u, N=%u, %s",
		    tx_broadcast_name(), (unsigned int)st.broadcast_id, st.num_bis,
		    st.hashes_per_bis,
		    !g_tx.ok ? "not initialized"
			     : (st.started ? (st.suspended ? "suspended" : "streaming")
					   : "not started"));
	print_proto(sh, &st);
	shell_print(sh, "frames: next ordinal %u, sent %u, queue %u/%u, extra %u, skipped %u, "
			"altered %u",
		    st.next_ordinal, st.frames, st.in_flight, st.depth, st.extra, st.skipped,
		    st.altered);
	if (st.have_last) {
		shell_print(sh, "payloads: building c=%u, PA writes %u, unwritten %u, last c=%u "
				"lag=%04x",
			    st.building_counter, st.writes, st.nowrites, st.last_counter,
			    st.last_lag);
	} else {
		shell_print(sh, "payloads: building c=%u, PA writes %u, unwritten %u",
			    st.building_counter, st.writes, st.nowrites);
	}
	abisa_tx_pa_format(tx_pa_units(), pa, sizeof(pa));
	shell_print(sh, "hash %s, lag %s, spacing %ums, PA interval %sms%s, signal %s, frame log %s",
		    st.hash_on ? "on" : "off", st.lag_on ? "on" : "off", st.spacing_ms, pa,
		    tx_pa_saved() ? " (saved)" : "", sd, st.log_frames ? "on" : "off");
	{
		struct tx_power_result r;
		char adv_s[16], big_s[16];

		tx_power_read(&r);
		shell_print(sh, "tx power %+d dBm%s: advertising %s, BIG %s", r.dbm,
			    tx_power_saved() ? " (saved)" : "",
			    txp_role(adv_s, sizeof(adv_s), r.adv_err, r.adv_dbm),
			    txp_role(big_s, sizeof(big_s), r.big_err, r.big_dbm));
	}
	shell_print(sh, "slips: %d NULL events seen by the monitor, %u injected; errors %u, "
			"ring overflows %u",
		    st.null_events, st.slips_injected, st.errors, st.overflows);
	shell_print(sh, "faults: frame %s (%s), PA %s (%s)", abisa_tx_fault_name(st.txf),
		    fault_state(st.txf, st.txf_active), abisa_tx_fault_name(st.paf),
		    fault_state(st.paf, st.paf_active));
#if defined(CONFIG_ABISA_TX_RESUME)
	{
		struct tx_resume_info ri;

		tx_resume_status(&ri);
		shell_print(sh, "resume: started at timestamp %u, counter %u (%s); limits in flash "
				"ts<%u ctr<%u",
			    ri.ts_base, (unsigned int)ri.first_ctr,
			    ri.loaded ? "from saved limits" : "nothing saved", ri.ts_limit,
			    (unsigned int)ri.ctr_limit);
		shell_print(sh, "resume: %u saves this boot (%u for drift, %u failed), %u in all%s%s",
			    ri.saves, ri.drift_saves, ri.failures, ri.seq,
			    ri.last_err != 0 ? "; LAST SAVE FAILED" : "",
			    ri.hash_held ? "; hash held off until a save succeeds" : "");
	}
#endif
	shell_print(sh, "PA data %u octets; company 0x%04x; crypto %s", pa_writer_pa_len(),
		    (unsigned int)ABISA_COMPANY_ID,
		    pa_writer_can_sign() ? "ok (known-answer tests passed)"
					 : "FAILED: not signing, hash stays off");
	if (abisa_common_test_key()) {
		shell_print(sh, "test key: signing with the ABISA test key. It is public, so its "
				"signature proves nothing about the sender");
	}
	return 0;
}

/* Enable signed ABISA payloads or switch to the unsigned placeholder AD. */
static int cmd_hash(const struct shell *sh, size_t argc, char **argv)
{
	bool on;

	ARG_UNUSED(argc);
	if (!g_tx.ok) {
		shell_error(sh, "engine not initialized");
		return -EAGAIN;
	}
	if (parse_on_off(sh, argv[1], &on) != 0) {
		return -EINVAL;
	}
	if (on && !pa_writer_can_sign()) {
		shell_error(sh, "crypto self-tests failed or no signing key: hash stays off");
		return -EPERM;
	}
#if defined(CONFIG_ABISA_TX_RESUME)
	if (tx_resume_set_hash(on) != 0) {
		shell_error(sh, "no resume save has succeeded this boot: hash stays off "
				"until one does");
		return -EPERM;
	}
#else
	abisa_tx_set_hash(&g_tx, tx_now_us(), on);
	abisa_led_set(2, !on);
#endif
	shell_print(sh, "hash %s", on ? "on" : "off (placeholder AD)");
	return 0;
}

/*
 * abisa proto [1|2]: the payload version, switched while it streams. The
 * payload being built is dropped and the next frame starts one of the new
 * version; the counter carries on. Not kept across a reset
 * (CONFIG_ABISA_TX_PROTO).
 */
static int cmd_proto(const struct shell *sh, size_t argc, char **argv)
{
	struct abisa_tx_status st;
	uint32_t version = 0;
	int err;

	if (!g_tx.ok) {
		shell_error(sh, "engine not initialized");
		return -EAGAIN;
	}
	if (argc > 1) {
		if (!parse_u32(argv[1], ABISA_VERSION_2, &version) || version < ABISA_VERSION_1) {
			shell_error(sh, "proto: 1 (AES-CMAC, 50ms windows) | 2 (salted SHA-256, "
					"100ms windows)");
			return -EINVAL;
		}
		err = abisa_tx_set_proto(&g_tx, tx_now_us(), (uint8_t)version);
		if (err == -EBUSY) {
			shell_error(sh, "a fault is armed or active, or the audio is suspended "
					"(abisa fault clear)");
			return err;
		}
		if (err != 0) {
			shell_error(sh, "can't switch to version %u (%d)", (unsigned int)version,
				    err);
			return err;
		}
	}
	abisa_tx_get_status(&g_tx, &st);
	print_proto(sh, &st);
	return 0;
}

/* Toggle the lag-present flag stamped into each signed ABISA payload. */
static int cmd_lag(const struct shell *sh, size_t argc, char **argv)
{
	bool on;

	ARG_UNUSED(argc);
	if (!g_tx.ok) {
		shell_error(sh, "engine not initialized");
		return -EAGAIN;
	}
	if (parse_on_off(sh, argv[1], &on) != 0) {
		return -EINVAL;
	}
	abisa_tx_set_lag(&g_tx, tx_now_us(), on);
	shell_print(sh, "lag %s", on ? "on" : "off (lag-present bit clear)");
	return 0;
}

/* Set minimum spacing in milliseconds between consecutive PA data writes. */
static int cmd_spacing(const struct shell *sh, size_t argc, char **argv)
{
	uint32_t ms = 0;

	ARG_UNUSED(argc);
	if (!g_tx.ok) {
		shell_error(sh, "engine not initialized");
		return -EAGAIN;
	}
	if (!parse_u32(argv[1], 10000u, &ms) || abisa_tx_set_spacing(&g_tx, tx_now_us(), ms) != 0) {
		shell_error(sh, "spacing: 0..10000ms");
		return -EINVAL;
	}
	shell_print(sh, "spacing %ums", (unsigned int)ms);
	return 0;
}

/* abisa pa [<ms> | default]: the PA interval, live and kept across resets (pa_interval.c). */
static int cmd_pa(const struct shell *sh, size_t argc, char **argv)
{
	struct abisa_tx_status st;
	uint32_t payload_us;
	bool to_default;
	uint16_t units;
	char ms[16], was[16];
	int err, live;

	if (argc < 2) {
		abisa_tx_pa_format(tx_pa_units(), ms, sizeof(ms));
		shell_print(sh, "PA interval %sms (%s)", ms,
			    tx_pa_saved() ? "saved" : "build default");
		return 0;
	}
	to_default = strcmp(argv[1], "default") == 0;
	if (to_default) {
		units = tx_pa_default_units();
	} else if (abisa_tx_pa_parse(argv[1], &units) != 0) {
		shell_error(sh, "pa: <ms> (%u..%u, in 1.25ms steps) | default", ABISA_TX_PA_MIN_MS,
			    ABISA_TX_PA_MAX_MS);
		return -EINVAL;
	}
	abisa_tx_pa_format(tx_pa_units(), was, sizeof(was));
	abisa_tx_pa_format(units, ms, sizeof(ms));
	err = tx_pa_change(units, to_default, &live);
	if (live == 0) {
		shell_print(sh, "PA interval %sms: live now; assistants resync to the new train", ms);
	} else if (live == -EAGAIN) {
		shell_print(sh, "PA interval %sms: radio not on, applies when it starts", ms);
	} else {
		shell_error(sh, "the controller refused the live change (%d): still %sms", live,
			    was);
	}
	if (err != 0) {
		shell_error(sh, "couldn't save it (%d): back to the old interval after a reset", err);
	} else if (live != 0 && live != -EAGAIN) {
		shell_print(sh, "saved: %sms applies after a reboot (kernel reboot)", ms);
	} else if (!to_default) {
		shell_print(sh, "kept across resets (abisa pa default: back to %ums)",
			    CONFIG_ABISA_TX_PA_INTERVAL_MS);
	}
	/* Of the payload version being built; before the engine runs, of the boot version. */
	abisa_tx_get_status(&g_tx, &st);
	payload_us = g_tx.ok ? (uint32_t)st.frames_per_payload * TX_SDU_US
			     : (CONFIG_ABISA_TX_PROTO == ABISA_VERSION_2 ? TX_V2_PERIOD_US
								       : TX_V1_PERIOD_US);
	if ((uint32_t)units * ABISA_TX_PA_UNIT_US > payload_us) {
		shell_warn(sh, "longer than the %ums payload period: some payloads never go on air",
			   (unsigned int)(payload_us / 1000u));
	}
	return live == 0 || live == -EAGAIN ? err : live;
}

/* Query or change dynamic TX output power for advertising and BIG roles. */
static int cmd_txpower(const struct shell *sh, size_t argc, char **argv)
{
	struct tx_power_result r;
	char adv_s[16], big_s[16];
	bool to_default;
	long dbm = 0;
	int err;

	if (argc < 2) {
		tx_power_read(&r);
		shell_print(sh, "tx power %+d dBm (%s): advertising %s, BIG %s", r.dbm,
			    tx_power_saved() ? "saved" : "build default",
			    txp_role(adv_s, sizeof(adv_s), r.adv_err, r.adv_dbm),
			    txp_role(big_s, sizeof(big_s), r.big_err, r.big_dbm));
		return 0;
	}
	to_default = strcmp(argv[1], "default") == 0;
	if (!to_default) {
		char *end = NULL;

		dbm = strtol(argv[1], &end, 10);
		if (end == argv[1] || *end != '\0' || dbm < TX_POWER_MIN_DBM ||
		    dbm > TX_POWER_MAX_DBM) {
			shell_error(sh, "txpower: <dBm> (%d..%+d) | default", TX_POWER_MIN_DBM,
				    TX_POWER_MAX_DBM);
			return -EINVAL;
		}
	}
	err = tx_power_change((int8_t)dbm, to_default, &r);
	shell_print(sh, "tx power %+d dBm: advertising %s, BIG %s", r.dbm,
		    txp_role(adv_s, sizeof(adv_s), r.adv_err, r.adv_dbm),
		    txp_role(big_s, sizeof(big_s), r.big_err, r.big_dbm));
	if (err != 0) {
		shell_error(sh, "couldn't save it (%d): back to the old level after a reset", err);
	} else if (!to_default) {
		shell_print(sh, "kept across resets (abisa txpower default: back to %+d dBm)",
			    CONFIG_ABISA_TX_POWER_DBM);
	}
	if ((r.adv_err != 0 && r.adv_err != -EAGAIN) || (r.big_err != 0 && r.big_err != -EAGAIN)) {
		return -EIO;
	}
	return err;
}

/* Switch the synthetic LC3 input test signal (varied, tone, silence, pattern). */
static int cmd_signal(const struct shell *sh, size_t argc, char **argv)
{
	struct abisa_signal s;
	enum abisa_signal_mode mode;
	uint32_t hz = 0;
	char sd[32];

	if (abisa_signal_mode_parse(argv[1], &mode) != 0) {
		shell_error(sh, "signal: varied | tone [hz] | silence | pattern [hz]");
		return -EINVAL;
	}
	if (argc > 2 && !parse_u32(argv[2], ABISA_SIGNAL_TONE_MAX, &hz)) {
		shell_error(sh, "bad frequency");
		return -EINVAL;
	}
	if (abisa_signal_init(&s, mode, hz) != 0) {
		shell_error(sh, "frequency: 1..%u Hz", ABISA_SIGNAL_TONE_MAX);
		return -EINVAL;
	}
	audio_tx_set_signal(&s);
	abisa_signal_describe(&s, sd, sizeof(sd));
	abisa_log('T', "INF", "kind=signal mode=%s hz=%u", abisa_signal_mode_name(s.mode),
		 (unsigned int)s.tone_hz);
	shell_print(sh, "signal %s", sd);
	return 0;
}

/* Arm, inspect, or clear frame-level and PA-level fault injection. */
static int cmd_fault(const struct shell *sh, size_t argc, char **argv)
{
	struct abisa_tx_fault_req req;
	char err[96];
	int r;

	if (argc < 2) {
		struct abisa_tx_status st;

		abisa_tx_get_status(&g_tx, &st);
		shell_print(sh, "faults: frame %s (%s), PA %s (%s)", abisa_tx_fault_name(st.txf),
			    fault_state(st.txf, st.txf_active), abisa_tx_fault_name(st.paf),
			    fault_state(st.paf, st.paf_active));
		shell_print(sh, "usage: abisa fault %s", abisa_tx_fault_usage());
		return 0;
	}
	r = abisa_tx_fault_parse((int)argc - 1, argv + 1, &req, err, sizeof(err));
	if (r != 0) {
		shell_error(sh, "%s", err);
		shell_print(sh, "usage: abisa fault %s", abisa_tx_fault_usage());
		return r;
	}
	if (!g_tx.ok) {
		shell_error(sh, "engine not initialized");
		return -EAGAIN;
	}
#if defined(CONFIG_ABISA_TX_RESUME)
	static int64_t last_us = INT64_MIN / 2;
	bool rate_limited = (req.kind == ABISA_TXF_SKIP || req.kind == ABISA_TXF_SKIPPAY);
	int64_t now = tx_now_us();

	if (rate_limited) {
		/* They move the counter ahead of the clock; the resume checks (every 250ms) allow
		 * 32 payloads of that between 2 checks: 1 such fault per 500ms keeps it
		 * there. */
		if (now - last_us < 500000) {
			shell_error(sh, "skip and skippay: at most one per 0.5 s (resume limits)");
			return -EBUSY;
		}
	}
	r = abisa_tx_fault(&g_tx, now, &req);
	if (r == 0 && rate_limited) {
		last_us = now;
	}
#else
	r = abisa_tx_fault(&g_tx, tx_now_us(), &req);
#endif
	if (r == -EBUSY) {
		shell_error(sh, "a fault of that kind is already armed or active (abisa fault clear)");
	} else if (r != 0) {
		shell_error(sh, "invalid parameters (%d)", r);
	} else {
		shell_print(sh, "%s %s", abisa_tx_fault_name(req.kind),
			    req.kind == ABISA_TXF_CLEAR ? "done" : "armed");
	}
	return r;
}

/* Toggle per-frame T FRM log lines. */
static int cmd_log(const struct shell *sh, size_t argc, char **argv)
{
	bool on;

	ARG_UNUSED(argc);
	if (strcmp(argv[1], "frames") != 0) {
		shell_error(sh, "usage: abisa log frames on|off");
		return -EINVAL;
	}
	if (!g_tx.ok) {
		shell_error(sh, "engine not initialized");
		return -EAGAIN;
	}
	if (parse_on_off(sh, argv[2], &on) != 0) {
		return -EINVAL;
	}
	abisa_tx_set_log_frames(&g_tx, on);
	shell_print(sh, "frame log %s", on ? "on" : "off");
	return 0;
}

/* abisa radio off|on: silence the broadcaster (across resets) or bring it back; reboots. */
static int cmd_radio(const struct shell *sh, size_t argc, char **argv)
{
	bool on;
	int err;

	ARG_UNUSED(argc);
	if (parse_on_off(sh, argv[1], &on) != 0) {
		return -EINVAL;
	}
	shell_print(sh, "radio %s: rebooting", on ? "on" : "off");
	err = tx_radio_set(!on);
	if (err != 0) {
		shell_error(sh, "can't save the setting (%d)", err);
	}
	return err;
}

#if defined(CONFIG_ABISA_TX_RESUME)
/* abisa resume save [n]: n saves now, for flash wear and garbage collection tests. */
static int cmd_resume(const struct shell *sh, size_t argc, char **argv)
{
	uint32_t n = 1;
	int err;

	if (strcmp(argv[1], "save") != 0) {
		shell_error(sh, "usage: abisa resume save [n]");
		return -EINVAL;
	}
	if (argc > 2 && !parse_u32(argv[2], UINT32_MAX, &n)) {
		shell_error(sh, "usage: abisa resume save [n]");
		return -EINVAL;
	}
	err = tx_resume_save_now(n);
	if (err != 0) {
		shell_error(sh, "%s",
			    err == -EBUSY    ? "saves already running"
			    : err == -EINVAL ? "n: 1..1000"
					     : "not ready yet");
		return err;
	}
	shell_print(sh, "%u saves queued", (unsigned int)n);
	return 0;
}
#endif

SHELL_STATIC_SUBCMD_SET_CREATE(
	abisa_cmds, SHELL_CMD(status, NULL, "Broadcaster state", cmd_status),
	SHELL_CMD_ARG(hash, NULL, "on|off (off writes the placeholder AD)", cmd_hash, 2, 0),
	SHELL_CMD_ARG(proto, NULL, "[1|2]: payload version (1: AES-CMAC, 2: salted SHA-256)",
		      cmd_proto, 1, 1),
	SHELL_CMD_ARG(signal, NULL, "varied | tone [hz] | silence | pattern [hz]", cmd_signal, 2,
		      1),
	SHELL_CMD_ARG(lag, NULL, "on|off (the lag-present bit)", cmd_lag, 2, 0),
	SHELL_CMD_ARG(spacing, NULL, "<ms>: minimum time between PA writes", cmd_spacing, 2, 0),
	SHELL_CMD_ARG(pa, NULL, "[<ms> | default]: PA interval, live and kept across resets",
		      cmd_pa, 1, 1),
	SHELL_CMD_ARG(txpower, NULL, "[<dBm> | default]: output power, live and kept across resets",
		      cmd_txpower, 1, 1),
	SHELL_CMD_ARG(fault, NULL, "<fault> [args], or no args for usage", cmd_fault, 1, 6),
	SHELL_CMD_ARG(log, NULL, "frames on|off", cmd_log, 3, 0),
	SHELL_CMD_ARG(radio, NULL, "off|on: silence the broadcaster across resets, or not (reboots)",
		      cmd_radio, 2, 0),
#if defined(CONFIG_ABISA_TX_RESUME)
	SHELL_CMD_ARG(resume, NULL, "save [n]: n saves of the resume limits now", cmd_resume, 2,
		      1),
#endif
	SHELL_SUBCMD_SET_END);

SHELL_CMD_REGISTER(abisa, &abisa_cmds, "ABISA broadcaster", NULL);
