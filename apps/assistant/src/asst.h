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
 * Internal interfaces of the abisa assistant app.
 */
#ifndef ABISA_ASST_H
#define ABISA_ASST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/iso.h>

#include "abisa/abisa_verifier.h"

/* ---- sync.c: scanning, PA sync, BIG sync ---- */

enum asst_sync_state {
	ASST_IDLE = 0,
	ASST_SCANNING,
	ASST_PA_SYNCING,
	ASST_PA_SYNCED,    /* waiting for the BASE and BIGInfo */
	ASST_BIG_SYNCING,
	ASST_STREAMING,
};

struct asst_source {
	bt_addr_le_t addr;
	uint8_t sid;
	uint32_t broadcast_id;
	uint16_t pa_interval;     /* 1.25ms units, from the scan */
	char name[33];
	uint32_t bis_indexes;     /* BIS indexes in the BASE (bit 0 = BIS 1) */
	uint8_t base_bis_count;
	uint8_t synced_bis;       /* BISes in the BIG sync */
	uint32_t synced_mask;     /* their indexes */
	uint32_t sdu_interval_us;
};

int asst_sync_init(void);
int asst_sync_start(void);
/* Request active unfiltered scan for earbud discovery, or release back to passive sync scan. */
int asst_sync_buds_scan(bool on);
/* Stop the controller scan before bt_conn_le_create(), marking sync's scan state stopped. */
void asst_sync_scan_pause(void);
void asst_sync_set_target(const char *name, bool by_id, uint32_t broadcast_id);
/* Back to CONFIG_ABISA_ASST_TARGET_NAME, forgetting the saved target. */
void asst_sync_target_default(void);
void asst_sync_target_str(char *out, size_t size);
void asst_sync_scan_status(void (*print)(void *ctx, const char *fmt, ...), void *ctx);
/* Test: stop the scan without telling the state machine (the watchdog must restart it). */
int asst_sync_scan_stall_test(void);
/* Cold-reboot hook for the scan watchdog (weak; unit tests may override). */
void asst_sync_reboot(void);
enum asst_sync_state asst_sync_state(void);
void asst_sync_source(struct asst_source *out);
struct bt_le_per_adv_sync *asst_sync_pa(void);
const char *asst_sync_state_str(enum asst_sync_state s);
int64_t asst_sync_pa_synced_at(void); /* uptime ms of the last PA sync */
/* The PA watch (PAW lines): its counts, and clearing them. */
void asst_sync_paw_status(void (*print)(void *ctx, const char *fmt, ...), void *ctx);
void asst_sync_paw_clear(void);

/* ---- asst_pipe.c: the verifier thread ---- */

void asst_pipe_start(void);
/* From BT callbacks: queue one SDU or one PA report for the verifier thread. */
void asst_pipe_sdu(uint8_t bis, const struct bt_iso_recv_info *info, const uint8_t *data,
		   uint16_t len);
void asst_pipe_pa(const uint8_t *data, uint16_t len);
/* Stream lifecycle, from sync.c. */
void asst_pipe_stream_start(const struct abisa_stream *s);
void asst_pipe_stream_stop(void);
/* Shell controls (applied by the verifier thread). */
void asst_pipe_reset(void);
void asst_pipe_emit_stat(void);
void asst_pipe_set_drop(uint16_t sdu_permille, uint16_t pa_permille, uint32_t burst_ms);
int asst_pipe_set_trace(bool on);
void asst_pipe_set_log_hashes(bool on);
bool asst_pipe_log_hashes(void);
void asst_pipe_status(void (*print)(void *ctx, const char *fmt, ...), void *ctx);
bool asst_pipe_crypto_ok(void);

/* ---- gate.c: the BASS Broadcast Assistant earbud gate ---- */

int asst_gate_init(void);
void asst_gate_source(bool have);
void asst_gate_payload(bool fully_verified, bool tampered);
/* The verifier's version 2 coverage credit, 0..10: at 0 the buds are deauthenticated. */
void asst_gate_credit(uint8_t credit);
void asst_gate_alert(void);
void asst_gate_tick(void);
bool asst_gate_deauthenticated(void);
void asst_gate_enable(bool on);
int asst_gate_buds_scan(bool on);
int asst_gate_buds_pair(const char *addr_str);
int asst_gate_buds_connect(void);
int asst_gate_buds_forget(void);
/* True while an earbud connection initiation is in flight (boot & scan-error coordination). */
bool asst_gate_creating(void);
void asst_gate_status(void (*print)(void *ctx, const char *fmt, ...), void *ctx);

/* ---- audio_out.c: USB audio out (CONFIG_ABISA_ASST_USB_AUDIO) ---- */

struct shell;
int asst_audio_init(void);
/* From the BT RX thread: one SDU of a synced BIS. */
void asst_audio_sdu(uint8_t bis, const struct bt_iso_recv_info *info, const uint8_t *data,
		    uint16_t len);
int asst_audio_cmd(const struct shell *sh, size_t argc, char **argv);
int asst_earbud_cmd(const struct shell *sh, size_t argc, char **argv);
int asst_stream_cmd(const struct shell *sh, size_t argc, char **argv);

#endif /* ABISA_ASST_H */
