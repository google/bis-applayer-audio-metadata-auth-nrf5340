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
 * abisa broadcaster: shared declarations of the app's modules.
 *
 * Threads:
 * - TX thread (audio_tx.c, cooperative, high priority): woken by each sent
 *   callback (and a 10ms timeout as the idle clock), drives the TX side of
 *   the engine: LC3 encoding and bt_bap_stream_send(). No crypto.
 * - PA writer (pa_writer.c, low priority): owns every PSA call (boot
 *   known-answer tests, CMAC or SHA-256, Ed25519) and drives the writer side
 *   of the engine, which ends in bt_le_per_adv_set_data().
 * - main (main.c): Bluetooth setup, then LEDs; the shell (shell_tx.c).
 */
#ifndef ABISA_TX_APP_H
#define ABISA_TX_APP_H

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/bluetooth/audio/bap.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/sys/util.h>

#include "abisa/abisa_signal.h"
#include "abisa/abisa_tx.h"

#define TX_NUM_BIS     CONFIG_ABISA_TX_NUM_BIS
#define TX_SDU_LEN     40u
#define TX_SDU_US      10000u
/* N of each payload version, and the larger of their ABISA ADs (abisa proto switches live). */
#define TX_V1_N        CONFIG_ABISA_TX_HASHES_PER_BIS
#define TX_V2_N        CONFIG_ABISA_TX_V2_WINDOWS_PER_BIS
#define TX_V1_AD_SIZE  ABISA_V1_AD_SIZE(TX_NUM_BIS, TX_V1_N)
#define TX_V2_AD_SIZE  ABISA_V2_AD_SIZE(TX_NUM_BIS, TX_V2_N)
#define TX_AD_MAX      MAX(TX_V1_AD_SIZE, TX_V2_AD_SIZE)
/* One payload's audio, per version, and the shorter of the two. */
#define TX_V1_PERIOD_US ((uint32_t)TX_V1_N * ABISA_V1_FRAMES_PER_WINDOW * TX_SDU_US)
#define TX_V2_PERIOD_US ((uint32_t)TX_V2_N * ABISA_V2_FRAMES_PER_WINDOW * TX_SDU_US)
#define TX_PERIOD_MIN_US MIN(TX_V1_PERIOD_US, TX_V2_PERIOD_US)

/* The engine, shared by both threads through its port lock. */
extern struct abisa_tx g_tx;

/* Uptime in microseconds, the engine's time base. */
int64_t tx_now_us(void);

/* main.c */
const char *tx_broadcast_name(void);
uint32_t tx_broadcast_id(void);
uint16_t tx_pa_units(void);                  /* the PA interval, 1.25ms units */
/* A new PA interval, live (PA off, new parameters, PA on; the BIG keeps running). 0, -EAGAIN
 * before the advertising set exists (radio off: noted for the next start), or the error, with
 * the old interval still in force. */
int tx_adv_set_pa_interval(uint16_t units);

/* pa_interval.c: abisa pa, the PA interval kept in settings (abisa/pa/interval). */
uint16_t tx_pa_load(void);                   /* at boot: the saved interval, or the build's */
uint16_t tx_pa_default_units(void);          /* CONFIG_ABISA_TX_PA_INTERVAL_MS */
bool tx_pa_saved(void);
/* Save it (to_default: delete the saved one), then apply it live. Returns the save's result;
 * *live_err gets tx_adv_set_pa_interval()'s. */
int tx_pa_change(uint16_t units, bool to_default, int *live_err);

/* main.c: the advertising set's HCI handle, or -EAGAIN before it exists. */
int tx_adv_hci_handle(uint8_t *handle);

/* tx_power.c: abisa txpower, the output power kept in settings (abisa/txpwr/dbm), per role through
 * the controller's vendor-specific Write Tx Power Level command. */
#define TX_POWER_MIN_DBM (-40) /* the nRF5340 radio's range */
#define TX_POWER_MAX_DBM 3
struct tx_power_result {
	int8_t dbm;     /* requested */
	int8_t adv_dbm; /* what the controller selected or reads back, when *_err is 0 */
	int8_t big_dbm;
	int adv_err;    /* -EAGAIN: that role doesn't exist yet */
	int big_err;
};
void tx_power_load(void);            /* at boot, before Bluetooth: the saved level, if any */
void tx_power_adv_ready(void);       /* the advertising set exists: apply the level to it */
void tx_power_big_ready(void);       /* the BIG is up: apply the level to it */
int8_t tx_power_requested(void);     /* the saved level, or CONFIG_ABISA_TX_POWER_DBM */
bool tx_power_saved(void);
/* Save it (to_default: delete the saved one) and apply it to the roles that exist. Returns the
 * save's result. */
int tx_power_change(int8_t dbm, bool to_default, struct tx_power_result *res);
void tx_power_read(struct tx_power_result *res); /* the controller's current levels */

/* resume.c (CONFIG_ABISA_TX_RESUME): timestamps and counters that climb across restarts. */
struct tx_resume_info {
	bool loaded;        /* limits found at boot */
	bool hash_held;     /* no save has succeeded this boot yet: hashing stays off */
	uint16_t version;   /* of the record found */
	uint32_t seq;       /* saves over the device's life (record version 3 on) */
	uint32_t ts_base;   /* this boot's timestamp base and first counter */
	uint16_t first_ctr;
	uint32_t ts_limit;  /* the limits in flash */
	uint16_t ctr_limit;
	uint32_t saves;     /* this boot */
	uint32_t drift_saves;
	uint32_t failures;
	int last_err;
	int load_err;
};
/* Before abisa_tx_init(): the timestamp base and first counter; false if the boot save failed. */
bool tx_resume_load(uint32_t *ts_base, uint16_t *first_counter);
/* Once the engine runs: the checks and periodic saves. */
void tx_resume_start(void);
void tx_resume_status(struct tx_resume_info *info);
int tx_resume_save_now(uint32_t n);
bool tx_resume_holding_hash(void);
int tx_resume_set_hash(bool on);

/* radio.c: abisa radio off|on, kept in settings; changing it reboots. */
bool tx_radio_off_load(void);
bool tx_radio_is_off(void);
int tx_radio_set(bool off);

/* audio_tx.c: LC3, the BIS streams and the TX thread */
int audio_tx_init(void);
struct bt_bap_stream *audio_tx_stream(uint8_t bis);
void audio_tx_lock(void *user);            /* engine port lock */
void audio_tx_unlock(void *user);
int audio_tx_encode(void *user, uint32_t ordinal, uint8_t bis, uint8_t *out, uint16_t len);
int audio_tx_send(void *user, const struct abisa_buf *sdus, uint8_t num_bis);
void audio_tx_set_signal(const struct abisa_signal *s);
void audio_tx_get_signal(struct abisa_signal *s);

/* pa_writer.c: crypto, PA data and the writer thread */
void pa_writer_lock(void);                 /* serializes PA parameter/enable and PA data writes */
void pa_writer_unlock(void);
int pa_writer_start(void);                 /* thread up, crypto init and KATs; returns their result */
bool pa_writer_can_sign(void);
const struct abisa_crypto *pa_writer_crypto(void);
int pa_writer_set_base(struct bt_le_ext_adv *adv, const uint8_t *svc_data, size_t len);
void pa_writer_run(void);                  /* the engine is ready: start processing */
int pa_writer_write(void *user, const uint8_t *ad, size_t len);
void pa_writer_wake(void *user);
uint32_t pa_writer_pa_len(void);           /* octets of the last PA data written */

#endif /* ABISA_TX_APP_H */
