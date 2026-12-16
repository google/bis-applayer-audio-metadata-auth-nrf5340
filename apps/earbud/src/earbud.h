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
 * The abisa earbud app's internal interfaces.
 */
#ifndef EARBUD_H
#define EARBUD_H

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/bluetooth/iso.h>

/* Parsed LC3 codec parameters of one BIS (from the broadcast's BASE). */
struct eb_codec_cfg {
	uint8_t coding;
	uint32_t sr_hz;
	uint32_t dt_us;
	uint16_t octets;
	uint8_t blocks;
	uint8_t channels;
	uint32_t loc;
	bool has_loc;
};

/* A printf-like sink for status lines (the shell's print, for example). */
typedef void (*eb_print_fn)(void *ctx, const char *fmt, ...);

/* One log line: "<uptime ms> <side> <tag> <fields>" (docs/log_format.md). */
void eb_logc(char side, const char *tag, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
#define eb_log(tag, ...) eb_logc('E', tag, __VA_ARGS__)

/* LEDs 0..3 (DK LED1..LED4). */
int eb_led_init(void);
void eb_led_set(int led, bool on);
void eb_led_pulse(int led, int ms);
/* The LEDs lit now: bit i for LED i+1. */
uint32_t eb_led_lit(void);

/* bud.c: BASS server, PACS, PA sync and BIG sync, driven by logic/src/abisa_bud.c. */
int eb_bud_init(void);
int eb_adv_set(bool on);
bool eb_adv_on(void);
int eb_unpair(void);
void eb_bud_status(eb_print_fn print, void *ctx);

/* audio.c: decodes the lowest synced BIS with liblc3, USB audio and RTT ch1 stream. */
void eb_audio_init(void);
void eb_audio_start(const struct eb_codec_cfg *cfg);
void eb_audio_stop(void);
void eb_audio_sdu(const struct bt_iso_recv_info *info, const uint8_t *data, uint16_t len);
void eb_audio_stat_ms(uint32_t ms);
void eb_audio_status(eb_print_fn print, void *ctx);
int eb_stream_set(bool on);
bool eb_stream_on(void);
void eb_stream_stats(uint32_t *sent, uint32_t *dropped);

#endif /* EARBUD_H */
