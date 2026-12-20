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
 * Shared pieces of the ABISA apps: crypto setup with boot self-tests, trusted
 * keys, the log line helper, and LEDs.
 */
#ifndef ABISA_COMMON_H
#define ABISA_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "abisa/abisa_crypto.h"
#include "abisa_crypto_psa.h"

/*
 * Initialize PSA and bind ops. With sign, the broadcaster's signing key is
 * imported (the ABISA test key when CONFIG_ABISA_TEST_KEY). Then run the
 * known-answer tests. Returns 0 if everything passed.
 */
int abisa_common_crypto_init(struct abisa_psa *psa, struct abisa_crypto *ops, bool sign);

/* Trusted public keys for the assistant. *n may be 0 ("not configured"). */
const uint8_t (*abisa_common_trusted_keys(size_t *n))[ABISA_KEY_LEN];

/* Boot banner, including the test-key warning when it applies. */
void abisa_common_banner(const char *app);

/* True when the ABISA test key is compiled in. */
bool abisa_common_test_key(void);

/* One log line: "<uptime ms> <side> <tag> <fields>" (docs/log_format.md), up to 199 characters. */
void abisa_log(char side, const char *tag, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));

/*
 * The same for the few lines that run longer (the assistant's STAT line), up
 * to 351 characters: call it from a thread with stack to spare.
 */
void abisa_log_long(char side, const char *tag, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));

/* Format bytes as hex into buf (2*len+1 octets). Returns buf. */
char *abisa_hex(char *buf, const uint8_t *p, size_t len);

/* LEDs 0..3 (DK LED1..LED4). */
int abisa_led_init(void);
void abisa_led_set(int led, bool on);
void abisa_led_pulse(int led, int ms);

#endif /* ABISA_COMMON_H */
