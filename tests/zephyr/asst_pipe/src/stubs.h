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
 */
#ifndef ASST_PIPE_STUBS_H
#define ASST_PIPE_STUBS_H

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/kernel.h>

#include "abisa/abisa_crypto.h"

struct asst_pipe_stubs {
	int64_t pa_synced_at_ms;
	bool deauth;

	int payload_calls;
	bool last_fully_verified;
	bool last_tampered;

	int credit_calls;     /* asst_gate_credit(): the version 2 coverage credit */
	uint8_t last_credit;
	uint8_t min_credit;   /* 0xff before any */

	int alert_calls;
	int tick_calls;
	int stat_calls;
	int trc_calls;
	char last_stat_line[352];

	bool led_on[4];
	int led_pulses[4];

	bool hold_tick; /* pause asst_thread inside asst_gate_tick() without k_sched_lock() */
};

extern struct asst_pipe_stubs g_rx_stubs;
extern struct abisa_crypto g_rx_test_crypto;
extern struct k_sem g_rx_payload_sem;
extern struct k_sem g_rx_alert_sem;
extern struct k_sem g_rx_credit_out_sem; /* given when the credit reaches 0 */
extern struct k_sem g_rx_tick_sem;
extern struct k_sem g_rx_paused_sem;
extern struct k_sem g_rx_resume_sem;

void asst_pipe_stubs_reset(void);

#endif /* ASST_PIPE_STUBS_H */
