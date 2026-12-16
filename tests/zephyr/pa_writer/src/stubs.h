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
#ifndef PA_WRITER_STUBS_H
#define PA_WRITER_STUBS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/kernel.h>

struct pa_writer_stubs {
	int64_t now_us;
	int64_t process_next_deadline;
	int process_calls;

	int set_data_ret;
	int set_data_calls;
	size_t last_ad_count;
	uint8_t last_ad_types[2];
	uint8_t last_ad_lens[2];
	uint8_t last_ad_bytes[2][256];

	int get_handle_ret;
	uint8_t adv_handle;
	bool hci_alloc_fail;
	int hci_send_ret;
	int hci_send_calls;
	uint16_t last_hci_opcode;
	uint8_t last_hci_payload[270];
	uint16_t last_hci_len;

	int led_pulse_calls;
	int last_led;
};

extern struct pa_writer_stubs g_pw_stubs;
extern struct k_sem g_pw_process_sem;

void pa_writer_stubs_reset(void);

#endif /* PA_WRITER_STUBS_H */
