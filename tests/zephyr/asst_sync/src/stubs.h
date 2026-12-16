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
#ifndef ASST_SYNC_STUBS_H
#define ASST_SYNC_STUBS_H

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/bluetooth/audio/bap.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/iso.h>

#include "asst.h"

struct bt_le_per_adv_sync {
	bool active;
};

struct bt_iso_big {
	bool active;
	uint8_t num_bis;
	struct bt_iso_chan **chans;
};

struct asst_sync_stubs {
	struct bt_le_scan_cb *scan_cb;
	struct bt_le_per_adv_sync_cb *pa_cb;

	int scan_start_calls;
	int scan_stop_calls;
	int scan_start_err;
	int scan_start_err_once;
	struct bt_le_scan_param last_scan_param;
	bool gate_creating;

	struct bt_le_per_adv_sync fake_pa;
	int pa_create_calls;
	int pa_create_err;
	void (*on_pa_create)(struct bt_le_per_adv_sync *sync,
			     const struct bt_le_per_adv_sync_param *param);
	int pa_delete_calls;

	uint32_t base_bis_indexes;

	struct bt_iso_big fake_big;
	int big_sync_calls;
	int big_sync_err;
	void (*on_big_sync)(struct bt_iso_big *big);
	int big_term_calls;

	int hci_err;
	int reboot_calls;
	char last_sync_log[160];
	char last_reboot_log[160];

	int stream_start_calls;
	struct abisa_stream last_stream;
	int stream_stop_calls;
	int pipe_pa_calls;
	int pipe_sdu_calls;
	int gate_source_calls;
	bool last_gate_source;
};

extern struct asst_sync_stubs g_ss;

void asst_sync_stubs_reset(void);

#endif /* ASST_SYNC_STUBS_H */
