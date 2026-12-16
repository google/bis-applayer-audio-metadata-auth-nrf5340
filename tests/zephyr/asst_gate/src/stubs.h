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
#ifndef ASST_GATE_STUBS_H
#define ASST_GATE_STUBS_H

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/bluetooth/audio/bap.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>

#include "asst.h"

#define FAKE_CONN_MAX 4

struct bt_conn {
	bt_addr_le_t dst;
	int refs;
	bool active;
	bool initiating;
	bool disconnecting;
};

struct asst_gate_stubs {
	struct asst_source src;
	enum asst_sync_state sync_state;
	struct bt_le_per_adv_sync *pa_sync;
	int sync_start_calls;
	int buds_scan_calls;
	bool last_buds_scan;
	int scan_pause_calls;

	struct bt_conn conns[FAKE_CONN_MAX];
	int active_conn_refs;
	int create_calls;
	int create_err;
	void (*on_create)(struct bt_conn *conn);
	uint16_t last_create_timeout;
	uint16_t last_create_interval; /* x 1.25ms */
	bt_addr_le_t last_create_peer;

	int disconnect_calls;
	int disconnect_err;
	int last_disconnect_refs;
	int unpair_calls;
	int security_calls;
	int discover_calls;

	int add_src_calls;
	int add_src_err;
	uint32_t last_add_bis;
	int mod_src_calls;
	uint32_t last_mod_bis[FAKE_CONN_MAX];
	int past_calls;
	int past_err; /* returned by the PA sync transfer */
	uint16_t last_past_svc[FAKE_CONN_MAX];
	int read_calls;
	int read_busy; /* the next reads return -EBUSY */
	uint8_t read_idx[8];

	int n_bonds;
	bt_addr_le_t bonds[2];

	struct bt_conn_cb *conn_cb;
	struct bt_le_scan_cb *scan_cb;
	struct bt_bap_broadcast_assistant_cb *bass_cb;
};

extern struct asst_gate_stubs g_gs;

void asst_gate_stubs_reset(void);
void fake_fire_connected(struct bt_conn *conn, uint8_t err);
void fake_fire_disconnected(struct bt_conn *conn, uint8_t reason);
void fake_fire_security(struct bt_conn *conn, bt_security_t level, enum bt_security_err err);

#endif /* ASST_GATE_STUBS_H */
