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
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/sys/iterable_sections.h>
#include <zephyr/ztest.h>

#include "abisa_common.h"
#include "stubs.h"

struct bt_le_per_adv_sync {
	int dummy;
};

static struct bt_le_per_adv_sync dummy_pa_sync;
struct asst_gate_stubs g_gs;

void asst_gate_stubs_reset(void)
{
	struct bt_conn_cb *ccb = g_gs.conn_cb;
	struct bt_le_scan_cb *scb = g_gs.scan_cb;
	struct bt_bap_broadcast_assistant_cb *bcb = g_gs.bass_cb;

	memset(&g_gs, 0, sizeof(g_gs));
	g_gs.conn_cb = ccb;
	g_gs.scan_cb = scb;
	g_gs.bass_cb = bcb;
	g_gs.pa_sync = &dummy_pa_sync;
	g_gs.sync_state = ASST_STREAMING;
	g_gs.src.broadcast_id = 0x123456u;
	g_gs.src.pa_interval = 80u;
	g_gs.src.synced_mask = 0x01u;
}

void abisa_log(char side, const char *tag, const char *fmt, ...)
{
	ARG_UNUSED(side);
	ARG_UNUSED(tag);
	ARG_UNUSED(fmt);
}

enum asst_sync_state asst_sync_state(void)
{
	return g_gs.sync_state;
}

int asst_sync_start(void)
{
	g_gs.sync_start_calls++;
	return 0;
}

int asst_sync_buds_scan(bool on)
{
	g_gs.buds_scan_calls++;
	g_gs.last_buds_scan = on;
	return 0;
}

void asst_sync_scan_pause(void)
{
	g_gs.scan_pause_calls++;
}

void asst_sync_source(struct asst_source *out)
{
	*out = g_gs.src;
}

struct bt_le_per_adv_sync *asst_sync_pa(void)
{
	return g_gs.pa_sync;
}

int bt_addr_le_from_str(const char *str, const char *type, bt_addr_le_t *addr)
{
	unsigned int b[6];

	if (str == NULL || type == NULL || addr == NULL) {
		return -EINVAL;
	}
	if (sscanf(str, "%02x:%02x:%02x:%02x:%02x:%02x", &b[5], &b[4], &b[3], &b[2], &b[1],
		   &b[0]) != 6) {
		return -EINVAL;
	}
	for (int i = 0; i < 6; i++) {
		addr->a.val[i] = (uint8_t)b[i];
	}
	if (strcmp(type, "public") == 0) {
		addr->type = BT_ADDR_LE_PUBLIC;
	} else if (strcmp(type, "random") == 0) {
		addr->type = BT_ADDR_LE_RANDOM;
	} else {
		return -EINVAL;
	}
	return 0;
}

void bt_data_parse(struct net_buf_simple *ad, bool (*func)(struct bt_data *data, void *user_data),
		   void *user_data)
{
	while (ad->len > 1) {
		uint8_t len = net_buf_simple_pull_u8(ad);

		if (len == 0 || len > ad->len) {
			break;
		}
		struct bt_data d = {
			.type = net_buf_simple_pull_u8(ad),
			.data_len = (uint8_t)(len - 1u),
			.data = ad->data,
		};
		net_buf_simple_pull(ad, d.data_len);
		if (!func(&d, user_data)) {
			break;
		}
	}
}

int bt_le_scan_cb_register(struct bt_le_scan_cb *cb)
{
	g_gs.scan_cb = cb;
	return 0;
}

int bt_le_scan_start(const struct bt_le_scan_param *param, bt_le_scan_cb_t cb)
{
	ARG_UNUSED(param);
	ARG_UNUSED(cb);
	return 0;
}

int bt_le_scan_stop(void)
{
	return 0;
}

int bt_conn_le_create(const bt_addr_le_t *peer, const struct bt_conn_le_create_param *create_param,
		      const struct bt_le_conn_param *conn_param, struct bt_conn **conn)
{
	g_gs.create_calls++;
	bt_addr_le_copy(&g_gs.last_create_peer, peer);
	g_gs.last_create_timeout = create_param != NULL ? create_param->timeout : 0u;
	g_gs.last_create_interval = conn_param != NULL ? conn_param->interval_min : 0u;
	if (g_gs.create_err != 0) {
		return g_gs.create_err;
	}
	/* Real Zephyr allows at most 1 initiating bt_conn_le_create() at a time. */
	for (int i = 0; i < FAKE_CONN_MAX; i++) {
		if (g_gs.conns[i].initiating) {
			return -EALREADY;
		}
	}
	for (int i = 0; i < FAKE_CONN_MAX; i++) {
		if (!g_gs.conns[i].active && g_gs.conns[i].refs == 0) {
			g_gs.conns[i].active = true;
			g_gs.conns[i].initiating = true;
			g_gs.conns[i].disconnecting = false;
			g_gs.conns[i].refs = 1;
			bt_addr_le_copy(&g_gs.conns[i].dst, peer);
			g_gs.active_conn_refs++;
			*conn = &g_gs.conns[i];
			if (g_gs.on_create != NULL) {
				g_gs.on_create(&g_gs.conns[i]);
			}
			return 0;
		}
	}
	return -ENOMEM;
}

const bt_addr_le_t *bt_conn_get_dst(const struct bt_conn *conn)
{
	return &conn->dst;
}

struct bt_conn *bt_conn_ref(struct bt_conn *conn)
{
	if (conn != NULL) {
		zassert_true(conn->refs > 0, "bt_conn_ref on zero-ref conn");
		conn->refs++;
		g_gs.active_conn_refs++;
	}
	return conn;
}

void bt_conn_unref(struct bt_conn *conn)
{
	if (conn != NULL) {
		zassert_true(conn->refs > 0, "double bt_conn_unref on zero-ref conn");
		conn->refs--;
		g_gs.active_conn_refs--;
	}
}

int bt_conn_disconnect(struct bt_conn *conn, uint8_t reason)
{
	ARG_UNUSED(reason);
	if (conn == NULL) {
		return -ENOTCONN;
	}
	zassert_true(conn->refs > 0, "bt_conn_disconnect on freed conn");
	if (g_gs.disconnect_err != 0) {
		return g_gs.disconnect_err;
	}
	if (!conn->active) {
		return -ENOTCONN;
	}
	g_gs.disconnect_calls++;
	g_gs.last_disconnect_refs = conn->refs;
	conn->disconnecting = true;
	return 0;
}

int bt_conn_set_security(struct bt_conn *conn, bt_security_t sec)
{
	ARG_UNUSED(conn);
	ARG_UNUSED(sec);
	g_gs.security_calls++;
	return 0;
}

void bt_foreach_bond(uint8_t id, void (*func)(const struct bt_bond_info *info, void *user_data),
		     void *user_data)
{
	ARG_UNUSED(id);
	for (int i = 0; i < g_gs.n_bonds; i++) {
		struct bt_bond_info info = {0};

		bt_addr_le_copy(&info.addr, &g_gs.bonds[i]);
		func(&info, user_data);
	}
}

int bt_unpair(uint8_t id, const bt_addr_le_t *addr)
{
	ARG_UNUSED(id);
	ARG_UNUSED(addr);
	g_gs.unpair_calls++;
	g_gs.n_bonds = 0;
	return 0;
}

int bt_bap_broadcast_assistant_register_cb(struct bt_bap_broadcast_assistant_cb *cb)
{
	g_gs.bass_cb = cb;
	return 0;
}

int bt_bap_broadcast_assistant_discover(struct bt_conn *conn)
{
	ARG_UNUSED(conn);
	g_gs.discover_calls++;
	return 0;
}

int bt_bap_broadcast_assistant_add_src(struct bt_conn *conn,
				       const struct bt_bap_broadcast_assistant_add_src_param *param)
{
	ARG_UNUSED(conn);
	g_gs.add_src_calls++;
	g_gs.last_add_bis = param->subgroups[0].bis_sync;
	return g_gs.add_src_err;
}

int bt_bap_broadcast_assistant_read_recv_state(struct bt_conn *conn, uint8_t idx)
{
	ARG_UNUSED(conn);
	if (g_gs.read_busy > 0) {
		g_gs.read_busy--;
		return -EBUSY;
	}
	if (g_gs.read_calls < (int)ARRAY_SIZE(g_gs.read_idx)) {
		g_gs.read_idx[g_gs.read_calls] = idx;
	}
	g_gs.read_calls++;
	return 0;
}

int bt_bap_broadcast_assistant_mod_src(struct bt_conn *conn,
				       const struct bt_bap_broadcast_assistant_mod_src_param *param)
{
	int idx = (int)(conn - g_gs.conns);

	g_gs.mod_src_calls++;
	if (idx >= 0 && idx < FAKE_CONN_MAX) {
		g_gs.last_mod_bis[idx] = param->subgroups[0].bis_sync;
	}
	return 0;
}

int bt_le_per_adv_sync_transfer(const struct bt_le_per_adv_sync *per_adv_sync,
				const struct bt_conn *conn, uint16_t service_data)
{
	ARG_UNUSED(per_adv_sync);
	int idx = (int)(conn - g_gs.conns);

	g_gs.past_calls++;
	if (idx >= 0 && idx < FAKE_CONN_MAX) {
		g_gs.last_past_svc[idx] = service_data;
	}
	return g_gs.past_err;
}

int bt_conn_cb_register(struct bt_conn_cb *cb)
{
	g_gs.conn_cb = cb;
	return 0;
}

void fake_fire_connected(struct bt_conn *conn, uint8_t err)
{
	conn->initiating = false;
	if (err != 0) {
		conn->active = false;
	}
	if (g_gs.conn_cb != NULL && g_gs.conn_cb->connected != NULL) {
		g_gs.conn_cb->connected(conn, err);
	}
}

void fake_fire_disconnected(struct bt_conn *conn, uint8_t reason)
{
	conn->active = false;
	conn->initiating = false;
	conn->disconnecting = false;
	if (g_gs.conn_cb != NULL && g_gs.conn_cb->disconnected != NULL) {
		g_gs.conn_cb->disconnected(conn, reason);
	}
}

void fake_fire_security(struct bt_conn *conn, bt_security_t level, enum bt_security_err err)
{
	if (g_gs.conn_cb != NULL && g_gs.conn_cb->security_changed != NULL) {
		g_gs.conn_cb->security_changed(conn, level, err);
	}
}
