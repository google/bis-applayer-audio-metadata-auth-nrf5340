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
#include <errno.h>
#include <stdarg.h>
#include <string.h>

#include <zephyr/net_buf.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/reboot.h>

#include "abisa_common.h"
#include "stubs.h"

struct bt_bap_base {
	int dummy;
};

static const struct bt_bap_base dummy_base;
struct asst_sync_stubs g_ss;

void asst_sync_stubs_reset(void)
{
	struct bt_le_scan_cb *scb = g_ss.scan_cb;
	struct bt_le_per_adv_sync_cb *pcb = g_ss.pa_cb;

	memset(&g_ss, 0, sizeof(g_ss));
	g_ss.scan_cb = scb;
	g_ss.pa_cb = pcb;
	g_ss.base_bis_indexes = 0x01u;
}

void abisa_log(char side, const char *tag, const char *fmt, ...)
{
	if (side == 'A' && tag != NULL && strcmp(tag, "SYNC") == 0) {
		va_list ap;

		va_start(ap, fmt);
		vsnprintk(g_ss.last_sync_log, sizeof(g_ss.last_sync_log), fmt, ap);
		va_end(ap);
		if (strstr(g_ss.last_sync_log, "act=reboot") != NULL) {
			strncpy(g_ss.last_reboot_log, g_ss.last_sync_log,
				sizeof(g_ss.last_reboot_log) - 1u);
			g_ss.last_reboot_log[sizeof(g_ss.last_reboot_log) - 1u] = '\0';
		}
	}
}

void asst_sync_reboot(void)
{
	g_ss.reboot_calls++;
}

void abisa_led_set(int led, bool on)
{
	ARG_UNUSED(led);
	ARG_UNUSED(on);
}

void asst_pipe_stream_start(const struct abisa_stream *s)
{
	g_ss.stream_start_calls++;
	g_ss.last_stream = *s;
}

void asst_pipe_stream_stop(void)
{
	g_ss.stream_stop_calls++;
}

void asst_pipe_pa(const uint8_t *data, uint16_t len)
{
	ARG_UNUSED(data);
	ARG_UNUSED(len);
	g_ss.pipe_pa_calls++;
}

void asst_pipe_sdu(uint8_t bis, const struct bt_iso_recv_info *info, const uint8_t *data,
		 uint16_t len)
{
	ARG_UNUSED(bis);
	ARG_UNUSED(info);
	ARG_UNUSED(data);
	ARG_UNUSED(len);
	g_ss.pipe_sdu_calls++;
}

void asst_gate_source(bool have)
{
	g_ss.gate_source_calls++;
	g_ss.last_gate_source = have;
}

bool asst_gate_creating(void)
{
	return g_ss.gate_creating;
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
	g_ss.scan_cb = cb;
	return 0;
}

int bt_le_scan_start(const struct bt_le_scan_param *param, bt_le_scan_cb_t cb)
{
	ARG_UNUSED(cb);
	g_ss.scan_start_calls++;
	if (param != NULL) {
		g_ss.last_scan_param = *param;
	}
	if (g_ss.scan_start_err_once != 0) {
		int e = g_ss.scan_start_err_once;

		g_ss.scan_start_err_once = 0;
		return e;
	}
	return g_ss.scan_start_err;
}

int bt_le_scan_stop(void)
{
	g_ss.scan_stop_calls++;
	return 0;
}

int bt_le_per_adv_sync_cb_register(struct bt_le_per_adv_sync_cb *cb)
{
	g_ss.pa_cb = cb;
	return 0;
}

int bt_le_per_adv_sync_create(const struct bt_le_per_adv_sync_param *param,
			      struct bt_le_per_adv_sync **out_sync)
{
	g_ss.pa_create_calls++;
	if (g_ss.pa_create_err != 0) {
		return g_ss.pa_create_err;
	}
	g_ss.fake_pa.active = true;
	*out_sync = &g_ss.fake_pa;
	if (g_ss.on_pa_create != NULL) {
		g_ss.on_pa_create(&g_ss.fake_pa, param);
	}
	return 0;
}

int bt_le_per_adv_sync_delete(struct bt_le_per_adv_sync *per_adv_sync)
{
	bool was_active = per_adv_sync != NULL && per_adv_sync->active;

	if (per_adv_sync != NULL) {
		per_adv_sync->active = false;
	}
	g_ss.pa_delete_calls++;
	if (was_active && g_ss.pa_cb != NULL && g_ss.pa_cb->term != NULL) {
		struct bt_le_per_adv_sync_term_info tinfo = {
			.reason = BT_HCI_ERR_LOCALHOST_TERM_CONN,
		};

		g_ss.pa_cb->term(per_adv_sync, &tinfo);
	}
	return 0;
}

struct bt_le_per_adv_sync *bt_le_per_adv_sync_lookup_addr(const bt_addr_le_t *adv_addr, uint8_t sid)
{
	ARG_UNUSED(adv_addr);
	ARG_UNUSED(sid);
	return NULL;
}

const struct bt_bap_base *bt_bap_base_get_base_from_ad(const struct bt_data *ad)
{
	ARG_UNUSED(ad);
	return &dummy_base;
}

int bt_bap_base_get_bis_indexes(const struct bt_bap_base *base, uint32_t *bis_indexes)
{
	ARG_UNUSED(base);
	*bis_indexes = g_ss.base_bis_indexes;
	return 0;
}

int bt_iso_big_sync(struct bt_le_per_adv_sync *sync, struct bt_iso_big_sync_param *param,
		    struct bt_iso_big **out_big)
{
	ARG_UNUSED(sync);
	g_ss.big_sync_calls++;
	if (g_ss.big_sync_err != 0) {
		return g_ss.big_sync_err;
	}
	g_ss.fake_big.active = true;
	g_ss.fake_big.num_bis = param->num_bis;
	g_ss.fake_big.chans = param->bis_channels;
	*out_big = &g_ss.fake_big;
	if (g_ss.on_big_sync != NULL) {
		g_ss.on_big_sync(&g_ss.fake_big);
	}
	return 0;
}

int bt_iso_big_terminate(struct bt_iso_big *big)
{
	bool was_active = big != NULL && big->active;

	if (big != NULL) {
		big->active = false;
	}
	g_ss.big_term_calls++;
	/* Match NCS v2.9.0 iso.c: synchronous disconnect (BT_HCI_ERR_LOCALHOST_TERM_CONN, 0x16)
	 * during bt_iso_big_terminate(). */
	if (was_active && big->chans != NULL) {
		for (uint8_t i = 0; i < big->num_bis; i++) {
			if (big->chans[i] != NULL && big->chans[i]->ops != NULL &&
			    big->chans[i]->ops->disconnected != NULL) {
				big->chans[i]->ops->disconnected(big->chans[i],
								 BT_HCI_ERR_LOCALHOST_TERM_CONN);
			}
		}
	}
	return 0;
}

int bt_hci_cmd_send_sync(uint16_t opcode, struct net_buf *buf, struct net_buf **rsp)
{
	ARG_UNUSED(opcode);
	ARG_UNUSED(buf);
	if (rsp != NULL) {
		*rsp = NULL;
	}
	return g_ss.hci_err;
}
