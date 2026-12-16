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
 * abisa txpower [<dBm> | default]: the radio's output power for everything the
 * broadcaster sends: the advertising set (extended and periodic advertising)
 * and the BIG. A new level is kept in settings (abisa/txpwr/dbm) for later
 * boots and goes live at once through the controller's vendor-specific Write
 * Tx Power Level command (CONFIG_BT_CTLR_TX_PWR_DYNAMIC_CONTROL on the network
 * core), per role, without restarting anything. Without a saved level the
 * build's CONFIG_ABISA_TX_POWER_DBM applies (+3 dBm, the nRF5340's most), and
 * "default" goes back to it. The controller takes the nearest level its radio
 * supports and reports the one it selected.
 */
#include <errno.h>
#include <string.h>

#include <zephyr/bluetooth/hci.h>
#include <zephyr/bluetooth/hci_vs.h>
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/byteorder.h>

#include "abisa_common.h"
#include "tx.h"

#define KEY "abisa/txpwr/dbm"

/* Handle types of the Write/Read Tx Power Level commands: the advertising set is Zephyr's
 * BT_HCI_VS_LL_HANDLE_TYPE_ADV; the SoftDevice Controller adds 0x04 for the ISO broadcaster
 * (its BIGs, whatever the handle). */
#define HANDLE_TYPE_ADV 0x00u
#define HANDLE_TYPE_BIG 0x04u

/* Serializes tx_power_change() across save and apply (lock order:
 * txp_cfg_lock -> txp_lock -> pa_writer_lock). */
static K_MUTEX_DEFINE(txp_cfg_lock);
static K_MUTEX_DEFINE(txp_lock);
static int8_t active_dbm = CONFIG_ABISA_TX_POWER_DBM; /* active target for this boot */
static bool have_saved;
static bool adv_ready; /* the advertising set exists */
static bool big_ready; /* the BIG is up */

static bool valid(int32_t dbm)
{
	return dbm >= TX_POWER_MIN_DBM && dbm <= TX_POWER_MAX_DBM;
}

static int txp_set(const char *key, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	int8_t v = 0;

	if (strcmp(key, "dbm") != 0) {
		return -ENOENT;
	}
	if (len == sizeof(v) && read_cb(cb_arg, &v, sizeof(v)) == sizeof(v) && valid(v)) {
		k_mutex_lock(&txp_lock, K_FOREVER);
		active_dbm = v;
		have_saved = true;
		k_mutex_unlock(&txp_lock);
	}
	return 0;
}

SETTINGS_STATIC_HANDLER_DEFINE(abisa_txpwr, "abisa/txpwr", NULL, txp_set, NULL, NULL);

static int8_t requested_locked(void)
{
	return active_dbm;
}

int8_t tx_power_requested(void)
{
	int8_t dbm;

	k_mutex_lock(&txp_lock, K_FOREVER);
	dbm = requested_locked();
	k_mutex_unlock(&txp_lock);
	return dbm;
}

bool tx_power_saved(void)
{
	bool saved;

	k_mutex_lock(&txp_lock, K_FOREVER);
	saved = have_saved;
	k_mutex_unlock(&txp_lock);
	return saved;
}

void tx_power_load(void)
{
	/* A store that can't be read leaves the build's level; resume.c deals with the store. */
	if (settings_subsys_init() == 0) {
		(void)settings_load_subtree("abisa/txpwr");
	}
	k_mutex_lock(&txp_lock, K_FOREVER);
	abisa_log('T', "INF", "kind=tx_power dbm=%d src=%s", requested_locked(),
		 have_saved ? "saved" : "build");
	k_mutex_unlock(&txp_lock);
}

static uint16_t role_handle(uint8_t type, int *err)
{
	uint8_t h = 0;

	*err = 0;
	if (type == HANDLE_TYPE_ADV) {
		*err = tx_adv_hci_handle(&h);
	}
	return h;
}

static int vs_write(uint8_t type, int8_t dbm, int8_t *selected)
{
	struct bt_hci_cp_vs_write_tx_power_level *cp;
	struct bt_hci_rp_vs_write_tx_power_level *rp;
	struct net_buf *buf, *rsp = NULL;
	uint16_t handle;
	int err;

	handle = role_handle(type, &err);
	if (err != 0) {
		return err;
	}
	buf = bt_hci_cmd_create(BT_HCI_OP_VS_WRITE_TX_POWER_LEVEL, sizeof(*cp));
	if (buf == NULL) {
		return -ENOBUFS;
	}
	cp = net_buf_add(buf, sizeof(*cp));
	cp->handle_type = type;
	cp->handle = sys_cpu_to_le16(handle);
	cp->tx_power_level = dbm;
	err = bt_hci_cmd_send_sync(BT_HCI_OP_VS_WRITE_TX_POWER_LEVEL, buf, &rsp);
	if (err != 0) {
		return err;
	}
	if (rsp == NULL) {
		return -EIO;
	}
	if (rsp->len < sizeof(*rp)) {
		net_buf_unref(rsp);
		return -EIO;
	}
	rp = (void *)rsp->data;
	*selected = rp->selected_tx_power;
	net_buf_unref(rsp);
	return 0;
}

static int vs_read(uint8_t type, int8_t *dbm)
{
	struct bt_hci_cp_vs_read_tx_power_level *cp;
	struct bt_hci_rp_vs_read_tx_power_level *rp;
	struct net_buf *buf, *rsp = NULL;
	uint16_t handle;
	int err;

	handle = role_handle(type, &err);
	if (err != 0) {
		return err;
	}
	buf = bt_hci_cmd_create(BT_HCI_OP_VS_READ_TX_POWER_LEVEL, sizeof(*cp));
	if (buf == NULL) {
		return -ENOBUFS;
	}
	cp = net_buf_add(buf, sizeof(*cp));
	cp->handle_type = type;
	cp->handle = sys_cpu_to_le16(handle);
	err = bt_hci_cmd_send_sync(BT_HCI_OP_VS_READ_TX_POWER_LEVEL, buf, &rsp);
	if (err != 0) {
		return err;
	}
	if (rsp == NULL) {
		return -EIO;
	}
	if (rsp->len < sizeof(*rp)) {
		net_buf_unref(rsp);
		return -EIO;
	}
	rp = (void *)rsp->data;
	*dbm = rp->tx_power_level;
	net_buf_unref(rsp);
	return 0;
}

static void log_apply(int8_t dbm, const char *src, const char *to, int err, int8_t sel)
{
	if (err == 0) {
		abisa_log('T', "INF", "kind=tx_power dbm=%d src=%s to=%s sel=%d err=0", dbm, src, to,
			 sel);
	} else {
		abisa_log('T', "INF", "kind=tx_power dbm=%d src=%s to=%s sel=- err=%d", dbm, src, to,
			 err);
	}
}

/* With txp_lock held: one role, if it exists. */
static int apply_locked(uint8_t type, const char *src, int8_t *sel)
{
	bool ready = type == HANDLE_TYPE_ADV ? adv_ready : big_ready;
	int8_t dbm = requested_locked();
	int err;

	*sel = 0;
	if (!ready) {
		return -EAGAIN;
	}
	err = vs_write(type, dbm, sel);
	log_apply(dbm, src, type == HANDLE_TYPE_ADV ? "adv" : "big", err, *sel);
	return err;
}

static const char *src_locked(void)
{
	return have_saved ? "saved" : "build";
}

void tx_power_adv_ready(void)
{
	int8_t sel;

	k_mutex_lock(&txp_lock, K_FOREVER);
	adv_ready = true;
	(void)apply_locked(HANDLE_TYPE_ADV, src_locked(), &sel);
	k_mutex_unlock(&txp_lock);
}

void tx_power_big_ready(void)
{
	int8_t sel;

	k_mutex_lock(&txp_lock, K_FOREVER);
	big_ready = true;
	(void)apply_locked(HANDLE_TYPE_BIG, src_locked(), &sel);
	k_mutex_unlock(&txp_lock);
}

int tx_power_change(int8_t dbm, bool to_default, struct tx_power_result *res)
{
	const char *src = to_default ? "default" : "cmd";
	int err;

	memset(res, 0, sizeof(*res));
	if (!to_default && !valid(dbm)) {
		res->adv_err = res->big_err = -EINVAL;
		return -EINVAL;
	}
	/* txp_cfg_lock serializes concurrent tx_power_change() calls; save outside txp_lock so an
	 * NVS garbage collection (about 90ms, see resume.c) does not stall the other txp_lock
	 * users: status reads, tx_power_adv_ready() and tx_power_big_ready(). */
	k_mutex_lock(&txp_cfg_lock, K_FOREVER);
	if (to_default) {
		err = settings_delete(KEY);
	} else {
		err = settings_save_one(KEY, &dbm, sizeof(dbm));
	}
	k_mutex_lock(&txp_lock, K_FOREVER);
	/* This boot takes the new level even if saving it fails; have_saved reflects flash. */
	active_dbm = to_default ? (int8_t)CONFIG_ABISA_TX_POWER_DBM : dbm;
	if (err == 0) {
		have_saved = !to_default;
	}
	res->dbm = requested_locked();
	res->adv_err = apply_locked(HANDLE_TYPE_ADV, src, &res->adv_dbm);
	res->big_err = apply_locked(HANDLE_TYPE_BIG, src, &res->big_dbm);
	k_mutex_unlock(&txp_lock);
	k_mutex_unlock(&txp_cfg_lock);
	if (err != 0) {
		abisa_log('T', "ERR", "what=tx_power_save err=%d dbm=%d", err, res->dbm);
	}
	return err;
}

void tx_power_read(struct tx_power_result *res)
{
	memset(res, 0, sizeof(*res));
	k_mutex_lock(&txp_lock, K_FOREVER);
	res->dbm = requested_locked();
	res->adv_err = adv_ready ? vs_read(HANDLE_TYPE_ADV, &res->adv_dbm) : -EAGAIN;
	res->big_err = big_ready ? vs_read(HANDLE_TYPE_BIG, &res->big_dbm) : -EAGAIN;
	k_mutex_unlock(&txp_lock);
}
