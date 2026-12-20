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
 * The PA writer thread (docs/broadcaster.md). It makes
 * every PSA call of the broadcaster: the boot known-answer tests, the hash
 * of each window (AES-CMAC over 5 frames in payload version 1, salted SHA-256
 * over 10 in version 2) and the Ed25519 signature of each payload (the PSA
 * core isn't assumed thread-safe, and the TX thread must never wait for a
 * signature). It drives the writer side of the engine and writes the PA data:
 * the BASE, then the ABISA AD (up to 218 octets unchained in 1 AUX_SYNC_IND
 * alongside 37 octets of ExtHdr + Flags + 35-octet unencrypted BIGInfo ACAD;
 * 251 is the CONFIG_BT_CTLR_ADV_DATA_LEN_MAX SDC buffer cap per set, fitting
 * in 1 HCI command, where 219-251 octets would need an untested AUX_CHAIN_IND).
 */
#include <errno.h>
#include <string.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/gap.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>

#include "abisa_common.h"
#include "tx.h"

#define WRITER_STACK_SIZE 8192
/*
 * SDC per-set PA buffer cap (CONFIG_BT_CTLR_ADV_DATA_LEN_MAX; fits in 1 HCI
 * command whose PA fragment limit is 252). With 37 octets of AUX_SYNC_IND
 * header/ACAD overhead (1 ExtHdr Len/AdvMode + 1 Flags + 35 unencrypted
 * BIGInfo ACAD), up to 218 octets fit unchained (default 136 fits); 219-251
 * octets would need an untested AUX_CHAIN_IND.
 */
#define PA_DATA_MAX       251u

static struct abisa_psa psa;
static struct abisa_crypto ops;
static int crypto_err;
static bool can_sign;

static K_SEM_DEFINE(crypto_done, 0, 1);
static K_SEM_DEFINE(run_sem, 0, 1);
static K_SEM_DEFINE(wr_sem, 0, 1);
/* Guards pa_adv, base_ad, pa_len, and serializes PA data writes with PA interval changes. */
static K_MUTEX_DEFINE(pa_lock);

static struct bt_le_ext_adv *pa_adv;
static uint8_t base_ad[PA_DATA_MAX]; /* the BASE as an AD: length, Service Data 16, data */
static size_t base_ad_len;
static uint32_t pa_len;

static int no_cmac(void *ctx, const struct abisa_buf *parts, size_t n_parts,
		   uint8_t out[ABISA_V1_HASH_LEN])
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(parts);
	ARG_UNUSED(n_parts);
	ARG_UNUSED(out);
	return -1;
}

static int no_sha(void *ctx, const struct abisa_buf *parts, size_t n_parts,
		  uint8_t out[ABISA_V2_HASH_LEN])
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(parts);
	ARG_UNUSED(n_parts);
	ARG_UNUSED(out);
	return -1;
}

static int no_sign(void *ctx, const uint8_t *msg, size_t len, uint8_t sig[ABISA_SIG_LEN])
{
	ARG_UNUSED(ctx);
	ARG_UNUSED(msg);
	ARG_UNUSED(len);
	ARG_UNUSED(sig);
	return -1;
}

static void writer_thread(void *p1, void *p2, void *p3)
{
	int64_t deadline = ABISA_TX_NO_DEADLINE;

	ARG_UNUSED(p1);
	ARG_UNUSED(p2);
	ARG_UNUSED(p3);

	/* PSA init, signing key, known-answer tests: all in this thread. */
	crypto_err = abisa_common_crypto_init(&psa, &ops, true);
	/* Both hashes: "abisa proto" may switch the payload version while streaming. */
	can_sign = crypto_err == 0 && ops.cmac4 != NULL && ops.sha256_8 != NULL &&
		   ops.ed25519_sign != NULL;
	if (!can_sign) {
		/* Refuse to sign: the engine runs with hashing off. */
		ops.cmac4 = no_cmac;
		ops.sha256_8 = no_sha;
		ops.ed25519_sign = no_sign;
	}
	k_sem_give(&crypto_done);

	k_sem_take(&run_sem, K_FOREVER);
	for (;;) {
		k_timeout_t to = K_FOREVER;

		deadline = abisa_tx_process(&g_tx, tx_now_us());
		if (deadline != ABISA_TX_NO_DEADLINE) {
			int64_t d = deadline - tx_now_us();

			to = d > 0 ? K_USEC(d) : K_NO_WAIT;
		}
		(void)k_sem_take(&wr_sem, to);
	}
}

K_THREAD_DEFINE(wr_tid, WRITER_STACK_SIZE, writer_thread, NULL, NULL, NULL,
		CONFIG_ABISA_TX_WRITER_PRIO, 0, -1);

int pa_writer_start(void)
{
	k_thread_start(wr_tid);
	k_sem_take(&crypto_done, K_FOREVER);
	return crypto_err;
}

bool pa_writer_can_sign(void)
{
	return can_sign;
}

const struct abisa_crypto *pa_writer_crypto(void)
{
	return &ops;
}

void pa_writer_run(void)
{
	k_sem_give(&run_sem);
}

void pa_writer_wake(void *user)
{
	ARG_UNUSED(user);
	k_sem_give(&wr_sem);
}

void pa_writer_lock(void)
{
	k_mutex_lock(&pa_lock, K_FOREVER);
}

void pa_writer_unlock(void)
{
	k_mutex_unlock(&pa_lock);
}

uint32_t pa_writer_pa_len(void)
{
	uint32_t len;

	k_mutex_lock(&pa_lock, K_FOREVER);
	len = pa_len;
	k_mutex_unlock(&pa_lock);
	return len;
}

/* The deliberately malformed AD ("malformed trunc"): raw PA data over HCI. */
static int set_pa_raw(const uint8_t *abisa, size_t len)
{
	struct bt_hci_cp_le_set_per_adv_data *cp;
	struct net_buf *buf;
	uint8_t handle;
	int err;

	err = bt_hci_get_adv_handle(pa_adv, &handle);
	if (err != 0) {
		return err;
	}
	buf = bt_hci_cmd_create(BT_HCI_OP_LE_SET_PER_ADV_DATA,
				(uint8_t)(sizeof(*cp) + base_ad_len + len));
	if (buf == NULL) {
		return -ENOBUFS;
	}
	cp = net_buf_add(buf, sizeof(*cp));
	cp->handle = handle;
	cp->op = BT_HCI_LE_PER_ADV_OP_COMPLETE_DATA;
	cp->len = (uint8_t)(base_ad_len + len);
	net_buf_add_mem(buf, base_ad, base_ad_len);
	net_buf_add_mem(buf, abisa, len);
	return bt_hci_cmd_send_sync(BT_HCI_OP_LE_SET_PER_ADV_DATA, buf, NULL);
}

/* Engine port (writer thread, engine lock not held; acquires pa_lock). */
int pa_writer_write(void *user, const uint8_t *ad, size_t len)
{
	struct bt_data data[2];
	size_t n = 1;
	int err;

	ARG_UNUSED(user);
	k_mutex_lock(&pa_lock, K_FOREVER);
	if (pa_adv == NULL) {
		k_mutex_unlock(&pa_lock);
		return -ENODEV;
	}
	if (base_ad_len + len > PA_DATA_MAX) {
		k_mutex_unlock(&pa_lock);
		return -EMSGSIZE;
	}
	data[0] = (struct bt_data){
		.type = BT_DATA_SVC_DATA16,
		.data_len = (uint8_t)(base_ad_len - 2u),
		.data = &base_ad[2],
	};
	if (len >= 2u && (size_t)ad[0] + 1u == len) {
		data[1].type = ad[1];
		data[1].data_len = (uint8_t)(len - 2u);
		data[1].data = &ad[2];
		n = 2;
	} else if (len != 0u) {
		err = set_pa_raw(ad, len);
		goto done;
	}
	err = bt_le_per_adv_set_data(pa_adv, data, n);
done:
	if (err == 0) {
		pa_len = (uint32_t)(base_ad_len + len);
	}
	k_mutex_unlock(&pa_lock);
	if (err == 0) {
		abisa_led_pulse(1, 30);
	}
	return err;
}

int pa_writer_set_base(struct bt_le_ext_adv *adv, const uint8_t *svc_data, size_t len)
{
	if (len + 2u > PA_DATA_MAX) {
		return -EMSGSIZE;
	}
	k_mutex_lock(&pa_lock, K_FOREVER);
	base_ad[0] = (uint8_t)(len + 1u);
	base_ad[1] = BT_DATA_SVC_DATA16;
	memcpy(&base_ad[2], svc_data, len);
	base_ad_len = len + 2u;
	pa_adv = adv;
	k_mutex_unlock(&pa_lock);
	return pa_writer_write(NULL, NULL, 0); /* the BASE alone until the first payload */
}
