# BIS Isochronous PDU & Host Status Behavior (nRF5340: SoftDevice Controller vs Zephyr LL)

How the 2 BLE controllers in **nRF Connect SDK v2.9.0** for **nRF5340 DK** handle BIS empty/padding
PDUs, 0-length SDUs, CRC misses, and sequence gaps. Also covers how they map through the Zephyr Host
to `bt_iso_recv_info` and ABISA's assistant.

Provenance tags:

- **`[measured]`** — measured over the air between 2 nRF5340 DKs running minimal `bt_iso` TX/RX
  probes on NCS v2.9.0.

- **`[from code]`** — verified in the NCS v2.9.0 source tree (`zephyr/` and `nrf/`).

- **`[from docs]`** — Nordic SoftDevice Controller docs (`nrfxlib/softdevice_controller/`) or
  Bluetooth Core Spec (Vol 6, Part B & Part G).

---

## 1. Summary Matrix (Unframed BIS)

| Scenario | SoftDevice Controller (`SDC`, `CONFIG_BT_LL_SOFTDEVICE=y`) | Zephyr Link Layer (`Zephyr LL`, `CONFIG_BT_LL_SW_SPLIT=y`) |
| :--- | :--- | :--- |
| **1. TX with no SDU from host** | Sends 0-length BIS PDU with **`LLID = 0b01` (padding), `Length = 0`** every subevent `[from docs + measured]` | Sends 0-length BIS PDU with **`LLID = 0b01`** (unframed) or **`LLID = 0b10`** (framed), `Length = 0` `[from code + measured]` |
| **2a. RX: Padding-only SDU (`LLID = 0b01`, `len = 0`)** | HCI `0b10` → **`BT_ISO_FLAGS_LOST`, `len = 0`** (`0x0c` with TS) `[measured]` | HCI `0b01` → **`BT_ISO_FLAGS_ERROR`, `len = 0`** (`0x0a` with TS) `[measured + from code]` |
| **2b. RX: Explicit 0-byte SDU (`LLID = 0b00`, `len = 0`)** | HCI `0b00` → **`BT_ISO_FLAGS_VALID`, `len = 0`** (`0x09` with TS) `[measured + from docs]` | HCI `0b01` → **`BT_ISO_FLAGS_ERROR`, `len = 0`** (`0x0a` with TS) `[from code]` |
| **2c. RX: No CRC-valid PDU in any subevent** | HCI `0b10` → **`BT_ISO_FLAGS_LOST`, `len = 0`** (`0x0c` with TS) `[measured + from docs]` | HCI `0b01` → **`BT_ISO_FLAGS_ERROR`, `len = 0`** unframed (`0b01` 1st missed event, then `0b10` while spooling when framed) `[from code]` |
| **2d. RX: Skipped payloads (sequence gap)** | HCI `0b10` → **`BT_ISO_FLAGS_LOST`, `len = 0`** (1 per missed interval; 0 `seq_num` gaps) `[measured]` | LLL event skip: **`0b01` / `ERROR`, `len = 0`**. ISOAL `payload_number` gap: **dropped silently** if unframed `pdus_per_sdu == 1`, else **`0b10` / `LOST`, `len = 0`** `[from code]` |

---

## 2. Zephyr Host HCI-to-Callback Mapping `[from code]`

Both controllers feed `bt_iso_recv()` in `zephyr/subsys/bluetooth/host/iso.c:623-637`:

| HCI `Packet_Status_Flag` | HCI Constant | `bt_iso_recv_info.flags` | `flags` + `BT_ISO_FLAGS_TS` (`0x08`) | `net_buf->len` |
| :--- | :--- | :--- | :--- | :--- |
| `0b00` | `BT_ISO_DATA_VALID` | `BT_ISO_FLAGS_VALID` (`0x01`) | `0x09` | `ISO_SDU_Length` (`0..Max_SDU`) |
| `0b01` | `BT_ISO_DATA_INVALID` | `BT_ISO_FLAGS_ERROR` (`0x02`) | `0x0a` | `ISO_SDU_Length` (`0` on BIS error/padding) |
| `0b10` | `BT_ISO_DATA_NOP` | `BT_ISO_FLAGS_LOST` (`0x04`) | `0x0c` | Forced to `0` |

---

## 3. Broadcaster Behavior (TX)

### 3.1 When the host supplies no SDU

- **SDC (`LLID = 0b01, Length = 0` padding)** `[from docs + measured]`:
  `nrfxlib/softdevice_controller/doc/isochronous_channels.rst:195-196` notes SDC sends NULL data
  every ISO event when host SDUs are missing (Core Spec Vol 6 Part B §4.4.6.5 / Part G §2.1).
  Measured with `sent = 0`: SDC RX synced immediately and reported `444 / 444` `BT_ISO_FLAGS_LOST`
  (`0x0c`, `len = 0`); explicit 0-byte SDUs reported `408 / 416` `BT_ISO_FLAGS_VALID` (`0x09`,
  `len = 0`).

- **Zephyr LL (`LLID = 0b01` unframed / `0b10` framed, `Length = 0`)** `[from code + measured]`:
  `lll_adv_iso.c:295-299,656-661` builds empty PDUs with `PDU_BIS_LLID_START_CONTINUE` (`0x01`)
  when unframed or `PDU_BIS_LLID_FRAMED` (`0x02`) when framed:
  ```c
  pdu = radio_pkt_empty_get();
  pdu->ll_id = lll->framing ? PDU_BIS_LLID_FRAMED : PDU_BIS_LLID_START_CONTINUE;
  pdu->len = 0U;
  ```
  Measured with `sent = 0`: both SDC RX (`440 / 440` `LOST`) and Zephyr LL RX (`407 / 407` `ERROR`)
  synced immediately.

### 3.2 Broadcaster `seq_num` / time-of-arrival difference `[from code + measured]`

- **SDC:** `bt_iso_chan_send()` / `bt_bap_stream_send()` with `seq_num = 0` and no timestamp queues
  SDUs in time-of-arrival order even hundreds of events after `BIG Create`.

- **Zephyr LL:** Without `CONFIG_BT_CTLR_ISOAL_PSN_IGNORE=y`, `hci.c:6012` sets
  `target_event = pkt_seq_num` and `lll_adv_iso.c:273-280` flushes past-due nodes, keeping `0b01`
  padding on air. Either enable `CONFIG_BT_CTLR_ISOAL_PSN_IGNORE=y` or supply event-aligned
  monotonic `seq_num` values (e.g. via `bt_iso_chan_get_tx_sync()`).

---

## 4. Synchronized Receiver Behavior (RX)

### 4.1 Critical Zephyr LL BIS RX catch: `lll_sync_iso.c` drops all 0-length PDUs `[from code + measured]`

While `isoal.c` handles padding (`0b01 → LOST`, lines 938–939) and explicit 0-length SDUs
(`0b00 → VALID len=0`, line 657) on **CIS RX**, on **BIS RX** `isr_rx()` in
`zephyr/subsys/bluetooth/controller/ll_sw/nordic/lll/lll_sync_iso.c:657` gates saving any CRC-valid
PDU on `pdu->len != 0`:

```c
if ((lll->bis_curr == sync_stream->bis_index) && pdu->len &&
    !lll->payload[bis_idx][payload_index]) {
```

So for **every** 0-length BIS PDU (`0b01`, `0b00`, or `0b10`):

1. `crc_ok` still keeps the BIG synced, but `lll->payload[...]` stays `NULL`.

2. `isr_rx_done()` (`:1192-1215`) calls `isr_rx_iso_data_invalid()` (`:1373-1395`), enqueueing a
   synthetic `ISOAL_PDU_STATUS_ERRORS` PDU (`len = 0`).

3. In `isoal_rx_unframed_consume()` (`isoal.c:934-939`), `else if (err)` wins over
   `only_padding && !err`, so `hci_driver.c:204-262` emits HCI `0b01` → **`BT_ISO_FLAGS_ERROR`,
   `len = 0`** (`0x0a` with TS).

### 4.2 Per-case breakdown (`2a`–`2d`)

- **`2a` — Padding-only SDU (`LLID = 0b01, len = 0`):** SDC emits **`LOST`** (`444/444` vs SDC TX,
  `440/440` vs Zephyr LL TX); Zephyr LL emits **`ERROR`** (`407/407`, `isoal.c:938` unreachable on
  BIS RX).

- **`2b` — Explicit 0-byte SDU (`LLID = 0b00, len = 0`):** SDC emits **`VALID, len = 0`**
  (`408/416`; other 8 were `10ms` TX jitter padding slots); Zephyr LL emits **`ERROR, len = 0`**
  (`lll_sync_iso.c:657` ignores `pdu->ll_id`).

- **`2c` — No CRC-valid PDU in any subevent:** SDC emits **`LOST`** (`95` callbacks after TX
  `cpunet` halt until Connection Timeout (`0x08`); `DRGN-23420` reserves `0b01` for invalid/partial fragments).
  Zephyr LL emits **`ERROR`** unframed, or `ERROR` on 1st missed event then `LOST` while spooling
  when framed (`isoal.c:1364-1391`).

- **`2d` — Skipped payloads:** SDC synthesizes 1 **`LOST`** callback per missed interval (`0`
  `seq_num` gaps, verified with `seq_num += 5`). Zephyr LL emits **`ERROR`** on LLL event skips
  (`lll_sync_iso.c:1166-1230`), **drops silently** on unframed 1-PDU-per-SDU ISOAL gaps
  (`isoal.c:808`), and emits **`LOST`** mid-SDU (`pdus_per_sdu > 1`) or framed (`isoal.c:1029-1066`).

---

## 5. 2-DK Hardware Measurements `[measured]`

Config: 2 nRF5340 DKs (`--sysbuild`, NCS v2.9.0; SDC `CONFIG_BT_LL_SOFTDEVICE=y` vs Zephyr LL
`CONFIG_BT_LL_SW_SPLIT=y`), `num_bis = 1`, `10ms` ISO interval, `bn = 1`, `nse = 4`, `irc = 3`,
`pto = 1`, `max_pdu = 40`, unframed, `2M PHY`, `100ms` PA interval, `4.0 s` sync timeout.

| Run | TX | RX | Stimulus | Callbacks | `VALID, len=0` (`0x09`) | `VALID, len=4` (`0x09`) | `ERROR, len=0` (`0x0a`) | `LOST, len=0` (`0x0c`) | `seq_num` gaps |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1a | SDC | SDC | BIG, no SDUs (`sent = 0`) | `444` | `0` | `0` | `0` | **`444`** | `0` |
| 1b | SDC | SDC | Explicit 0-byte SDUs | `416` | **`408`** | `0` | `0` | `8` | `0` |
| 1c | SDC | SDC | 4-byte SDUs + `seq_num += 5` | `464` | `0` | `455` | `0` | `9` | `0` |
| 1d | SDC | SDC | TX `cpunet` halted mid-BIG | `109` (`95` post-SDU) | `0` | `0` | `0` | **`95`** | `0` |
| 2 | Zephyr LL | SDC | BIG, no SDUs (`sent = 0`) | `440` | `0` | `0` | `0` | **`440`** | `0` |
| 3 | Zephyr LL | Zephyr LL | BIG, no SDUs (`sent = 0`) | `407` | `0` | `0` | **`407`** | `0` | `0` |

First 5 callbacks on **Zephyr LL → Zephyr LL** (Run 3):

```text
RX_SAMPLE idx=1 seq=0 flags=0x0a len=0 ts=453308
RX_SAMPLE idx=2 seq=1 flags=0x0a len=0 ts=463308
RX_SAMPLE idx=3 seq=2 flags=0x0a len=0 ts=473308
RX_SAMPLE idx=4 seq=3 flags=0x0a len=0 ts=483308
RX_SAMPLE idx=5 seq=4 flags=0x0a len=0 ts=493308
```

---

## 6. Implications for ABISA and Other LE Audio Receivers

1. **Map both `BT_ISO_FLAGS_LOST (0x04)` (HCI `0b10`) and `BT_ISO_FLAGS_ERROR (0x02)` (HCI `0b01`)
   to lost/non-frame slots** (`apps/assistant/src/asst_pipe.c`, `handle_sdu()`):
   ```c
   if ((e->flags & BT_ISO_FLAGS_VALID) != 0) {
       st = e->len > 0 ? ABISA_SDU_VALID : ABISA_SDU_EMPTY;
   } else {
       st = ABISA_SDU_LOST;
   }
   ```
   Because `abisa_verifier` ([verifier.md](verifier.md)) treats `EMPTY` and `LOST` identically as
   non-frame evidence, verification behaves the same on both SDC and Zephyr LL. Checking only
   `BT_ISO_FLAGS_LOST` misclassifies every pause and CRC loss on Zephyr LL.

2. **Check `BT_ISO_FLAGS_TS` timestamps alongside `seq_num`:** Catches silent ISOAL gaps on
   Zephyr LL (`isoal.c:808`), as `abisa_verifier` does ([verifier.md](verifier.md#data)).

3. **Enable `CONFIG_BT_CTLR_ISOAL_PSN_IGNORE=y` on Zephyr LL TX** (or pass event-aligned
   `seq_num`), since Zephyr LL discards past-due `seq_num = 0` SDUs without timestamps.
