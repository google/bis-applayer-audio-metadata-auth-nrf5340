# LE Audio State-Transition and BIG Resume Latency (nRF5340 DK)

Measured Bluetooth LE Audio BAP Broadcast Source, PA-synced Broadcast Sink, and delegated BASS
`Modify Source` transition latencies on Nordic nRF5340 DKs running **nRF Connect SDK v2.9.0**
(Zephyr Host + SoftDevice Controller).

**Key result:** Keeping Periodic Advertising (PA) running during `Streaming ↔ Configured` pauses
avoids Extended Advertising (EA) and PA re-discovery. On the broadcaster, `HCI_LE_Create_BIG` takes
`~10ms` median (`~14ms` p90) independent of PA interval, and PA-synced receiver BIG rejoin scales
linearly with PA interval (`~1.5× T_PA` median, `~2.2–2.5× T_PA` p90). Scaling the measured
`40ms`–`1,000ms` PA sweeps and `51.25ms` ACL BASS delegation sweeps to a `50ms` PA operating point
gives **`~135ms` median (`~179ms` p90)** to audio render for a PA-synced standalone receiver and
**`~168ms` median (`~254ms` conservative p90)** for a delegated Broadcast Assistant → Earbud path,
both within a `300ms` audio lead-in budget.

Provenance tags used below:

- **`[measured]`** — directly measured over the air on nRF5340 DKs (`40ms`, `100ms`, `200ms`, and
  `1,000ms` PA intervals; `51.25ms` LE ACL interval).

- **`[configured]`** — fixed BAP QoS values configured in firmware (`BT_BAP_LC3_BROADCAST_PRESET_16_2_1`).

- **`[derived]`** — interpolated, scaled, or summed from `[measured]` and `[configured]` values
  (`50ms` PA operating points, `+50ms` audio render path, and `1 → 4` BIS `BIG_Sync_Delay` scaling).

---

## 1. Test Setup and Methodology

All sweeps ran on 3 Nordic nRF5340 DKs at desk range in an indoor RF environment.

| Parameter | Configuration |
| :--- | :--- |
| **Hardware roles** | 3 Nordic nRF5340 DKs: Broadcaster (`TX`), Broadcast Assistant / Standalone Receiver (`RX`), and Earbud Emulator Sink (`EB`) |
| **SDK & Controller** | nRF Connect SDK v2.9.0; Zephyr Host on Application core (128 MHz) + Nordic SoftDevice Controller (`ipc_radio`) on Network core (64 MHz) |
| **BAP LC3 preset** | `BT_BAP_LC3_BROADCAST_PRESET_16_2_1`: 16 kHz, `10ms` LC3 audio frames, 40-octet SDU, unframed, LE 2M PHY |
| **BIG topology** | 1 unencrypted BIS, sequential packing, `RTN = 2` (3 subevents per BIS) |
| **BAP QoS (`[configured]`)** | `10ms` `ISO_Interval`, `10ms` `Max_Transport_Latency`, `40ms` `Presentation_Delay` (`+50ms` total audio transport and render delay) |
| **Advertising & scanning** | `80ms` EA interval (`EXT_ADV_INTERVAL = 0x0080`, `128 × 0.625ms`); PA intervals swept at `40ms`, `100ms`, `200ms`, and `1,000ms`; `30ms` scan interval / `30ms` scan window (`100%` duty) during cold acquisition |
| **Assistant–Earbud ACL link** | `51.25ms` connection interval (`41 × 1.25ms`), `0` peripheral latency, carrying BASS Control Point writes and PAST |

Measurement methodology:

- **Same-board intervals:** Broadcaster state transitions (`Configured ↔ Streaming`, teardown,
  recreate) were timed on-chip with `k_uptime_ticks()` (microsecond resolution). Earbud-local
  intervals (`BIG_Create_Sync → BIG Sync Established`, audio start/stop) were timed with
  `k_uptime_get()` (`1ms` resolution). Same-board intervals carry `0` cross-board clock error.

- **Cross-board intervals:** All 3 DKs streamed structured log lines over SEGGER RTT
  (`tools/rtt_bridge.py`) to 1 host monotonic clock while a driver issued periodic `kernel uptime`
  pings (`~137–163ms` median RTT in the primary sweeps) to fit a causal per-board linear clock
  offset (`host_time = a + c · uptime`).

- **Statistics and protocol independence:** Tables report sample count `n`, `min`, `p10`, `median`,
  `p90`, and `max` (nearest-rank percentiles). All transitions below measure standard BAP/BASS RF
  and control behavior and are independent of ABISA payload version.

---

## 2. Broadcaster (TX) State Transitions `[measured]`

Keeping the PA train active across pauses isolates `HCI_LE_Create_BIG` (`Configured → Streaming`)
and `HCI_LE_Terminate_BIG` (`Streaming → Configured`). Both transitions are flat across `40ms` to
`1,000ms` PA intervals because they execute on the `10ms` `ISO_Interval` anchor grid rather than
the PA cadence.

### Table 1: TX `Configured ↔ Streaming` Latency Across PA Intervals `[measured]`

All values in `ms`, measured on the Broadcaster Application core from API call to BAP stream
callback.

| Transition | PA Interval | `n` | Min | p10 | Median | p90 | Max |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Configured → Streaming` (`HCI_LE_Create_BIG`) | `40ms` | 15 | 4.8 | 5.8 | 9.6 | 14.2 | 14.6 |
| `Configured → Streaming` (`HCI_LE_Create_BIG`) | `100ms` | 19 | 5.0 | 6.5 | 9.7 | 13.9 | 14.6 |
| `Configured → Streaming` (`HCI_LE_Create_BIG`) | `200ms` | 15 | 5.1 | 6.0 | 10.2 | 13.8 | 14.6 |
| `Configured → Streaming` (`HCI_LE_Create_BIG`) | `1,000ms` | 12 | 5.5 | 6.1 | 10.4 | 12.9 | 13.9 |
| `Streaming → Configured` (`HCI_LE_Terminate_BIG`) | `40ms` | 15 | 62.1 | 62.4 | 63.3 | 68.2 | 68.6 |
| `Streaming → Configured` (`HCI_LE_Terminate_BIG`) | `100ms` | 20 | 62.3 | 62.5 | 63.6 | 68.5 | 69.0 |
| `Streaming → Configured` (`HCI_LE_Terminate_BIG`) | `200ms` | 15 | 62.1 | 62.2 | 63.2 | 68.5 | 69.0 |
| `Streaming → Configured` (`HCI_LE_Terminate_BIG`) | `1,000ms` | 12 | 62.1 | 62.4 | 63.7 | 67.7 | 68.9 |
| `Streaming → Configured` (`HCI_LE_Terminate_BIG`) | `Pooled (40–1,000ms)` | 62 | 62.1 | 62.4 | 63.5 | 68.5 | 69.0 |

- **`Configured → Streaming` (`~5–15ms`):** synchronous `bt_bap_broadcast_source_start()` returns
  in `0.8ms` median; the Controller then anchors the first BIG event on the `10ms` `ISO_Interval`
  grid (`~0.5–1.5 × ISO_Interval`).

- **`Streaming → Configured` (`~62–69ms`):** synchronous `bt_bap_broadcast_source_stop()` returns
  in `0.6ms` median; the Controller then sends `6` consecutive `BIG_TERMINATE_IND` BIG Control PDUs
  (`6 × 10ms = 60ms` `Instant` offset) before reporting BIG termination complete.

### Table 2: Full TX Teardown (`Streaming → Stopped`) and Recreate (`Stopped → Streaming`) `[measured]`

A separate sweep compared pausing (`Configured`, PA stays up) against tearing down and recreating
the entire advertising set (`BIG + PA + EA`). Pure Bluetooth teardown excludes the application's
`~503ms` in-flight pause-drain wait before `bt_bap_broadcast_source_stop()`.

| Operation | PA Interval | `n` | Min (`ms`) | Median (`ms`) | Max (`ms`) | Breakdown / Receiver Impact |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| Full TX teardown (pure BT) | `100ms` | 5 | 65.3 | 65.6 | 68.8 | `63.9ms` BIG terminate + `1.8ms` source/PA/EA delete |
| Full TX teardown (pure BT) | `1,000ms` | 4 | 65.2 | 65.5 | 70.6 | `63.7ms` BIG terminate + `1.8ms` source/PA/EA delete |
| Full TX recreate (`Stopped → Streaming`) | `100ms` | 5 | 23.2 | 23.3 | 26.5 | `6.8ms` setup + `2.7ms` EA + `0.6ms` PA + `13.2ms` BIG |
| Full TX recreate (`Stopped → Streaming`) | `1,000ms` | 4 | 23.3 | 23.3 | 23.3 | `6.9ms` setup + `2.7ms` EA + `0.7ms` PA + `13.1ms` BIG |
| RX recovery on full recreate (`TX req → RX BIG sync`) | `100ms` | 5 | 224.4 | 231.8 | 326.8 | RX lost PA sync; full EA → PA → `BIGInfo` → BIG re-acquire |
| RX recovery on full recreate (`TX req → RX BIG sync`) | `1,000ms` | 4 | 2,050.7 | 2,054.6 | 2,058.8 | `~2× T_PA` + EA scan (`1,000.5ms` EA→PA + `1,003.0ms` PA→BIG) |

Although TX recreate finishes locally in `23.3ms`, tearing down PA forces receivers to re-scan EA
and re-establish PA sync, adding roughly an extra `1× T_PA` plus EA discovery latency compared to a
PA-synced resume.

---

## 3. PA-Synced Standalone Receiver `Configured → Streaming` Resume

When the broadcaster stays in `Configured` with PA running, synced receivers keep PA lock and issue
`HCI_LE_BIG_Create_Sync` as soon as `BIGInfo` reappears in ACAD. The audio-render column adds the
`[configured]` `+50ms` audio path (`10ms` `Max_Transport_Latency` + `40ms` `Presentation_Delay`) to
`TX Request → RX BIG Sync`.

### Table 3: PA-Synced Standalone RX BIG Resume Across PA Intervals

| PA Interval | RF Source | `n` | TX Streaming → RX BIG Sync (med / p90) | TX Request → RX BIG Sync (med / p90, min–max) | TX Request → Audio Render (`+50ms` `[derived]`, med / p90) |
| :--- | :--- | ---: | :--- | :--- | :--- |
| `40ms` | `[measured]` | 15 | `58.2 / 87.7ms` (`1.46× / 2.19× T_PA`) | `72.3 / 98.7ms` (`47.6–120.8ms`) | `122.3 / 148.7ms` |
| `50ms` | `[derived]` | — | `~75 / ~115ms` (`1.5× / 2.3× T_PA`) | `~85 / ~129ms` (`86.6 / 125.7ms` linear interp.) | `~135 / ~179ms` |
| `100ms` | `[measured]` | 19 | `149.0 / 248.5ms` (`1.49× / 2.49× T_PA`) | `158.0 / 260.5ms` (`112.0–305.9ms`) | `208.0 / 310.5ms` |
| `200ms` | `[measured]` | 15 | `307.8 / 457.7ms` (`1.54× / 2.29× T_PA`) | `321.5 / 466.7ms` (`210.7–542.9ms`) | `371.5 / 516.7ms` |
| `1,000ms` | `[measured]` | 12 | `1,713.5 / 2,128.9ms` (`1.71× / 2.13× T_PA`) | `1,724.5 / 2,139.9ms` (`1,549.5–2,939.0ms`) | `1,774.5 / 2,189.9ms` |

- **Why RF resume scales as `~1.5× T_PA` median / `~2.2–2.5× T_PA` p90:** after the BIG enters
  `Streaming`, the receiver waits `~0.5× T_PA` median (up to `1× T_PA`) for the first PA event
  carrying `BIGInfo`, sends `HCI_LE_BIG_Create_Sync`, and then waits `1× T_PA` (or `2× T_PA` when
  the host command misses the next PA event cutoff) for the Controller to lock onto the BIG anchor.

- **Derived `50ms` PA operating point (`[derived]`):** `50ms` PA was not swept directly. Both the
  physical scaling model (`10ms` TX + `1.5 × 50ms` = `85ms` median; `14ms` TX + `2.3 × 50ms` =
  `129ms` p90) and direct linear interpolation between the bracketing measured `40ms` and `100ms`
  sweeps (`86.6ms` median / `125.7ms` p90 RF) converge on **`~135ms` median / `~179ms` p90** to
  audio render (`+50ms` audio path).

---

## 4. Delegated PA-Synced Broadcast Assistant → Earbud Path

In a Broadcast Assistant–delegated setup, the assistant drives a PA-synced Earbud Emulator Sink
(`apps/earbud`) over a `51.25ms` LE ACL link via BASS `Modify Source`.

### Table 4: Delegated BASS `Modify Source` Mute and Unmute (`51.25ms` ACL, `100ms` PA) `[measured]`

Measured across `n = 59` continuous mute/unmute cycles (`0` ungated, `0` unresumed) while the
broadcaster streamed at `100ms` PA. All values in `ms`.

| Operation and Stage | Scope | Min | p10 | Median | p90 | Max |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **Mute (`BIS_Sync = 0`):** Assistant write → Earbud BASS callback | Cross-board ACL | 3.4 | 9.4 | 32.4 | 74.4 | 114.4 |
| **Mute:** Earbud BASS callback → `BIG_Terminate_Sync` issued | Earbud local | 0.0 | 0.0 | 0.0 | 1.0 | 1.0 |
| **Mute:** Earbud BASS callback → audio output stopped | Earbud local | 1.0 | 1.0 | 2.0 | 2.0 | 3.0 |
| **Mute total:** Assistant write → Earbud audio stopped | End-to-end gate | 5.4 | 10.4 | 34.5 | 76.4 | 115.4 |
| **Unmute (`BIS_Sync = 1`):** Assistant write → Earbud BASS callback | Cross-board ACL | 5.4 | 11.4 | 35.4 | 87.4 | 125.4 |
| **Unmute:** Earbud BASS callback → `BIG_Create_Sync` issued | Earbud local | 0.0 | 0.0 | 0.0 | 1.0 | 1.0 |
| **Unmute:** Earbud `BIG_Create_Sync` → `BIG Sync Established` | Earbud local (`100ms` PA) | 10.0 | 17.0 | 37.0 | 98.0 | 105.0 |
| **Unmute:** Earbud BASS callback → first decoded audio (`AUD start`) | Earbud local (`100ms` PA) | 10.0 | 17.0 | 39.0 | 99.0 | 112.0 |
| **Unmute total:** Assistant write → Earbud audio start | End-to-end gate | 44.4 | 44.5 | 83.4 | 145.4 | 153.4 |

Because the earbud already holds PA sync and cached BASE/BIG context, receiving `Modify Source
(BIS_Sync = 1)` triggers `HCI_LE_BIG_Create_Sync` within `0–1ms` and synchronizes on the very next
PA event (`10–105ms` at `100ms` PA), followed by `~2.0ms` from `BIG Sync Established` to audio
start.

### Table 5: Derived Delegated `Configured → Streaming` End-to-End Budget at `50ms` PA `[derived]`

Combining the directly measured TX, BASS/ACL, and Earbud BIG-join stages with a `50ms` PA interval
estimates the end-to-end resume latency when a Broadcast Assistant detects a resumed BIG and
delegates sync to a PA-synced earbud:

| Stage | Provenance | Median | Conservative p90 | Basis |
| :--- | :--- | ---: | ---: | :--- |
| TX `Configured → Streaming` (`HCI_LE_Create_BIG`) | `[measured]` | `10ms` | `14ms` | Table 1 (invariant across `40–1,000ms` PA) |
| Assistant `BIGInfo` pickup at `50ms` PA | `[derived]` | `25ms` | `45ms` | `0.5×` median / `0.9×` p90 of `50ms` PA interval |
| BASS `Modify Source` (`BIS_Sync = 1`) + Earbud BIG join + audio start | `[measured]` | `83.4ms` | `145.4ms` | Table 4 (`51.25ms` ACL, `100ms` PA; conservative for `50ms` PA) |
| BAP audio transport + presentation delay | `[configured]` | `50ms` | `50ms` | `10ms` `Max_Transport_Latency` + `40ms` `Presentation_Delay` |
| **Total: TX `Configured` → Earbud audio render** | **`[derived]`** | **`~168ms`** | **`~254ms`** | Direct sum of stages above |

- **Why `~254ms` p90 is conservative:** summing component p90s ignores statistical independence
  across random PA, ACL, and ISO phases. In addition, the `83.4ms` / `145.4ms` BASS+join term used
  here was measured at `100ms` PA; at `50ms` PA, the earbud's `BIG_Create_Sync → BIG Sync` wait
  (`37.0ms` median / `98.0ms` p90 at `100ms` PA) would drop by roughly half.

- **Multi-BIS scaling (`1 → 4` BIS, `[derived]`):** every sweep used 1 unencrypted `16_2_1` BIS
  (`40 B` SDU = `204 us` on air at LE 2M, `RTN = 2` → 3 subevents, `Sub_Interval ≥ 354 us` with
  `150 us` `T_MSS`). Expanding to 4 BIS in 1 BIG adds `9` subevents (`3` extra BIS × `3` subevents),
  adding **`~3–4ms`** to `BIG_Sync_Delay` inside the `10ms` `ISO_Interval` without changing the
  PA-driven control and sync scaling.

---

## 5. Cold Acquisition Reference `[measured]`

For comparison against PA-synced resume, 2 cold-acquisition sweeps measured full discovery when no
PA sync is held beforehand (`80ms` EA interval, `30ms/30ms` continuous scan on the receiver).

### Table 6: Standalone RX Cold Acquisition (`Scan → EA → PA → BIG`) `[measured]`

| PA Interval | `n` | Scan → EA (med) | EA → PA (med) | PA → BIG (med) | Total Scan → BIG (med / p90, min–max) |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `40ms` | 5 | `177.3ms` | `126.0ms` | `46.0ms` | `373.4 / 486.6ms` (`249.8–486.6ms`) |
| `100ms` | 6 | `128.7ms` | `167.0ms` | `105.0ms` | `425.4 / 475.8ms` (`352.8–616.8ms`) |
| `200ms` | 5 | `138.5ms` | `225.0ms` | `206.0ms` | `517.7 / 895.4ms` (`480.3–895.4ms`) |
| `1,000ms` | 6 | `149.6ms` | `786.5ms` | `1,006.0ms` | `1,904.6 / 1,997.9ms` (`1,889.8–2,057.1ms`) |

### Table 7: Earbud Cold Boot PA/BIG Acquisition via PAST (`n = 4` per PA interval) `[measured]`

Measured on the earbud's local clock after cold reboot and ACL reconnect/BASS `Add Source` (`~6.9 s`
boot + reconnect overhead excluded from the per-stage numbers below).

| PA Interval | `pa_req` → PA Sync via PAST (med, min–max) | PA Sync → BIG Sync (med, min–max) | BIG Sync → Audio Start (med) |
| :--- | :--- | :--- | :--- |
| `100ms` | `237.5ms` (`182.0–286.0ms`) | `207.0ms` (`207.0–208.0ms`) | `1.0ms` |
| `1,000ms` | `730.5ms` (`447.0–1,255.0ms`) | `2,008.0ms` (`2,008.0–2,008.0ms`) | `0.0ms` |

On direct scan (Table 6), `PA Sync Established` arrives with the first PA report's BASE and
`BIGInfo`, so `PA → BIG` takes `~1× T_PA`. On PAST (Table 7), `PA Sync Transfer Received` arrives
over ACL before the first PA report, so the earbud waits `1× T_PA` for BASE + `BIGInfo` and
another `1× T_PA` to lock onto the BIG (`~2× T_PA`).

---

## 6. Directly Measured vs. Derived Summary

- **Directly measured (`[measured]`):** TX `Configured ↔ Streaming`, TX teardown/recreate,
  standalone PA-synced RX BIG resume, and cold acquisition at `40ms`, `100ms`, `200ms`, and
  `1,000ms` PA; delegated BASS `Modify Source` mute/unmute at `51.25ms` ACL and `100ms` PA; all
  using 1 unencrypted `16_2_1` BIS on nRF5340 DKs (NCS v2.9.0).

- **Derived or configured (`[derived]`, `[configured]`):** the `+50ms` BAP audio path (`10ms`
  `Max_Transport_Latency` + `40ms` `Presentation_Delay`), the `50ms` PA standalone (`~135ms` med /
  `~179ms` p90) and delegated (`~168ms` med / `~254ms` conservative p90) audio-render totals, and
  the `+3–4ms` `BIG_Sync_Delay` adjustment when scaling from 1 BIS to 4 BIS.
