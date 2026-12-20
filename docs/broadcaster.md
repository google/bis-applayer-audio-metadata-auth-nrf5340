# Broadcaster (`apps/broadcaster`, engine in `logic/src/abisa_tx.c`)

How the broadcaster app and portable `abisa_tx` engine work: threads, payload versions and timing,
fixed-ID restarts, fault injection, PA interval, TX power, logs, and the TX slip monitor.

## Threads and the engine

`abisa_tx` (`logic/include/abisa/abisa_tx.h`) is portable C99 with no heap or clock calls, shared by
the firmware and `sim/`.

| Side | Entry points | Firmware thread | Calls |
| :--- | :--- | :--- | :--- |
| **TX** | `abisa_tx_start()`, `abisa_tx_on_sent()`, `abisa_tx_tick()`, `abisa_tx_tx_sync()` | TX thread (coop priority −14, woken by `sent` callback or `10ms` timeout) | `encode` (`liblc3`), `send` (`bt_bap_stream_send(…, 0)`), never crypto |
| **Writer** | `abisa_tx_process()` | PA writer (priority 5) | All PSA crypto (boot KATs, CMAC or SHA-256, Ed25519) + `write_pa` |
| **Control** | `abisa_tx_set_*()`, `abisa_tx_fault()` | Shell | State changes only |

- TX records each hashed frame in a 64-entry ring; the writer drains it into `abisa_builder`.

- A `k_mutex` guards shared state (held during encode/send, never during crypto or PA writes).

- The controller queue holds 2 SDUs (Kconfig 2–3), refilling 1 per completion in time-of-arrival
  mode (`seq_num = 0`; Zephyr LL needs `CONFIG_BT_CTLR_ISOAL_PSN_IGNORE=y` or event-aligned
  `seq_num` — see [nRF_Zephyr_BIS_pause_behavior.md](nRF_Zephyr_BIS_pause_behavior.md)).

- SoftDevice Controller (NCS v2.9.0) reports SDU completion only once the next SDU is sent, leaving
  1 SDU in flight (`CONFIG_ABISA_TX_SENT_LAG`, default 1), and keeps a 10-SDU (`100ms`) radio
  pipeline (`CONFIG_ABISA_TX_CTLR_DEPTH`). Late slips and suspends add that pipeline to their hold.

## Payloads

- **Version:** The broadcaster sends 1 payload version at a time ([protocol.md](protocol.md)):
  version 2 (salted SHA-256, `100ms` windows) by default, or version 1 (AES-CMAC, `50ms` windows)
  for receivers that only know version 1.

  - `CONFIG_ABISA_TX_PROTO` (`1` or `2`, default `2`) sets the version at boot.

  - `abisa proto [1|2]` shows or switches it while streaming. The switch drops the payload being
    built (`T NOWR why=proto` if a completed one was waiting), logs `T INF kind=proto v= n= c=`,
    and starts a payload of the new version at the next frame; `Counter` carries on. It is refused
    while a fault is armed or active or the audio is suspended (`abisa fault clear`), and it is not
    kept across a reset.

  - `abisa status` shows it on its 2nd line, e.g.
    `payload version 2 (salted SHA-256, 2 x 100ms windows per BIS, 200ms payloads)`.

- **Cadence:** 1 payload per `5N` frames in version 1 (`CONFIG_ABISA_TX_HASHES_PER_BIS`, `N = 4`)
  or `10N` frames in version 2 (`CONFIG_ABISA_TX_V2_WINDOWS_PER_BIS`, `N = 2`): `200ms` either way,
  with the same 98-octet AD. Written immediately if write spacing allows (default `100ms`), else
  queued. The unchained PA data leaves room for version 2 `N <= 6` (1 BIS) or `N <= 5` (2 BISes).

- **Coalescing:** A newer payload replaces a waiting payload (`T NOWR why=coalesced`).

- **Lag:** Slots completed after the newest hashed frame at PA write time (0 if not yet sent,
  clamped to `0x7FFF`). Bit 15 is set unless `abisa lag off` (which sets the field to 0). With 2
  SDUs queued, lag is usually 0 (`lag=8000`); both versions carry `Lag`, a candidate to drop in a
  later version (see [protocol.md](protocol.md#1-ad-structure-layout)).

- **Timestamp & counter:** Timestamp is uptime seconds + `ts_base` (resumed base with
  `CONFIG_ABISA_TX_RESUME`, else 0). Counter starts at 0 (or resumed counter) and increments per
  completed payload (partial payloads dropped on gap/hash-off don't advance it).

  - Version 1 stamps the timestamp when the payload is written and sends the 16-bit counter.

  - Version 2 fixes both when the payload completes (they salt its hashes: the writer keeps the
    raw octets of the payload's windows until then) and sends the counter's low 8 bits. Before the
    8-bit counter wraps `0xFF → 0x00`, and once 127 payloads share a timestamp, the builder moves
    the timestamp on by 1, so it can run up to 1 s ahead of the clock; it never moves back.

- **Hash off / on:** `abisa hash off` stops the builder and writes the `0xFFFF` placeholder AD;
  `abisa hash on` starts a fresh payload at the next frame. Against a version 2 stream the
  assistant's coverage credit runs out about 1 s after `abisa hash off`, and its gate mutes until
  hashing is back on.

## Broadcast ID and restarts

- `CONFIG_ABISA_TX_BROADCAST_ID` sets a fixed ID (default `0` = random per boot). `-DFILE_SUFFIX=lab`
  (`boards/nrf5340dk_nrf5340_cpuapp_lab.conf`) fixes `0xA9D2D2` and turns on
  `CONFIG_RESET_ON_FATAL_ERROR`. Run at most 1 board per fixed ID (2 boards sharing 1 ID look like
  replays to assistants).

- **Flash resume (`CONFIG_ABISA_TX_RESUME`, `src/resume.c`):** Saves future timestamp and counter
  **limits** to NVS (`abisa/tx/resume`, 12 bytes) so timestamps and counters keep climbing across
  reboots without needing the old firmware's payload period.

  - Saves run on boot (before the 1st payload), then on the `abisa_save` queue (checked every
    `250ms`) at gaps of `10 s`, `60 s`, `300 s`, then `CONFIG_ABISA_TX_RESUME_S` (`1800 s`), or
    early on fault drift (`why=drift`).

  - Limits are `ts + gap + 5` and `ctr + payloads(gap + 4 s) + 65`. Longer gaps cap at
    `abisa_tx_resume_max_gap_s()` (`5983 s` at `200ms`, keeping counter jumps ≤ 30000). The limits
    use the shorter payload period of the 2 versions, and the next boot starts 2 s past the saved
    timestamp limit, since version 2 timestamps can run 1 s ahead of the clock.

  - **Fail-safe:** Until a boot save succeeds, TX stays in placeholder mode (`hash_off`) and refuses
    `abisa hash on`, retrying every `250ms` (`T INF kind=resume_hash_on` once saved).

  - **Fresh flash:** Starts at `CONFIG_ABISA_TX_TS_FIRST` (`0x40000000`, ahead of uptime and below
    $2^{31}$), counter `0`. Reflash `-DFILE_SUFFIX=lab` **without** `--recover` so
    `settings_storage` (`0xFC000`–`0xFE000`) survives; after a full erase, run `abisa reset` on
    Assistant.

  - **Flash timing:** Normal saves stall about `0.2ms`; NVS GC (about every 200 saves) erases a 4 KB
    page (`90–143ms`, 1 coalesced payload, 0 audio loss). Keep `CONFIG_SOC_FLASH_NRF_PARTIAL_ERASE=n`
    (partial erase stalls 12–15 s and triggers frozen-PA alerts).

  - Test saves on demand with `abisa resume save [n]`. Host tests `test_resume` and
    `test_resume_record` cover edge-case margins and record versions.

- **Silencing TX:** Use `abisa radio off` (saved in settings; reboots without enabling Bluetooth so
  shell + debug port stay open; `abisa radio on` restores). Don't erase flash page 0 to silence it
  (AP-Protect locks debug until a full `nrfutil device recover` erases saved limits).

## Faults (`abisa fault …`)

1 frame fault and 1 PA fault can be armed at a time; `abisa fault clear` stops everything. Positions
are `0..5N−1` (version 1) or `0..10N−1` (version 2) within a payload. Where the 2 versions expect
different outcomes, `exp=` lists version 1, then version 2.

| Command | When it acts | What goes on air | `exp=` |
| :--- | :--- | :--- | :--- |
| `alter [n] [win]` | Next `n` payloads at `win` (rotating if omitted), frame 2 | Octet `sdu_len/2` of BIS 0 XOR `0xFF` after hashing | `alr:altered` |
| `alter45 <sec>` | Next payload start for `⌈sec / payload period⌉` payloads | Every frame but the 1st of every window altered (frames 1–4, or 1–9 in version 2) | `alr:altered` |
| `extra <k> [mid]` | Before next payload's 1st frame (`mid`: window `⌊N/2⌋`) | `k` encoded unhashed frames (continuous audio) | `alr:extra_frames` |
| `skip <k>` (`3–20`) | Next payload start | `k` frames hashed but not sent | `alr:missing_frames` |
| `skippay <n>` (`1–10`) | Next payload start | `n` payloads of synthetic frames hashed, payloads dropped (`T NOWR why=skippay`) | `alr:missing_frames` |
| `freeze [sec]` (`3 s`) | After next genuine write | No PA writes for `sec` (`T NOWR why=frozen`); newest written on end | `alr:frozen_pa` |
| `replay [age] [count]` (`10`, `1`) | Write slot after next genuine write | Signed AD from `age` genuine writes earlier, byte for byte. With `count` > 1 (`count` ≤ `age`, at most 25): `count` stored ADs in a row, oldest first (`age`, `age`−1, …), 1 per payload period (`replay 20 15`: 3 s), no genuine write between them (`T NOWR why=replay`), then genuine writes resume (`T FLT kind=replay ev=end c=<range> n=<count>`) | `alr:replay` |
| `badsig [n]` | Next `n` writes | 1 signature bit flipped (rotating) | `alr:signature` |
| `bcid [n]` | Next `n` writes | Signed over `Broadcast_ID ^ 1` | `alr:broadcast_id` |
| `malformed <kind> [n]` | Next `n` writes | `len+1`, `len-1`, `b0`, `n0`, `bn` (`B·N = 44`, or `22` in version 2), `trunc` (raw HCI PA data missing last 32 octets), or `rsv` (version 2 only: reserved octet 13 = `0x01`, signed) | `alr:malformed` |
| `version <v> [n]` | Next `n` writes | Version octet `v` (neither 1 nor 2), signed | `cv:unsupported` |
| `suspend <sec> [pos]` | At `pos` (default frame 2 of window `⌊N/2⌋`: `12` in both default payloads), dropping partial payload | No SDUs for `sec` + pipeline so `sec` of NULL events go on air; fresh payload on resume | `cv:gap` |
| `slip late <1\|2> [pos]` | Now (or at `pos`) | Drains queue and refills `(pipeline + n)` intervals − `5ms` later so `n` NULL events go on air | `cv:slip`, `ok` |
| `slip early <1\|2> [pos]` | Now (or at `pos`) | `n` frames hashed but not sent | `cv:slip`, `alr:missing_frames` |
| `slip pair <late\|early> <ms> [1\|2]` (`ms >= 200`) | Now, then `<ms>` later | 2 slips of that kind | As the single slip |

`abisa hash off|on`, `abisa lag off|on`, and `abisa proto 1|2` are benign controls, not faults.

In version 2, events without a frame cost nothing, so a late slip verifies (`exp=ok`); a frame the
hashes cover that never goes on air is removed audio, so an early slip alerts. A `suspend` that the
assistant's controller reports as lost events (SoftDevice Controller) also runs the coverage credit
out after about 1 s ([verifier.md](verifier.md#known-limits-version-2)).

## PA interval (`abisa pa`)

Default PA interval is `100ms` (`CONFIG_ABISA_TX_PA_INTERVAL_MS`), rounded to `1.25ms` Bluetooth
units (e.g. `abisa pa 102` → `102.5ms`).

- `abisa pa <ms>` (`10–1000`) saves to `abisa/pa/interval` and applies live by briefly restarting PA
  while the BIG stays up (`abisa pa default` resets; `abisa pa` shows current).

- Assistants resync PA + BIG cleanly in `0.7–1.3 s` with no alert, scaling frozen-PA thresholds to
  the new interval.

- A `200ms` payload hits 4 PA events at `50ms`, 2 at `<= 100ms`, and 1 up to `200ms`; above `200ms`
  some payloads never go on air (`abisa pa` warns). Multiples of `10ms` avoid PA/BIS radio
  collisions on SDC ([architecture.md](architecture.md#radio-and-cpu-scheduling-pa-vs-bis-and-lc3)).

- **`50ms` against `100ms` with the coverage credit:** A version 2 payload lost in every PA copy
  leaves `200ms` of audio unverified, and 1 s of that mutes the buds. 4 copies instead of 2 make
  that far less likely at the same bit error rate. Simulator, 10 min of varied audio, a PDU with a
  bit error is lost, each BIS PDU sent 3 times
  (`abisa_sim --scenario ber --ber <p> --pa-ms <ms> --minutes 10`):

  | Bit error rate | Payloads lost at `100ms` | Credit ran out at `100ms` | Payloads lost at `50ms` | Credit ran out at `50ms` |
  | :--- | :--- | :--- | :--- | :--- |
  | `1e-4` | 1.5% | 0 times | 0.1% | 0 times |
  | `3e-4` | 12.2% | 0 times | 1.4% | 0 times |
  | `5e-4` | 24.6% | 10 times | 6.9% | 0 times |
  | `7e-4` | 37.9% | 166 times | 15.8% | 1 time |
  | `1e-3` | 55.9% | 710 times | 32.4% | 288 times |

  Both intervals are supported and verified (`abisa pa 50`, simulator `--pa-ms 50`). `50ms` doubles
  the PA airtime and the assistant's signature checks per second stay the same (a repeated copy is
  recognized before its signature is checked).

## Output power (`abisa txpower`)

Default TX power is `+3 dBm` (`CONFIG_ABISA_TX_POWER_DBM`, nRF5340 max; SDC's default is `0 dBm`).

- Applies live to both advertising and BIG via dynamic TX power control
  (`CONFIG_BT_CTLR_TX_PWR_DYNAMIC_CONTROL`) without dropping sync.

- `abisa txpower <dBm>` (`-40..+3`) saves to `abisa/txpwr/dbm`; `abisa txpower default` clears it;
  `abisa txpower` and `abisa status` show requested vs controller-selected (`sel=`) levels (`+3` to
  `-8 dBm` in 1 dB steps, plus `-12`, `-16`, `-20`, `-40 dBm`).

## Log lines

All Broadcaster `T` log tags (`T PAY`, `T PAYH`, `T FLT`, `T SLIP`, `T NOWR`, `T INF`, `T ERR`,
`T FRM`, `T STAT`) and their fields are defined in [log_format.md](log_format.md#broadcaster).

## TX slip monitor

`abisa_tx_tx_sync()` reads the BIG anchor (`bt_bap_stream_get_tx_sync()`) every 5 completions,
accumulates `(events − completions)`, and logs `T SLIP src=mon` once 2 consecutive reads agree. It
pauses across suspends and re-baselines on resume.

## Bring-up checks

- LC3 encode budget on Cortex-M33 (`skip 20` encodes 21 frames in 1 slot) and Ed25519, CMAC, and
  SHA-256 KAT times (`# KAT ... us=`) vs `100ms` write spacing.

- `bt_bap_stream_get_tx_sync()` `ts` (`10ms`/SDU) and `seq_num` behavior in time-of-arrival mode.

- SDC accepts raw `malformed trunc` PA data and live `abisa pa` changes (`55ms`, `102.5ms`, `200ms`,
  `250ms`, and back to `100ms`, plus across reboots).

- `0` `T SLIP src=mon` over 20 min clean run (`A7`).
