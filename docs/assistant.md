# Broadcast Assistant (`apps/assistant`)

How the Broadcast Assistant firmware syncs to a broadcast, verifies ABISA payloads, drives the BASS
earbud gate, recovers from scan stalls, and optionally outputs stereo USB/RTT audio. For the
portable verifier rules, see [verifier.md](verifier.md).

## Threads and queues

| Context | File | Owns |
| :--- | :--- | :--- |
| **BT RX callbacks** (coop prio 8) | `apps/assistant/src/sync.c`, `gate.c` | Scan reports, PA reports, BIG/ISO SDU receive callbacks, BASS GATT callbacks (`K_NO_WAIT` copy, never runs crypto) |
| **System workqueue** | `apps/assistant/src/sync.c`, `gate.c` | Scan start/restart, BIG sync/terminate, scan watchdog, BASS `add_src`/`mod_src`/`PAST` GATT calls |
| **Verifier thread** (`asst_thread`, prio 5, 12 KB stack) | `apps/assistant/src/asst_pipe.c` | Boot crypto KATs, `abisa_verifier`, `abisa_gate`, SDU (`32`) and PA (`4`) queue drain, 10 s `A STAT` |
| **Audio threads** (`-DFILE_SUFFIX=usb`, `dec_thread` prio 3) | `apps/assistant/src/audio_out.c` | `liblc3` decode (preempts verifier), `abisa_earbud` gated left-channel model, USB audio out, RTT ch1 capture/stream |
| **Shell** (`uart:~$` / `rtt:~$`) | `apps/assistant/src/shell_asst.c` | `abisa ...` control commands and status queries |

See [architecture.md](architecture.md#radio-and-cpu-scheduling-pa-vs-bis-and-lc3) for how RF
scheduling on the Network core and Application-core priorities separate PA, BIS, and LC3 work.

## Target selection and scan watchdog

- **Target filter:** Saved in NVS (`abisa/asst/target`) across resets; defaults to Broadcast Name
  substring `"abisa TX"` (`CONFIG_ABISA_ASST_TARGET_NAME`). Change live with `abisa target`.

- **PA watch (`logic/src/abisa_pawatch.c`):** Inspects every PA report for BASE/MSD/placeholder
  octet changes, BIGInfo changes, and > 1.5 PA-interval report gaps (`A PAW` lines in
  [log_format.md](log_format.md#assistant-a)).

- **Scan watchdog (`apps/assistant/src/sync.c`):** Checks every 1 s while scanning:

  - If 0 advertising reports arrive for `CONFIG_ABISA_ASST_SCAN_STALL_MS` (`10000ms`), restarts
    scanning (`A SYNC scan=stalled act=restart`) and queries HCI Read Local Version Information
    (`0x1001`).

  - If `CONFIG_ABISA_ASST_SCAN_STALL_REBOOT` consecutive stalled checks occur with 0 reports
    (default `6`, about 60 s), cold-reboots both cores (`act=reboot why=no_reports`). Also
    cold-reboots immediately if the HCI Read Local Version Information (`0x1001`) controller probe
    fails (`why=controller`) or after repeated `bt_le_scan_start()` failures (`scan=error ...
    act=reboot why=start_err`). Set `-DCONFIG_ABISA_ASST_SCAN_STALL_REBOOT=0` in zero-BLE RF
    chambers so a quiet chamber does not reboot every 60 s.

  - If PA sync creation fails continuously for `CONFIG_ABISA_ASST_SCAN_STALL_MS`, restarts scanning
    (`pa=create_stuck`), and cold-reboots after 3 consecutive stuck cycles.

  - `apps/assistant/prj.conf` enables `CONFIG_RESET_ON_FATAL_ERROR=y` so a 10 s Zephyr HCI
    command-timeout assert (`BT_ASSERT_MSG`) cold-reboots both cores automatically. Pass
    `-DCONFIG_RESET_ON_FATAL_ERROR=n` when debugging with a J-Link.

## BASS earbud gate

When `CONFIG_ABISA_ASST_GATE=y` (default), `apps/assistant/src/gate.c` bonds up to 2 BASS-capable
earbuds (or `apps/earbud` emulator DKs) over ACL (51.25ms interval so ACL drifts past 10ms ISO
events), sends PAST, and runs `logic/src/abisa_gate.c`:

- Any tamper alert (`A ALR`) modifies the earbud's BASS receive state to `BIS_Sync = 0` while
  keeping PA sync up.

- On a version 2 stream, the coverage credit (`0..10`) also deauthenticates the gate
  (`A GATE act=deauth bud=- why=credit`) when 1 s of played audio goes unverified (missing PA,
  lost BIS frames, placeholder, or pauses reported as lost by SDC), and holds the gate muted while
  credit stays at 0 ([verifier.md](verifier.md#coverage-credit)).

- 3 consecutive fully verified payloads (all windows `O`, e.g., `res=OO` in version 2 or `res=OOOO`
  in version 1) — with coverage credit > 0 in version 2 — restore `BIS_Sync`. On a version 1 stream,
  `"Can't verify"` states (`hash_off`, `no_abisa`, `unsupported`) don't deauthenticate the gate —
  see [SECURITY.md](../SECURITY.md#threat-model-and-limits).

## Shell (`abisa`, on UART and RTT)

| Command | What it does |
| :--- | :--- |
| `abisa status` | Sync state, scan health, PA watch counters, payload version and coverage credit, verifier stats, and bonded earbud gate status |
| `abisa target [name <sub> \| id <hex> \| any \| default]` | Show or update persistent broadcast scan filter and rescan |
| `abisa reset` | Clear verifier counts, replay memory, and PA watch stats/miss counts (keeps PA watch baselines) |
| `abisa scanstall` | Test hook: stop the scan behind the assistant's back so the watchdog restarts it |
| `abisa rxdrop sdu <0..1000> \| pa <0..1000> \| burst <ms> \| off` | Assistant-side per-mille or burst loss injection (`CONFIG_ABISA_ASST_TEST_LOSS`) |
| `abisa log hashes on \| off` | Print signed `PA` and local `RX` hex hashes (`A PAYH`) per payload |
| `abisa trace on \| off` | Print per-SDU and per-PA intake trace (`A TRC`, `CONFIG_ABISA_ASST_TRACE`) |
| `abisa buds scan \| pair <addr> [random\|public] \| connect \| forget` | Discover, bond, reconnect, or forget BASS earbuds |
| `abisa gate [on \| off]` | Enable, disable, or inspect the BASS earbud gate |
| `abisa audio [meter on\|off \| tone <hz>\|off \| grab <ms> [pcm\|ulaw]]` | USB audio controls and RTT ch1 captures (`-DFILE_SUFFIX=usb`) |
| `abisa earbud [force on\|off\|auto \| link\|stop\|start\|join\|pd ...]` | Control or tune the gated left-channel earbud model (`-DFILE_SUFFIX=usb`) |
| `abisa stream [on \| off]` | Continuous `500ms` stereo mu-law RTT ch1 stream (`-DFILE_SUFFIX=usb`) |

## LEDs

See the Broadcaster/Assistant `LED1`–`LED5` table in [quickstart.md](quickstart.md#led-indicators-led1led5).

## Options (Kconfig)

| Option | Default | Meaning |
| :--- | :--- | :--- |
| `CONFIG_ABISA_COMPANY_ID` | `0xFFFF` | Manufacturer Specific Data Company ID matched in PA reports |
| `CONFIG_ABISA_ASST_ACCEPT_BOTH` / `_V2` / `_V1` | `ACCEPT_BOTH` | Payload versions accepted by the verifier (`1` and `2`, `2` only, or `1` only); excluded versions classify as `unsupported` |
| `CONFIG_ABISA_TEST_KEY` | `y` | Trust the public interoperability Ed25519 test key ([SECURITY.md](../SECURITY.md)) |
| `CONFIG_ABISA_EXTRA_TRUSTED_KEY` | `""` | Extra trusted Ed25519 public key (64 hex chars) |
| `CONFIG_ABISA_ASST_TARGET_NAME` | `"abisa TX"` | Default Broadcast Name substring filter (empty: any ABISA broadcast) |
| `CONFIG_ABISA_ASST_PA_TIMEOUT_MS` | `4000` | PA sync supervision timeout (`100`–`163840ms`) |
| `CONFIG_ABISA_ASST_BIG_TIMEOUT_MS` | `4000` | BIG sync supervision timeout (`100`–`163840ms`) |
| `CONFIG_ABISA_ASST_SCAN_STALL_MS` | `10000` | Quiet-scan watchdog restart threshold (`1000`–`600000ms`) |
| `CONFIG_ABISA_ASST_SCAN_STALL_REBOOT` | `6` | Consecutive quiet-scan stalls before cold reboot (`0`: off) |
| `CONFIG_ABISA_ASST_TEST_LOSS` | `y` | Build `abisa rxdrop` loss-injection command |
| `CONFIG_ABISA_ASST_GATE` | `y` | Enable BASS Broadcast Assistant earbud gate |
| `CONFIG_ABISA_ASST_BUDS_NAME` | `""` | Optional extra GAP name substring during `abisa buds scan` |
| `CONFIG_ABISA_ASST_TRACE` | `y` | Build `abisa trace` intake tracing |
| `CONFIG_ABISA_ASST_USB_AUDIO` | `y` (`-DFILE_SUFFIX=usb`) | Enable stereo USB audio out, gated earbud model, and RTT ch1 captures |
| `CONFIG_ABISA_ASST_AUDIO_TARGET_MS` | `40` | USB audio buffer target (`20`–`100ms`, USB build) |
| `CONFIG_ABISA_ASST_AUDIO_LINK_MS` | `50` | Simulated BASS gate write latency (`0`–`2000ms`, USB build) |
| `CONFIG_ABISA_ASST_AUDIO_JOIN_MS` | `20` | Simulated earbud BIG sync join delay (`0`–`2000ms`, USB build) |
| `CONFIG_ABISA_ASST_AUDIO_GRAB_KB` | `64` | RAM ring for RTT ch1 `grab` / `stream` (`32`–`256` KB, USB build) |

## Log lines

All Assistant `A` log tags (`A PAY`, `A PAYH`, `A ALR`, `A INF`, `A SYNC`, `A GATE`, `A TRC`,
`A STAT`, `A PAW`, plus USB audio `A AUD`, `A EAR`, `A AST`, `A ADEC`, `A LVL`) are defined in
[log_format.md](log_format.md#assistant-a).

## Tests

`tests/zephyr/asst_sync`, `tests/zephyr/asst_pipe`, and `tests/zephyr/asst_gate` test the assistant
modules on Zephyr `native_sim` (`./tools/presubmit.sh --stage native`).
