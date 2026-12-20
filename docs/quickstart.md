# Quickstart Tutorial: ABISA Broadcast, Verification & Optional Earbud Emulator DK

Flash 2 Nordic nRF5340 DKs (1 Broadcaster, 1 Broadcast Assistant), connect over serial consoles on
Windows or Linux, and confirm the Assistant checks live LC3 audio against signed Periodic
Advertising (`PA`) hashes. You can also view raw hex hashes, read live stats, or add a 3rd DK
(`apps/earbud`) as a BASS Earbud Emulator (the Broadcast Sink) to test real earbud gating end to
end.

**Key management is out of scope** for this demo: it assumes a separate mechanism establishes the
trust anchor, provisions the broadcaster's private signing key, and distributes public keys to
receivers and Broadcast Assistants. Out of the box, both boards use a public interoperability test
key ([SECURITY.md](../SECURITY.md)).

For full shell and log tables, see [broadcaster.md](broadcaster.md), [verifier.md](verifier.md),
[log_format.md](log_format.md), [bringup.md](bringup.md), and
[apps/earbud/README.md](../apps/earbud/README.md).

---

## 1. Hardware Setup

1. Take 2 **nRF5340 DKs**: label 1 **TX (Broadcaster)** and 1 **Assistant (BAP Broadcast
   Assistant / verifier)**.

2. Plug a USB data cable into each board's **J-Link / IMCU port (`J2`, short edge next to the power
   switch)** — not the **nRF USB** port (`J3`, long edge, only for optional `-DFILE_SUFFIX=usb`
   stereo USB audio).

3. Flip the power switch **ON** on both DKs.

---

## 2. Build and Flash Both Boards

Run `west` from `${NCS_DIR:-$HOME/ncs}` through the nRF Connect SDK v2.9.0 toolchain launcher:

```sh
# List connected nRF5340 DK J-Link serial numbers
nrfutil device list

# Build Broadcaster (default random Broadcast ID per boot) and Assistant
nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- \
  west build -p auto -b nrf5340dk/nrf5340/cpuapp --sysbuild \
  -d bis-applayer-audio-metadata-auth-nrf5340/build_tx \
  bis-applayer-audio-metadata-auth-nrf5340/apps/broadcaster

nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- \
  west build -p auto -b nrf5340dk/nrf5340/cpuapp --sysbuild \
  -d bis-applayer-audio-metadata-auth-nrf5340/build_asst \
  bis-applayer-audio-metadata-auth-nrf5340/apps/assistant

# Flash both boards (replace <TX_SERIAL> and <BA_SERIAL> with serials from `nrfutil device list`)
nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- \
  west flash -d bis-applayer-audio-metadata-auth-nrf5340/build_tx -r nrfutil --recover --dev-id <TX_SERIAL>

nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- \
  west flash -d bis-applayer-audio-metadata-auth-nrf5340/build_asst -r nrfutil --recover --dev-id <BA_SERIAL>
```

> **Company ID (`CONFIG_ABISA_COMPANY_ID`):** Defaults to `0xFFFF` (Bluetooth SIG reserved test ID).
> To use your assigned Company ID, pass `-- -DCONFIG_ABISA_COMPANY_ID=0x....` to both builds.
>
> **Optional — fixed Broadcast ID (`-DFILE_SUFFIX=lab`):** Append `-- -DFILE_SUFFIX=lab` to the
> broadcaster build if you want 1 lab board to keep its Broadcast ID and monotonic
> timestamp/counter limits across reboots. Give each board a **unique**
> `-DCONFIG_ABISA_TX_BROADCAST_ID=0x......` (2 broadcasters sharing 1 fixed ID look like replays),
> and reflash **without** `--recover` so saved flash limits stay intact (or run `abisa reset` on
> Assistant after a full erase).
>
> **Multiple kits in 1 room:** Set a unique name with
> `-DCONFIG_ABISA_TX_BROADCAST_NAME="abisa kit 2"` on TX and run `abisa target name "abisa kit 2"`
> (or `abisa target id <hex>`) on Assistant.

---

## 3. Connect Serial Consoles to Both Boards

Both boards print live logs and run a Zephyr shell (`uart:~$`) over J-Link VCOM at **`115200` baud,
`8N1`, flow control `None`**.

### Finding VCOM0 on Windows (3 Ports per DK)

Each DK shows up as **3** `JLink CDC UART Port (COMx)` ports (`VCOM0`, `VCOM1`, `VCOM2`):

- **`VCOM0` (app core — use this port):** Carries all `T` / `A` logs and the `uart:~$` shell.
  Usually the **lowest-numbered COM port** of the 3 for that board.

- `VCOM1` is the network core; `VCOM2` is unused.

- Press **`Enter`** after connecting — `VCOM0` immediately prints `uart:~$`.

### Recommended Tools

1. **Nordic nRF Connect for Desktop → Serial Terminal** *(best for 2 DKs on Windows)* — install
   [nRF Connect for Desktop](https://www.nordicsemi.com/Products/Development-tools/nRF-Connect-for-Desktop)
   and open 2 instances. Each DK is grouped by J-Link serial number; pick its 1st VCOM port at
   `115200` baud.

2. **PuTTY / Tera Term** — open 1 window per board on its `VCOM0` port (2 windows total, `115200`,
   `8N1`, Flow control = `None`).

3. **SEGGER J-Link RTT Viewer** *(no COM ports needed)* — both apps mirror logs and shell
   (`rtt:~$`) on **RTT Channel 0** (USB, J-Link serial, device `nRF5340_xxAA_APP`, SWD `4000 kHz`,
   Auto Detection).

4. **ABISA Dual-Scope (Browser Oscilloscope & Controller)** *(optional graphical view)* — open the
   local Chrome/Edge scope ([tools/scope/README.md](../tools/scope/README.md)) to watch live
   `PA vs BA` hashes and stereo audio waveforms, trigger faults with hotkeys, and use the raw shell.

*(On Linux, use the 1st `/dev/ttyACM*` of each DK's trio, e.g. `picocom -b 115200 /dev/ttyACM0`.)*

---

## 4. Configure and Start the Broadcast

Both boards **start automatically at boot** — no start command needed:

- **Broadcaster (`TX`)** runs crypto self-tests (`AES-128-CMAC`, `SHA-256`, `Ed25519`), advertises
  as **`"abisa TX"`** at `+3 dBm`, and streams 16 kHz mono LC3 (`10ms` frames, `40` octets/SDU) in
  1 BIS. By default it sends ABISA v2 payloads (`200ms` = `2` windows × `10` frames, salted SHA-256)
  into its `100ms` PA train; run `abisa proto 1` to switch live to v1 (`4` × `5` frames, AES-CMAC).

- **Broadcast Assistant (`BA`)** scans for **`"abisa TX"`**, syncs to `PA` and `BIG`, and starts verifying
  every payload against received LC3 frames.

### Common Shell Commands

On **Broadcaster (`uart:~$`)**:

```text
abisa status                        # Broadcast ID, payload version, state, TX power, PA interval
abisa proto 2                       # Switch live to v2 (SHA-256, 2x100ms) or 1 (CMAC, 4x50ms)
abisa signal varied                 # Default non-repeating melody
abisa signal tone 440               # Steady 440 Hz tone (tests repetitive audio)
abisa signal silence                # Digital silence
abisa txpower 0                     # Advertising + BIG TX power (-40..+3 dBm, saved in flash)
abisa txpower default               # Restore +3 dBm default
abisa pa 100                        # PA interval in ms (10..1000ms, e.g. 50 or 100, saved in flash)
abisa hash off                      # Pause signing (sends 0xFFFF placeholder AD)
abisa hash on                       # Resume signing
abisa radio off                     # Silence Bluetooth across reboots (abisa radio on restores)
```

On **Assistant (`uart:~$`)** (scan filter is saved in flash across resets):

```text
abisa target                        # Show current scan filter
abisa target name "abisa TX"        # Match Broadcast Name substring
abisa target id a9d2d2              # Match exact 24-bit hex Broadcast ID
abisa target any                    # Sync to any ABISA-capable broadcast
abisa target default                # Restore build default ("abisa TX")
```

---

## 5. Confirm Received Audio Checks Out Against Signed Hashes

In `1–1.5 s` after boot, **Assistant** prints its sync sequence followed by 1 `A PAY` verdict line
every `200ms` (default builds assign a random Broadcast ID — shown as `3c7a1f` below — and start
`ts=` at uptime seconds; `-DFILE_SUFFIX=lab` fixes `bid=a9d2d2` and flash-resumed `ts=` starting at
`0x40000000`):

```text
1180 A SYNC pa=creating bid=3c7a1f name="abisa TX" nosync=0
1310 A SYNC pa=synced bid=3c7a1f interval_ms=100
1490 A SYNC big=synced bis=1 mask=1 after_pa_ms=180
1710 A INF kind=locked v=0
1710 A PAY c=42 ts=10 lag=8000 s0=16777216 d=0 res=OO ok=2 tam=0 cv=0 v=2 cr=10
1710 A INF kind=first_ok v=400 big_ms=220
1910 A PAY c=43 ts=10 lag=8000 s0=16777236 d=0 res=OO ok=4 tam=0 cv=0 v=2 cr=10
2110 A PAY c=44 ts=10 lag=8000 s0=16777256 d=0 res=OO ok=6 tam=0 cv=0 v=2 cr=10
```

### Reading `A PAY`

- **`c=42`:** Payload counter (8-bit on air in v2, 16-bit in v1; matches `c=42` on TX `T PAY`).

- **`s0=16777216 d=0`:** Assistant frame slot for window 0 (internal slot index starting at `2^24`) and alignment shift `d` (`0` = no controller slip).

- **`res=OO`** (or **`res=OOOO`** in v1): 1 letter per window (`2` × `100ms` 10-frame windows in v2; `4` × `50ms` 5-frame windows in v1 — `200ms` either way):

  - **`O` (`ok`):** All LC3 frames in the window matched the Ed25519-signed `PA` hash.

  - **`X` (`tamper`):** Audio hash mismatch detected (also logs `A ALR`). Payload-level alerts
    (`replay`, `frozen_pa`, `signature`, `broadcast_id`, `malformed`) log `A ALR` with no `A PAY`
    line, and appear as `E` (`Payload alert`) or `F` (`Frozen`) in Dual-Scope.

  - **`L` / `S` / `G` / `N` / `A` / `U` / `P` / `B` (`can't verify`):** Covers radio loss (`L`),
    slip (`S`), gap (`G`), and no frames (`N`). Also covers ambiguous repetitive audio (`A`),
    unresolved at deadline (`U`), unplaced (`P`), and BIS not synced (`B`). These count under `cv=`
    and never trigger a tamper alert (in v2, unverified windows subtract from coverage credit `cr=`).

- **`ok=6 tam=0 cv=0`:** Cumulative verified, tampered, and can't-verify window counts since boot
  or `abisa reset`.

- **`v=2 cr=10`** *(v2 only)*: Payload version and coverage credit (`0..10` × `100ms`; at `0` the
  gate mutes with `why=credit` until verified audio resumes).

### LED Indicators (`LED1`–`LED5`)

Each DK has 5 green LEDs (`LED1`–`LED4` user grid, plus `LED5` near the J-Link USB port):

| Silkscreen | Broadcaster (`TX`) | Broadcast Assistant (`BA`) |
| :--- | :--- | :--- |
| **`LED1`** | **Solid ON** while streaming (`BIG` up, not suspended); **OFF** when stopped, suspended, or `abisa radio off`. | **Solid ON** while `PA` + `BIG` synced; **OFF** while scanning or syncing. |
| **`LED2`** | **Pulses (`30ms`)** on each `PA` write (every `200ms`). | **Pulses (`60ms`)** on each fully verified payload (`res=OO` in v2 / `res=OOOO` in v1, every `200ms`). |
| **`LED3`** | **Solid ON** when signing is **off** (`abisa hash off`, pending flash save, or failed self-test); **OFF** when signing. | **Solid ON** while streaming if `> 1 s` passed with no fully verified payload; **OFF** while verifying cleanly. |
| **`LED4`** | **Solid ON** while any fault (`abisa fault ...`, including `suspend`) is armed or active; **OFF** when clean. | **Solid ON for `3000ms`** on any tamper alert (`A ALR`), then **blinks (`250ms` on/off)** while the earbud gate stays deauthenticated; **OFF** when authenticated. |
| **`LED5`** | **Power / J-Link OB status** (debugger MCU): solid when powered; flickers during flash/serial/RTT. | Same — **Power / J-Link OB status**. |

### Quick Live Tamper Check

Inject 1 altered audio frame on **Broadcaster**:

```text
uart:~$ abisa fault alter
alter armed
```

TX flips 1 byte of 1 LC3 frame *after* hashing it. Within `< 600ms`, **Assistant** flags that exact
window (`X`), emits `A ALR kind=altered`, and returns to `res=OO` on the next payload:

```text
25710 A ALR kind=altered c=162 w=0 n=1 v=2
25710 A PAY c=162 ts=34 lag=8000 s0=16779616 d=0 res=XO ok=323 tam=1 cv=0 v=2 cr=10
25910 A PAY c=163 ts=34 lag=8000 s0=16779636 d=0 res=OO ok=325 tam=1 cv=0 v=2 cr=10
```

---

## 6. Viewing Raw Hex Hashes on Both Boards

### Broadcaster (Always Printed on `T PAY`)

Every `200ms`, TX prints `h=` with its window hashes (2 × 8-byte / 16-hex-char salted SHA-256 hashes
in v2, or 4 × 4-byte / 8-hex-char CMAC hashes in v1):

```text
14185 T PAY c=42 ts=10 lag=8000 f=840 h=0115e03a70d85317,bb4929f3eed7855f bid=3c7a1f v=2
```

*(Run `abisa log frames on` on TX to also log per-frame SDU CRC-32s on `T FRM`.)*

### Assistant (Opt-In via `abisa log hashes on`)

Turn on hex hash output on **Assistant** to see signed `PA` hashes (`pa=`) beside locally computed
audio hashes (`rx=`):

```text
uart:~$ abisa log hashes on
hash log on
```

Each finalized payload now prints `A PAYH` right below `A PAY`:

```text
14310 A PAY c=42 ts=10 lag=8000 s0=16777216 d=0 res=OO ok=84 tam=0 cv=0 v=2 cr=10
14310 A PAYH c=42 pa=0115e03a70d85317,bb4929f3eed7855f rx=0115e03a70d85317,bb4929f3eed7855f
```

- Clean payload (`res=OO` / `res=OOOO`): `pa=` matches TX `T PAY h=` for the same `(ts, c)`, and `rx=` matches `pa=`.

- Tampered frame (`abisa fault alter` → `res=XO` / `res=OXOO`): `rx=` diverges from `pa=` in the altered window.

- Missing frame (`res=OL` / `res=OOLO`): `rx=` prints 16 dashes (`----------------` in v2, or `--------` in v1) for that window.

- Turn off anytime with `abisa log hashes off`.

---

## 7. Viewing Statistics on Both Boards

Both boards print periodic stats **every `10 s`** and on demand via **`abisa status`**:

- **Broadcaster (`T STAT` every `10 s`):**
  ```text
  20000 T STAT frames=1980 null=0 q=2 pa=99 cpu=14 nowr=0 ext=0 skip=0 alt=0 ovf=0 err=0
  ```
  Frames sent (`frames`), slip events (`null`), queue depth (`q`), `PA` writes (`pa`), CPU % (`cpu`),
  unwritten payloads (`nowr`), faults (`ext`, `skip`, `alt`), ring overflows (`ovf`), errors (`err`).

- **Assistant (`A STAT` every `10 s`, `A PAW kind=stat` every `60 s`):**
  ```text
  20000 A STAT ok=392 tam=0 cv=0 loss=0 slip=0 gap=0 nof=0 amb=0 unr=0 unp=0 alr=0 slips=0 gaps=0 pay=98 rep=98 first_ok_ms=1710 qdrop=0/0
  ```
  Verified/tampered/can't-verify totals + breakdown, alerts (`alr`), distinct/repeated payloads
  (`pay`/`rep`), device uptime at the 1st OK (`first_ok_ms`; join latency is on
  `A INF kind=first_ok v=<pa_ms> big_ms=<big_ms>`), queue drops (`qdrop`), and `PA` RSSI/missed
  events every `60 s`.

- **On-demand summary:** Run `abisa status` on either board for a full human-readable readout; run
  `abisa reset` on Assistant to zero cumulative counters and replay memory.

---

## 8. Optional 3rd DK: BASS Earbud Emulator (`apps/earbud`)

With a 3rd nRF5340 DK, flash `apps/earbud` as a BASS Earbud Emulator (`abisa earbud`, the LE Audio
Broadcast Sink) to test real earbud gating without physical LE Audio earbuds. It knows nothing about
ABISA — it just obeys the Assistant's BASS gate (`bis=0` on tamper, `bis=1` after re-auth).

### Build and Flash

From `${NCS_DIR:-$HOME/ncs}` (add `-- -DFILE_SUFFIX=usb` to listen to the gated audio on your PC
over **nRF USB** as `"abisa earbud audio"`):

```sh
nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- \
  west build -p auto -b nrf5340dk/nrf5340/cpuapp --sysbuild \
  -d bis-applayer-audio-metadata-auth-nrf5340/build_eb \
  bis-applayer-audio-metadata-auth-nrf5340/apps/earbud

nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- \
  west flash -d bis-applayer-audio-metadata-auth-nrf5340/build_eb -r nrfutil --recover --dev-id <EB_SERIAL>
```

### Pair and Test Gating

Open the Earbud DK's `VCOM0` console (`115200` `8N1`), then run on **Assistant**:

```text
abisa buds scan                      # lists "act=found addr=<earbud addr> ..."
abisa buds pair <earbud addr> random # bonds via Just Works and pushes PA/BIS via BASS
abisa status                         # confirm "bud 0: ... connected linked=1 src=0 bis=1 pa=2"
```

Once Earbud prints `E BUD act=big_synced` and `E AUD act=start`, run `abisa fault alter` (or
`abisa fault alter45 3`) on **Broadcaster** and watch Earbud mute and rejoin after 3 clean payloads:

```text
E BASS act=bis_req src=0 bis=0       # Assistant gate deauthenticates (audio mutes)
E BUD act=big_stop src=0 bis=1 why=bis0
...
E BASS act=bis_req src=0 bis=1       # Assistant gate re-authenticates (audio resumes)
E BUD act=big_synced src=0 bis=1 ms=80
```

- **Earbud LEDs:** `LED1` flashes while advertising / solid when connected; `LED2` flashes at 5 Hz
  while decoding; `LED3` blinks while acquiring PA / solid when synced; `LED4` blinks 2 Hz while
  gated off (`bis=0`).

- **Unpair:** Run `abisa buds forget` on Assistant and `abisa unpair` on Earbud.

- For 2-earbud pairs (`CONFIG_ABISA_EB_LOCATION=0x1` / `0x2`), USB listening, and RTT streaming,
  see [apps/earbud/README.md](../apps/earbud/README.md).
