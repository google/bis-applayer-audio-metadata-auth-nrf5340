# ABISA Dual-Scope (Local Live Oscilloscope & Controller)

A browser oscilloscope and interactive controller for ABISA on Nordic nRF5340 DKs. It runs locally
in **Chrome or Edge** using **Web Serial** and **Web Audio**. Web Serial handles Broadcaster (`TX`),
Broadcast Assistant (`BA`), and optional 3rd-DK Earbud Emulator (`EB`) J-Link VCOM0 logs and shell
commands. Web Audio captures live USB audio waveforms and drives optional headphone monitoring.

Works on **Windows** (built-in PowerShell, no installs), **macOS**, and **Linux** (stock `python3`
stdlib only; on macOS, Xcode Command Line Tools supplies `python3`). It works with stock `abisa`
firmware and needs no extra Python packages, native audio drivers, or SEGGER J-Link DLLs.

---

## Layout & Scope Lanes

- **Left Column (`BROADCASTER · TX`):** Sapphire-blue Broadcaster DK card with live LEDs
  (`L1`–`L4`), config/fault summary, and a curved `TX` bracket feeding `T1`–`T2`.

- **Top Scope (`TX SCOPE · BROADCASTER`):**

  - **`T1 · AUDIO`** — LC3 16 kHz mono stream and live fault overlays (`ALTER45`, `REPLAY`,
    `FREEZE`).

  - **`T2 · PA`** — Signed Periodic Advertising payloads (`200ms` blocks with live version tag:
    `v2 · SHA-256 · 2×100ms` 16-hex hashes or `v1 · CMAC · 4×50ms` 8-hex hashes; dashed `v1`/`v2`
    switch marker; freeze banner).

- **Bottom Scope (`BA SCOPE · VERIFIER + GATE`):**

  1. **`A1 · VERIFY`** — `PA vs BA Hash` (`O` OK, `X` Tamper, `E` Payload alert, `F` Frozen, gray
     can't-verify cells `L`/`S`/`G`/`N`/`A`/`U`/`P`/`B`, `#counter` labels, live version tag, and
     live hex hash comparison: 2×`100ms` 16-hex cells per BIS in v2, 4×`50ms` 8-hex cells in v1).
     `E` and `F` are Dual-Scope visual aliases for `A ALR` payload-level alerts; raw firmware
     `A PAY res=` emits `O X L S G N A U P B` (`docs/log_format.md`).

  2. **`A2 · RAW AUDIO`** — Raw received LC3 audio (`Right` channel of `"abisa assistant audio"`).

  3. **`A3 · GATE`** — `BASS Earbud Gate` (`HIGH · AUTH` / `LOW · MUTED`, `DEAUTH`,
     `RE-AUTH (3/3)`). On a v2 stream, also plots the 10-window (`1 s`) coverage credit line and
     distinguishes amber `DEAUTH (CREDIT)` (`why=credit`) from red tamper/alert deauthentications.

  4. **`A4 · EARBUD`** — Cyan `Earbud Audio` (`GATED · MUTED` overlay on deauthentication). Driven
     by the 3rd Earbud Emulator DK when connected, or by the BA-emulated earbud in 2-DK mode.

- **Right Column (Split):**

  - **Top:** Emerald-teal **Broadcast Assistant (`BA`)** DK card, live LEDs (`L1`–`L4`), verifier
    readout, and (on v2 streams) the 10-segment coverage credit gauge (`BA` bracket → `A1`–`A3`).

  - **Middle:** **`BAP / BASS CONTROL`** pill (`BIS_Sync = 1 · PLAY` / `BIS_Sync = 0 · MUTE`).

  - **Bottom:** Cyan **Earbud** card (`EB` bracket → `A4`). Switches automatically between **Earbud
    Emulator (`BASS Sink DK`)** with live LEDs and `E` telemetry when a 3rd DK is plugged in, and
    **`Emulated (from BA)`** in 2-DK mode.

---

## Quick Start

### 1. Plug in the nRF5340 DKs

- **TX Broadcaster DK:** Plug USB into the **J-Link / IMCU port (`J2`, short edge)** and power ON.

- **Broadcast Assistant (`BA`) DK:** Plug USB into **`J2` (short edge)** and power ON.

- **Optional BA stereo USB audio (`A2` Raw Audio + `A4` BA-Emulated Earbud):** Flash `apps/assistant`
  with `-DFILE_SUFFIX=usb` and plug a 2nd USB cable into its **nRF USB** port (`J3`, long edge). It
  enumerates as `"abisa assistant audio"`.

- **Optional 3rd DK — Earbud Emulator (`EB`, `apps/earbud`):**

  - Plug USB into **`J2` (short edge)** for live `E` telemetry, `PA_Sync`/`BIS_Sync` state, and live
    LEDs (`L1`–`L4`).

  - For real 3rd-DK audio on Lane **`A4 · EARBUD`**, flash `apps/earbud` with `-DFILE_SUFFIX=usb`
    and plug a USB cable into **nRF USB** (`J3`, long edge). It enumerates as `"abisa earbud audio"`
    (PID `0x0101`).

  - If the 3rd DK is attached over serial only, Lane `A4` falls back to `"abisa assistant audio"`
    Left channel (or `E BUD` / `E AUD` playing/muted state).

- Close any other serial terminals (PuTTY, Tera Term, nRF Serial Terminal) holding the COM ports.

### 2. Launch the Local Scope

Chrome and Edge require `http://127.0.0.1` / `http://localhost` (or `https://`) for Web Serial and
Web Audio (`file://` is blocked). Both launchers start on port `8765` and auto-increment up to
`8784` if the port is busy:

- **Windows:** Double-click **`start_scope.cmd`** (or run
  `powershell -ExecutionPolicy Bypass -File start_scope.ps1`). Chrome or Edge opens at
  `http://127.0.0.1:8765/`.

- **macOS / Linux (Terminal):**

  ```sh
  bash start_scope.sh
  ```

  *(Or `./tools/scope/start_scope.sh` from the repository root. Running from Terminal avoids macOS
  Gatekeeper popups on browser-downloaded zips. On macOS, install Xcode Command Line Tools if
  `python3` is missing. On Linux, make sure your user can access `/dev/ttyACM*`, e.g. via `dialout`.)*

- **Static HTTPS host or SSH port-forward:** You can also serve this directory over `https://` or
  forward port `8765` over SSH. All USB serial and audio access stays local in your browser.

### 3. Connect Inside the App

1. Click **Connect TX** and pick the TX DK's **VCOM0** port (the **lowest-numbered** of the 3
   `JLink CDC UART Port` entries for that board).

2. Click **Connect Assistant** and pick the Assistant DK's **VCOM0** port. The app probes
   `abisa status` to confirm board roles, warns if `VCOM1`/`VCOM2` was picked, and sends
   `abisa log hashes on` so live `PA vs BA` hex hashes appear right away.

3. *(Optional 3rd DK)* Click **Connect Earbud** and pick the Earbud Emulator DK's **VCOM0** port
   (auto-detected from `E` logs or `abisa earbud;` status). Use **Swap** if reversed, or
   **Reconnect** next time to reopen and auto-assign up to 3 saved ports.

4. Click **USB Audio** (with `abisa assistant audio` selected) for live `A2` + `A4` waveforms. If a
   3rd Earbud DK with USB audio is plugged in, click **EB Audio** (`abisa earbud audio`) to drive
   Lane `A4` and the Left headphone monitor directly from the 3rd DK.

   - Use **Monitor** (`Muted` / `Stereo (L=EB, R=Raw)` / `Earbud` / `Raw Audio`) to listen on
     headphones.

   - *No Assistant USB audio cable?* With `-DFILE_SUFFIX=usb`, click **Meter ON**
     (`abisa audio meter on`) to drive the audio lanes over serial.

---

## Windows Stereo USB Audio Tip

Windows sometimes defaults new USB microphones to **1 channel** or enables **Audio Enhancements**,
mixing Left (Earbud) and Right (Raw Audio) in 2-DK mode. If you see a **MONO WARN** badge:

1. Open **Windows Settings → System → Sound → All sound devices → `abisa assistant audio`**.

2. Set **Format** to **2 channel, 16 bit** and turn **Audio enhancements** **Off**.

3. Click **USB Audio** twice in the scope to reconnect.

---

## Modes & Controls

| Feature | How to use |
| :--- | :--- |
| **DK ↔ DK / Assistant-Only** | Toggle in top-left. Use **Assistant-Only** when verifying another ABISA broadcaster without a TX DK. |
| **Optional 3rd Earbud DK (`EB`)** | Click **Connect Earbud** anytime (or preview with `?demo=3dk`). Unplugging or running without it uses BA-emulated earbud mode. |
| **Demo Simulator** | Click **Demo Sim** to try the 60 fps scope and fault buttons without hardware (defaults to v2; pass `?proto=1` for v1, `?demo=showcase` or check **Auto-Cycle** to loop Alter45, Replay, Freeze, and v2 signing outage). |
| **Offline Log Replay** | Click **Load Logs** and pick 1, 2, or 3 saved TX (`T`), Assistant (`A` or legacy `R`), and Earbud (`E`) `.log` files (supports v1, v2, and live `abisa proto 1\|2` switches, unwrapping 8-bit v2 counters and pairing logs by `(version, Timestamp, Counter)`). |
| **Payload Version & PA** | Bottom TX dock selects **Proto** (`v2 (SHA-256)` / `v1 (CMAC)` → `abisa proto 1\|2`), **PA** (`50ms`, `100ms`, `110ms`, `200ms`), **Signal**, and **Hash** (`abisa hash on\|off`). |
| **Interactive Faults** | Bottom bar or keys: **`1`** `Alter45 3s`, **`2`** `Replay` (5 payloads), **`3`** `Freeze 6s`, **`0`** `Clear`. |
| **Pause / Presentation** | **`Space`** pauses/resumes; **`F`** (or **Full**) toggles clean 16:9 fullscreen (`Esc` to exit). |
| **Record WebM** | Click **● Rec** to record the 1920×1080 scope canvas (plus live stereo audio if active) to `.webm`. |
| **Raw Console** | Click **Console** to view live TX / BA / EB logs, send `abisa ...` shell commands, or export `abisa_tx_*.log`, `abisa_asst_*.log`, and `abisa_eb_*.log`. |
