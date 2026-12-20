# bis-applayer-audio-metadata-auth-nrf5340

A prototype of **ABISA** (App-layer authentication of BIS Audio) for Bluetooth LE Audio Broadcast
Isochronous Streams (BIS), built for the Nordic nRF5340 DK alongside a portable C core, host
simulator, and browser oscilloscope. ABISA protects a BIS stream by publishing signed short hashes
of consecutive audio windows in Periodic Advertising ([docs/protocol.md](docs/protocol.md)).

> **Note:** This is not an officially supported Google product. It is intended for demonstration
> purposes only, not for production use. All code, tests, and documentation were generated with AI
> coding tools under the author's guidance.

**Key management is out of scope** for this demo. It assumes a separate mechanism establishes the
trust anchor, provisions the broadcaster with its Ed25519 private signing key, and distributes
trusted public keys to receivers and Broadcast Assistants. Default builds use a public
interoperability test key ([SECURITY.md](SECURITY.md)).

## Documentation and user manuals

Start with the **Quickstart Tutorial** to flash and run 2–3 DKs over serial consoles. Or open the
**Dual-Scope Oscilloscope** guide for a live browser view in Chrome/Edge (including hardware-free
Demo Sim mode).

| Guide | Document | Covers |
| :--- | :--- | :--- |
| **Quickstart Tutorial** | [docs/quickstart.md](docs/quickstart.md) | Flashing Broadcaster, Broadcast Assistant (`BA`), and optional 3rd Earbud Emulator DKs, serial consoles, live hex hashes and stats, fault injection, and `LED1`–`LED5` meanings |
| **Dual-Scope Oscilloscope** | [tools/scope/README.md](tools/scope/README.md) | Browser Web Serial + Web Audio scope in Chrome/Edge, Demo Sim (no hardware), offline log replay, fault hotkeys, and WebM recording |
| **Earbud Emulator** | [apps/earbud/README.md](apps/earbud/README.md) | 3rd-DK BASS Broadcast Sink emulator for testing the assistant's earbud gate, plus USB and RTT audio playback |
| **Architecture Overview** | [docs/architecture.md](docs/architecture.md) | Before/after block diagrams of what ABISA adds to a Broadcast Source, Broadcast Assistant, and Broadcast Sink, and where the LC3 codec sits |
| **Protocol Specification** | [docs/protocol.md](docs/protocol.md) | ABISA v2 (salted truncated SHA-256, default) and v1 (AES-128-CMAC) over-the-air AD formats, configurable Company ID (default `0xFFFF`), Ed25519 signatures, coverage credit, and reference vectors |
| **Broadcaster Reference** | [docs/broadcaster.md](docs/broadcaster.md) | Broadcaster CLI commands, test signals, fault injectors, PA intervals, and `-DFILE_SUFFIX=lab` persistence |
| **Assistant Reference** | [docs/assistant.md](docs/assistant.md) | Assistant threads, scan watchdog, BASS earbud gate, CLI commands, and Kconfig options |
| **Verifier Reference** | [docs/verifier.md](docs/verifier.md) | Assistant verifier design, lock/verdict state machine, tampering vs can't-verify separation, and known limits |
| **Log Format Reference** | [docs/log_format.md](docs/log_format.md) | Structured Broadcaster (`T`), Assistant (`A`), and Earbud (`E`) log line grammar and field definitions |
| **Hardware Bring-Up & OTA** | [docs/bringup.md](docs/bringup.md) | Multi-DK bring-up checks, RTT bridging, and automated over-the-air test suites |
| **RTT Audio Streaming** | [docs/rtt_audio_stream.md](docs/rtt_audio_stream.md) | Binary framing and capture workflow for `abisa audio grab` and `abisa stream` on RTT channel 1 |
| **State-Transition & BIG Resume Timing** | [docs/state_transition_timing.md](docs/state_transition_timing.md) | Measured nRF5340 TX `Configured ↔ Streaming`, PA-synced RX BIG resume (`40–1,000ms` PA), delegated BASS `Modify Source` (`51.25ms` ACL), and cold acquisition latencies |
| **BIS Pause Behavior Notes** | [docs/nRF_Zephyr_BIS_pause_behavior.md](docs/nRF_Zephyr_BIS_pause_behavior.md) | SoftDevice Controller vs Zephyr LL BIS PDU and host status behavior during audio pauses |

## Demo videos

3 short 1080p30 walkthroughs (< 10 MB each):

<details>
<summary><strong>1. Protocol explainer</strong> — over-the-air AD layout, 5-frame CMAC windows, Ed25519 signing, sliding-window verification, and reactive BASS gating</summary>

https://github.com/user-attachments/assets/8407ab54-1251-4a13-bfb4-4942eb35c547

</details>

<details>
<summary><strong>2. Alignment explainer</strong> — unaligned join, lag-window search, shift trellis, and how slips, gaps, and loss stay "can't verify" instead of triggering false alerts</summary>

https://github.com/user-attachments/assets/169df476-9101-4675-9132-d50b3128f37c

</details>

<details>
<summary><strong>3. 3-DK live Dual-Scope demo</strong> — live Broadcaster (<code>TX</code>), Broadcast Assistant (<code>BA</code>), and Earbud Emulator (<code>EB</code>) DKs in Dual-Scope across clean playback, <code>alter45</code>, <code>replay</code>, and <code>freeze</code> faults</summary>

https://github.com/user-attachments/assets/67294558-fda3-4324-8505-35e2726e0b34

</details>

## Repository layout

- `core/`: standalone C99 library (no RTOS, no dynamic allocation) for the
  [over-the-air AD format](docs/protocol.md), salted SHA-256 (v2) + AES-128-CMAC (v1) + Ed25519
  crypto (OpenSSL 3.x on host, PSA Crypto on nRF5340 CC312), payload builder (`abisa_builder`), and
  stream verifier (`abisa_verifier`, v1 + v2 with coverage credit).

- `logic/`: portable C99 app logic — broadcaster engine + test signals (`abisa_tx`, `abisa_signal`),
  BASS earbud gate (`abisa_gate`), earbud emulator controller (`abisa_bud`), structured log
  formatting (`abisa_rxlog`), and USB/earbud audio modeling (`abisa_audio_in`, `abisa_earbud`,
  `abisa_pcm`).

- `apps/`: 3 nRF5340 DK firmware apps (`broadcaster`, `assistant`, and the
  [`earbud`](apps/earbud/README.md) emulator sink) built on Zephyr / nRF Connect SDK v2.9.0 with
  Nordic's SoftDevice Controller on the network core via sysbuild.

- `sim/`: `abisa_sim`, a deterministic end-to-end host simulator scoring broadcaster, channel,
  verifier, and gate behavior against acceptance targets `A1`–`A6`, `A9`, and `A10` (v2 coverage
  credit against a ground-truth reference oracle; `A7` and `A8` are hardware checks in
  [docs/bringup.md](docs/bringup.md)), including `--proto 1|2`, `--accept`, `--pa-ms`, `--ber`,
  `--null-lost`, and `credit`/`ber` scenarios.

- `tests/`: host CTest suites (`-Werror`, ASan, UBSan) and `tests/zephyr/` Zephyr `native_sim`
  Ztest integration suites (`crypto_psa`, `pa_writer`, `asst_gate`, `asst_pipe`, `asst_sync`).

- `tools/`: browser [Dual-Scope](tools/scope/README.md) oscilloscope plus Python helpers
  (`xcheck.py`, `abisa_log.py`, `compare.py`, `ota_run.py`, `rtt_bridge.py`, `abisa_grab.py`) and
  `presubmit.sh`.

- `docs/`: user guides, protocol spec, and technical references (linked in the table above).

Implements the ABISA v2 (default) and v1 over-the-air payload formats
([docs/protocol.md](docs/protocol.md)) on top of standard Bluetooth Core, BAP, BASS, LC3, SHA-256
(FIPS 180-4), AES-CMAC (RFC 4493), and Ed25519 (RFC 8032) specs and the nRF Connect SDK.

## Prerequisites

- **Standalone host core and logic tests (no Zephyr/NCS SDK needed):** CMake >= 3.20, Ninja, a C99
  compiler (GCC or Clang with ASan/UBSan), and OpenSSL >= 3.0 dev libraries (`libssl-dev`). Python
  >= 3.10 with `cryptography` (`pip install cryptography`) also runs `test_xcheck` and
  `tools/xcheck.py`.

- **Host simulator (`abisa_sim`) and LC3 audio tests (`test_signal`, `test_audio`, `test_tools`):**
  Needs `liblc3` (Apache-2.0). CMake checks `-DABISA_LC3_DIR=<path>`, then env `$NCS_DIR/modules/lib/liblc3`,
  then `../modules/lib/liblc3` (when cloned inside an NCS workspace). Without `liblc3`, CMake skips
  those targets cleanly and builds the rest of the host suite.

- **Browser Dual-Scope (`tools/scope/`):** Chrome or Edge on Windows (uses built-in PowerShell, no
  installs), macOS, or Linux (uses stock `python3` stdlib only; works without hardware in **Demo Sim**).

- **Firmware and `native_sim` suites:** Nordic `nrfutil` (`sdk-manager` and `device`) with **nRF
  Connect SDK v2.9.0** at `${NCS_DIR:-$HOME/ncs}`. Clone this repo at
  `${NCS_DIR:-$HOME/ncs}/bis-applayer-audio-metadata-auth-nrf5340` (or export `NCS_DIR`). Optional:
  SEGGER J-Link (`libjlinkarm`) for `tools/rtt_bridge.py`.

## Build and test

### Host tests and simulator

From inside the cloned repo:

```sh
cmake -S tests -B build_host -G Ninja
ninja -C build_host
ctest --test-dir build_host -LE open_finding --output-on-failure
```

*(Outside an NCS workspace, prefix with `NCS_DIR=/path/to/ncs cmake ...` or pass
`-DABISA_LC3_DIR=/path/to/liblc3` to include `abisa_sim` and LC3 tests. Tests labeled `open_finding`
— `adv_fa_*`, `adv_miss_*`, and `adv_robust_no_false_ok` — are tracked known-limit probes in
[docs/verifier.md](docs/verifier.md); run them separately with
`ctest --test-dir build_host -L open_finding`.)*

When `liblc3` is available, run the simulator CLI directly:

```sh
./build_host/abisa_sim --help
```

### Browser Dual-Scope oscilloscope

Works with live DKs or hardware-free via **Demo Sim** ([tools/scope/README.md](tools/scope/README.md)):

```sh
# macOS / Linux (on Windows, double-click tools/scope/start_scope.cmd)
./tools/scope/start_scope.sh
```

### nRF5340 DK firmware

Run firmware builds from `${NCS_DIR:-$HOME/ncs}` through the toolchain launcher (full walkthrough in
[docs/quickstart.md](docs/quickstart.md) and [docs/bringup.md](docs/bringup.md)):

```sh
nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- west build -p auto -b nrf5340dk/nrf5340/cpuapp --sysbuild -d bis-applayer-audio-metadata-auth-nrf5340/build_tx bis-applayer-audio-metadata-auth-nrf5340/apps/broadcaster
nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- west build -p auto -b nrf5340dk/nrf5340/cpuapp --sysbuild -d bis-applayer-audio-metadata-auth-nrf5340/build_asst bis-applayer-audio-metadata-auth-nrf5340/apps/assistant
```

The Manufacturer Specific Data Company ID defaults to `0xFFFF` (Bluetooth SIG's reserved internal
and interoperability test ID). To use your assigned Company ID, pass
`-- -DCONFIG_ABISA_COMPANY_ID=0x....` to both firmware builds and `-DABISA_COMPANY_ID=0x....` to
host CMake builds. With a custom Company ID, `test_vectors` runs its CMAC, SHA-256, and Ed25519
checks and skips the static `0xFFFF` AD/PA reference vectors.

Add `-DFILE_SUFFIX=usb` on the assistant to stream stereo USB audio over the DK's **nRF USB** port
(`J3`, long edge: right = raw received audio, left = gated earbud audio). This build also enables
RTT audio captures (`abisa audio grab` / `abisa stream`, [docs/rtt_audio_stream.md](docs/rtt_audio_stream.md)):

```sh
nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- west build -p auto -b nrf5340dk/nrf5340/cpuapp --sysbuild -d bis-applayer-audio-metadata-auth-nrf5340/build_asst_usb bis-applayer-audio-metadata-auth-nrf5340/apps/assistant -- -DFILE_SUFFIX=usb
```

Add `-DFILE_SUFFIX=lab` on the broadcaster for a fixed Broadcast ID with monotonic timestamps and
counters saved across reboots ([docs/broadcaster.md](docs/broadcaster.md)); run at most 1 board per
Broadcast ID and reflash without `--recover`:

```sh
nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- west build -p auto -b nrf5340dk/nrf5340/cpuapp --sysbuild -d bis-applayer-audio-metadata-auth-nrf5340/build_tx bis-applayer-audio-metadata-auth-nrf5340/apps/broadcaster -- -DFILE_SUFFIX=lab
```

Build the BASS earbud emulator ([apps/earbud/README.md](apps/earbud/README.md)) the same
way (add `-- -DFILE_SUFFIX=usb` for USB/RTT playback):

```sh
nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- west build -p auto -b nrf5340dk/nrf5340/cpuapp --sysbuild -d bis-applayer-audio-metadata-auth-nrf5340/build_eb bis-applayer-audio-metadata-auth-nrf5340/apps/earbud
nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- west build -p auto -b nrf5340dk/nrf5340/cpuapp --sysbuild -d bis-applayer-audio-metadata-auth-nrf5340/build_eb_usb bis-applayer-audio-metadata-auth-nrf5340/apps/earbud -- -DFILE_SUFFIX=usb
```

### Local presubmit suite

```sh
./tools/presubmit.sh --stage headers --stage host --stage analyzer   # standalone (no NCS needed)
./tools/presubmit.sh                                                 # full suite (requires NCS v2.9.0)
./tools/presubmit.sh --stage coverage
./tools/presubmit.sh --help
```

## Protocol limitations

These follow from the protocol itself; the assistant reports them as "can't verify":

- **Hash off looks like the placeholder attack (v1 only).** Swapping in the placeholder, stripping
  the ABISA AD, or rewriting the version looks the same as a broadcaster with hashing off. On a v1
  stream the assistant reports the stream as unprotected or unsupported and keeps the gate open; on
  a v2 stream the 1 s coverage credit drains and mutes the gate (`why=credit`).

- **Overshadowing the PA.** Placeholders and PA reports without ABISA aren't authenticated. On a v1
  stream overshadowing makes everything "can't verify"; on a v2 stream it drains coverage credit and
  mutes within about 1 s.

- **Audio gaps.** Uncovered frames right before a gap look like a dropped partial payload (< `5N`
  frames in v1; < `10N` in v2, costing coverage credit); extra frames at a payload boundary next to
  an empty or lost slot look the same.

- **NULL events.** Replacing frames with NULL events while withholding their payloads looks like a
  suspend (and drains coverage credit on SoftDevice Controller hardware where NULL events arrive as
  lost).

- **Periodic audio.** Content hashes can't detect whole periods of perfectly periodic audio inserted
  or removed. In steady tones or silence, altered/inserted/removed frames often can't be placed
  until varied audio returns.

- **Slips (v1).** In v1, drops or insertions of 1–2 frames leaving empty events look like controller
  slips (high rates raise `slip_anomaly`), and 2 early slips with no complete window between them
  look like 3–4 missing frames and trigger a tamper alert. In v2, late slips verify normally while
  early slips / removed frames alert immediately as `missing_frames`.

- **Replay memory is bounded.** Timestamps act as nonces, so replays after an assistant reset or of a
  broadcast not seen for 12 h can't be caught.

- **Public test key.** Default builds (`CONFIG_ABISA_TEST_KEY=y`) trust a public test key, so
  signatures don't prove sender identity. Authenticating builds **must** set
  `-DCONFIG_ABISA_TEST_KEY=n` and provision real keys. Pass
  `-DCONFIG_ABISA_EXTRA_TRUSTED_KEY="<64-hex>"` on Assistant and supply a custom signing seed in
  `abisa_common_crypto_init()` on TX ([SECURITY.md](SECURITY.md)).

See [docs/verifier.md](docs/verifier.md) for the verifier's own known limits, and
[SECURITY.md](SECURITY.md#threat-model-and-limits) for the v1 unkeyed-CMAC and unsigned-placeholder
threat-model limits.

## Support and license

Shared under the Apache License 2.0 ([LICENSE](LICENSE)) for evaluation and interoperability testing;
not an officially supported Google product. Issues and PRs are handled best-effort — see
[CONTRIBUTING.md](CONTRIBUTING.md).

To report a security vulnerability, visit <https://goo.gle/vulnz> ([SECURITY.md](SECURITY.md)).
