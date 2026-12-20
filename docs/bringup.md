# Hardware bring-up

First-time flashing and bring-up checklist for nRF5340 DKs before running automated OTA suites.

## Builds

Both apps build warning-free with sysbuild (app core = ABISA firmware, network core = SoftDevice
Controller via NCS `ipc_radio`). Run from `${NCS_DIR:-$HOME/ncs}`:

```sh
nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- west build -p auto -b nrf5340dk/nrf5340/cpuapp --sysbuild -d bis-applayer-audio-metadata-auth-nrf5340/build_tx bis-applayer-audio-metadata-auth-nrf5340/apps/broadcaster
nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- west build -p auto -b nrf5340dk/nrf5340/cpuapp --sysbuild -d bis-applayer-audio-metadata-auth-nrf5340/build_asst bis-applayer-audio-metadata-auth-nrf5340/apps/assistant
```

*(Append `-- -DFILE_SUFFIX=lab` on TX for 1 dedicated board with a fixed Broadcast ID; change
`CONFIG_ABISA_TX_BROADCAST_ID` if running > 1 board.)*

- **Flash:**
  `nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- west flash -d bis-applayer-audio-metadata-auth-nrf5340/<build dir> -r nrfutil --recover --dev-id <serial>`.
  This writes both cores and `--recover` erases the chip. Reflash `-DFILE_SUFFIX=lab` **without**
  `--recover` so saved resume limits survive ([broadcaster.md](broadcaster.md#broadcast-id-and-restarts)).

- **Reboot / silence:** Use `kernel reboot cold|warm` on shell or
  `nrfutil device reset --serial-number <serial>` (stop RTT bridge first). Silence a lab
  broadcaster with `abisa radio off` (`abisa radio on` restores) rather than erasing firmware.

- **Images:** `build_*/merged.hex` (app core) and `build_*/merged_CPUNET.hex` (network core).

- **Build flags:**

  - `-DCONFIG_ABISA_COMPANY_ID=0x....` overrides the Manufacturer Specific Data Company ID
    (default `0xFFFF`, Bluetooth SIG reserved test ID). Set the same value on Broadcaster and
    Assistant.

  - `-DCONFIG_ABISA_TEST_KEY=n` drops the public test key. Pass
    `-DCONFIG_ABISA_EXTRA_TRUSTED_KEY="<64-hex>"` on Assistant and supply a custom seed in
    `abisa_common_crypto_init()` on TX ([SECURITY.md](../SECURITY.md)).

  - `-DCONFIG_ABISA_ASST_GATE=n` disables the BASS earbud gate on Assistant.

  - `CONFIG_ABISA_TX_SIGNAL_{VARIED,TONE,SILENCE,PATTERN}` sets the default TX signal (or change
    live with `abisa signal`).

## Logs

- `115200` baud on VCOM0 (`docs/log_format.md` format, shell shares UART).

- **RTT console (`rtt:~$` on channel 0):**
  `tools/rtt_bridge.py --serial <J-Link serial> --log <file>` serves on `127.0.0.1:19021` (`--port`)
  and logs to `<file>` (e.g. `printf 'abisa status\r\n' | nc -q 2 127.0.0.1 19021`). Give each DK
  its own `--port` and `--dll-telnet-port` (avoid J-Link ports `19022` and `19080`), and stop the
  bridge before flashing.

## 1. Boot (each app)

- [ ] Banner shows app, build, and test-key state.

- [ ] Boot KATs pass: 0-key CMAC vector, v2 salted SHA-256 Vec 1/Vec 2 + byte-order guard, RFC 8032
  test 2 (+ and −), v1 + v2 `xcheck` payload vectors (`payload=ok`, `payload_v2=ok`), and (TX only)
  byte-identical re-sign.

- [ ] Note CC312 CMAC/SHA-256/verify/sign times (budget: 5 ops/s; `apps/common/src/abisa_common.c`
  asserts the CC3XX PSA drivers at compile time, so switching to software Oberon also requires
  relaxing those `BUILD_ASSERT`s). On nRF5340 NCS v2.9.0, CC312 reports bad signatures as
  `PSA_ERROR_HARDWARE_FAILURE` (`st=-147`). The backend checks RFC 8032 test 2 to tell it from a
  real fault, so expect `st=-147`.

- [ ] If KATs fail, Assistant logs `INF kind=not_configured` and TX stays in placeholder mode
  (refusing `abisa hash on`).

## 2. Broadcaster alone

- [ ] `T INF kind=start`, `kind=streaming`, Broadcast ID, BASE; `abisa status` shows `"abisa TX"`,
  `B=1`, `N=2` (`v2`, or `N=4` after `abisa proto 1`), `q=2`, and PA length `136` octets (38-octet
  BASE + 98-octet ABISA AD — well within the 218-octet unchained `AUX_SYNC_IND` limit with 35-octet
  BIGInfo ACAD and the 251-octet `CONFIG_BT_CTLR_ADV_DATA_LEN_MAX` buffer cap; 219–251 octets would
  need an untested `AUX_CHAIN_IND`).

- [ ] 1 `T PAY` every `200ms` with `lag=8000`, consecutive counters, no `T NOWR`; 10 s `T STAT`
  shows `null=0`, `ovf=0`, `err=0`.

- [ ] Check TX slip monitor (`CONFIG_ABISA_TX_SYNC_EVERY=0` if `bt_bap_stream_get_tx_sync()`
  misbehaves), `skip 20` LC3 headroom, `kernel stacks` (8 KB TX + writer), and `0` `T SLIP src=mon`
  over 20 min (`A7`).

- [ ] `abisa fault slip late 1` produces 1 NULL event + `T SLIP src=mon` and ends cleanly (if stuck
  at `q=1` or `T ERR what=slip_drain`, tune `CONFIG_ABISA_TX_SENT_LAG`).

- [ ] SDC accepts raw PA data from `abisa fault malformed trunc`.

## 3. Assistant alone, on our broadcaster

- [ ] `A SYNC pa=creating`, `pa=synced`, `big=synced bis=1`, `A INF kind=locked`, then `A PAY`
  every `200ms` with `res=OO ... v=2 cr=10` (or `res=OOOO` after `abisa proto 1`) and `first_ok` ≤
  `2000ms` (`A3`).

- [ ] 10 s `A STAT` shows `qdrop=0/0`, `tam=0`, `alr=0`, `cr=10 crmin=10 crout=0`; max verifier
  time in `abisa status` stays well under `320ms` (no `A INF kind=slow`); Assistant stack is 12 KB
  and `abisa_verifier` uses about 79 KB static (v1 + v2).

- [ ] Restart TX while Assistant runs: Assistant re-syncs within seconds. Shield antenna for about
  1 s: BIG survives (4 s timeout) with no `big=lost` or epoch break.

- [ ] `abisa fault suspend 1` reports "can't verify" (SDC reports no-SDU padding as
  `BT_ISO_FLAGS_LOST`, explicit 0-byte SDUs as `BT_ISO_FLAGS_VALID` len 0 — see
  [nRF_Zephyr_BIS_pause_behavior.md](nRF_Zephyr_BIS_pause_behavior.md)).

- [ ] **Scan watchdog and fatal-error reset:** While scanning, `abisa scanstall` stops the scan
  behind the assistant's back to test recovery; after `CONFIG_ABISA_ASST_SCAN_STALL_MS` (`10000ms`),
  the watchdog logs `A SYNC scan=stalled act=restart` and restarts scanning. After
  `CONFIG_ABISA_ASST_SCAN_STALL_REBOOT` consecutive stalled checks with 0 advertising reports
  (default `6`, about 60 s), it cold-reboots both cores (`act=reboot why=no_reports`). Set
  `-DCONFIG_ABISA_ASST_SCAN_STALL_REBOOT=0` in zero-BLE RF chambers so a quiet chamber does not
  reboot every 60 s. `apps/assistant/prj.conf` also enables `CONFIG_RESET_ON_FATAL_ERROR=y` so a
  10 s Zephyr HCI command-timeout assert resets both cores automatically (the fatal handler resets
  immediately after `LOG_PANIC()` without a 500ms RTT drain; build with
  `-DCONFIG_RESET_ON_FATAL_ERROR=n` when debugging with a J-Link).

## 4. Faults, 1 each (`abisa fault …` on TX)

- **Must alert within `600ms` (`1000ms` for `freeze`), then recover to `res=OO` (`res=OOOO` in v1)
  in about 1 s:** `alter`, `alter45 1`, `extra 3`, `skip 5`, `skippay 1`, `freeze 3`, `replay`,
  `badsig`, `bcid`, `malformed len+1`, `malformed trunc`, `malformed rsv` (v2 only), and (in v2)
  `slip early 2`.

- **Must raise 0 alerts:** `version 3 3`, `suspend 1`, `slip late 2`, `slip pair late 300`,
  `abisa hash off` → `on`, `abisa lag off`, `abisa proto 1` → `abisa proto 2`, and (in v1 only)
  `slip early 2`. In v2, `abisa hash off` and SDC-reported `suspend` > 1 s trigger a coverage-credit
  gate deauthentication (`why=credit`) with 0 alerts.

## 5. BASS earbud gate

Pair buds (or a 3rd `apps/earbud` emulator DK) via `abisa buds scan` + `abisa buds pair <addr>`,
then check `A GATE` adds/adopts the source, sends PAST, deauthenticates on tamper, and
re-authenticates after 3 verified payloads.

## 6. USB audio out (`-DFILE_SUFFIX=usb`)

Build `apps/assistant` with `-DFILE_SUFFIX=usb`, flash, and plug **nRF USB** (`J3`, long edge) into
your computer. It enumerates as `"abisa assistant audio"` (stereo 16 kHz 16-bit: right = raw audio,
left = gated earbud view). Listen via Windows Sound settings (*Recording → Properties → Listen*) or
Linux `ffmpeg -f alsa -ac 2 -ar 16000 -i hw:<card> out.wav`.

Without a USB host, an internal 1 kHz clock drives RTT captures (`abisa audio grab <ms> [pcm|ulaw]`,
up to 2.5 s PCM / 5 s mu-law; see [rtt_audio_stream.md](rtt_audio_stream.md)).

- [ ] `A AUD usb=configured` on plug-in and `cfg=ok sr=16000 dt=10000` while streaming.

- [ ] `abisa audio tone 1000` plays on both channels; `abisa earbud force off` mutes left only
  (within about `15ms` of `A EAR st=pa_only`/`st=listening` in `abisa_grab.py`), `force auto`
  restores.

- [ ] 20 min clean run: `A AST` shows `und=0 skip=0`, `fill_ms` near `40`, steady `ppm`.

- [ ] Tamper faults from section 4 mute left channel (`A EAR act=write bis=off` → `st=pa_only`)
  while right keeps playing, then resume after 3 verified payloads; benign set causes 0 gaps.

## Troubleshooting: remote / USB-IP probes

- **Flashing over USB/IP:** `--recover` can time out; flash without `--recover` while debug access
  ports are open.

- **Silent VCOM ports over USB/IP:** Some USB/IP hosts drop J-Link VCOM bytes even while UARTE
  transmits. Use `tools/rtt_bridge.py` instead.

- **Probe firmware updates over USB/IP:** J-Link Commander auto-updates can fail to re-enumerate
  over USB/IP. Update probes on a directly attached host first, or disable auto-update
  (`DisableAutoUpdateFW`, which `tools/rtt_bridge.py` sets automatically).
