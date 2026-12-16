# abisa earbud (Earbud Emulator)

An LE Audio earbud emulator on an nRF5340 DK: a BAP Broadcast Sink with a BASS server (Scan
Delegator) and PACS. The assistant's gate ([gate.c](../assistant/src/gate.c),
[abisa_gate.c](../../logic/src/abisa_gate.c)) bonds with it and turns its audio on or off over BASS.
It knows nothing about ABISA: it plays whatever its BASS receive state asks.

## What it does

- **Advertising:** Connectable as `abisa earbud` with BASS + PACS UUIDs and BASS service data (shows
  up in `abisa buds scan`). Keeps advertising while a connection slot is free (2 links max).

- **Bonding:** Just Works pairing; bonds survive resets so the assistant reconnects automatically.

- **Receive state** ([abisa_bud.c](../../logic/src/abisa_bud.c)):

  - *PA sync requested:* Reports SyncInfo Request (`PA_Sync_State 1`) and waits up to 3 s for PAST,
    then scans itself. Fails after 10 s (`PA_Sync_State 3`) and retries 2 s later.

  - *BIS sync requested:* Once PA, BASE, and BIGInfo are ready, syncs to requested mono LC3 BISes
    (1 frame/SDU, preferring its audio location). **`bis=0` leaves the BIG immediately; non-zero
    rejoins right away.** Failed/lost BIG sync retries after `500ms`.

  - *Broadcaster moved:* Follows a restarted or RPA-rotated broadcaster with the same Broadcast ID
    via PAST or scan (`E PA act=moved`) without rebooting.

  - Syncs BIGs directly with `bt_iso_big_sync()` (avoiding a PA-callback race in Zephyr's
    `bap_broadcast_sink`) and updates Scan Delegator states directly. Standard BASS Scan Delegator
    `Broadcast_Code` handling for encrypted BIGs is kept and host-tested only; this repo's
    broadcaster sends unencrypted BISes.

- **Audio:** Decodes the lowest synced BIS with `liblc3` (with PLC on lost SDUs) and logs `E AUD`
  every 5 s. With `-DFILE_SUFFIX=usb`, outputs audio over USB and RTT channel 1.

## Listen on a computer (USB audio)

With `-DFILE_SUFFIX=usb`, the earbud enumerates on the DK's **nRF USB** port as a stereo USB
microphone, `abisa earbud audio` (16 kHz, 16-bit stereo, earbud audio on both channels):

1. Build with `-DFILE_SUFFIX=usb` (e.g. into `build_eb_usb`) and flash it.

2. Plug **nRF USB** (long edge) directly into your computer — it is a separate USB device from the
   debugger.

3. Listen or record:

   - **Windows:** *Sound settings → More sound settings → Recording → `abisa earbud audio` →
     Properties → Listen → Listen to this device*.

   - **Linux:** `arecord -D <card> -f S16_LE -r 16000 -c 2 out.wav`.

Output is silent while out of the BIG, so gate deauthentication is an audible gap. It buffers `40ms`
(`CONFIG_ABISA_EB_AUDIO_TARGET_MS`) and resamples up to 2000 ppm to track the broadcaster's clock;
`abisa status` shows USB state, fill, and sent frames.

## Record over RTT (`abisa stream`)

The USB build (`CONFIG_ABISA_EB_RTT_STREAM`) also streams continuous mono G.711 mu-law audio
(`500ms` chunks, 16 kHz, silent while out of the BIG) on SEGGER RTT channel 1 over the debugger USB
link alone:

- Run `abisa stream on` / `abisa stream off` on the earbud shell.

- Capture with `tools/rtt_bridge.py --serial <dk serial> --data <file>` (add `--log <file>` to also
  save channel 0) and convert with `tools/abisa_grab.py <file> --concat out.wav`.

- Full binary framing (`PGRB`…`PGRE` + CRC-32, shared with assistant stereo captures) is in
  [rtt_audio_stream.md](../../docs/rtt_audio_stream.md). Chunks that don't fit (4-slot PCM ring,
  2-chunk RTT buffer) or stall > 2 s are dropped and counted.

## Build and flash

From `${NCS_DIR:-$HOME/ncs}` (see [bringup.md](../../docs/bringup.md)):

```sh
nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- \
  west build -p auto -b nrf5340dk/nrf5340/cpuapp --sysbuild \
  -d bis-applayer-audio-metadata-auth-nrf5340/build_eb \
  bis-applayer-audio-metadata-auth-nrf5340/apps/earbud
nrfutil sdk-manager toolchain launch --ncs-version v2.9.0 --install-dir "${NCS_DIR:-$HOME/ncs}/toolchains" -- \
  west flash -d bis-applayer-audio-metadata-auth-nrf5340/build_eb -r nrfutil --recover --dev-id <serial>
```

For a 2-earbud pair, flash a 2nd DK with `-DCONFIG_ABISA_EB_LOCATION=0x2` (front right) alongside
`0x1` (front left); the assistant gate handles up to 2 buds.

## Pair it with the assistant

The earbud prints its address at boot (`# BOOT addr=...`). On the assistant:

```text
abisa buds scan                      # lists "act=found addr=<earbud addr> ..."
abisa buds pair <earbud addr> random
abisa status                         # "bud 0: ... connected linked=1 src=0 bis=1 pa=2"
```

Undo with `abisa buds forget` on the assistant and `abisa unpair` on the earbud.

## What the logs show

Example pairing, deauthentication, and re-authentication sequence (grammar in
[log_format.md](../../docs/log_format.md#earbud)):

```text
1520 E CONN act=connected addr=...
1690 E CONN act=security level=2 err=0 bonded=1 addr=...
1910 E BASS act=pa_req src=0 bid=a9d2d2 addr=... sid=0 past=1
1910 E BUD act=pa_req src=0 bid=a9d2d2 past=1 pa=idle
1910 E BUD act=past src=0 bid=a9d2d2
1915 E BASS act=bis_req src=0 bis=1
2050 E PA act=synced via=past ours=1 addr=... sid=0 interval_ms=100
2050 E BUD act=pa_synced src=0 via=past
2150 E BUD act=base src=0 bis=1 pref=1
2150 E BUD act=biginfo src=0 enc=0
2150 E BUD act=big_sync src=0 bis=1
2210 E BUD act=big_synced src=0 bis=1 ms=60
2210 E AUD act=start cfg=ok codec=06 sr=16000 dt=10000 octets=40 blocks=1 ch=1 samples=160
...
9300 E BASS act=bis_req src=0 bis=0          (the gate deauthenticates)
9300 E BUD act=big_stop src=0 bis=1 why=bis0
9300 E AUD act=stop ms=7090 sdus=709 dec=709 plc=0 gap=0 lc3err=0 badlen=0 unsup=0 qdrop=0 rms=-21.3 peak=12000
13100 E BASS act=bis_req src=0 bis=1         (re-authenticated)
13100 E BUD act=big_sync src=0 bis=1
13180 E BUD act=big_synced src=0 bis=1 ms=80
```

## Shell (`abisa`, on UART and RTT)

| Command | What it does |
| :--- | :--- |
| `abisa status` | State, connections, PA/BIG sync, receive states, stream/audio counts, and LED state |
| `abisa adv [on \| off]` | Connectable advertising for assistants |
| `abisa unpair` | Delete all bonds and disconnect assistants |
| `abisa stat <ms>` | Audio stat line period while streaming (`0`: off) |
| `abisa stream [on \| off]` | Continuous audio on RTT channel 1 (USB build); `off` prints sent/dropped chunks |

## LEDs

| LED | Shows |
| :--- | :--- |
| **LED1** (top left) | Advertising (no assistant): `100ms` flash every 2 s. Assistant connected: solid ON |
| **LED2** (top right) | BIG synced and decoding: `50ms` flash every 20 frames (5 Hz). OFF otherwise |
| **LED3** (bottom left) | Acquiring PA: blinks 2 Hz. PA synced: solid ON. Not requested: OFF |
| **LED4** (bottom right) | Gated off (PA synced, `bis=0`): blinks 2 Hz (matching assistant LED4). OFF otherwise |

`abisa status` also reports the LED modes and live lit bits (e.g. `lit now 1-3-`).

## Options (Kconfig)

| Option | Default | Meaning |
| :--- | :--- | :--- |
| `CONFIG_ABISA_EB_LOCATION` | `0x0` | PACS audio location: `0x1` front left, `0x2` front right, `0x0` mono |
| `CONFIG_ABISA_EB_MAX_BIS` | `1` | Max BISes to sync (lowest index is decoded) |
| `CONFIG_ABISA_EB_PAST_WAIT_MS` | `3000` | Wait for PAST before scanning (`ms`) |
| `CONFIG_ABISA_EB_SCAN_MS` | `10000` | PA scan timeout before reporting Failed (`ms`) |
| `CONFIG_ABISA_EB_PA_TIMEOUT_MS` | `4000` | PA sync supervision timeout (`ms`) |
| `CONFIG_ABISA_EB_STAT_MS` | `5000` | Audio stat line period (`ms`) |
| `CONFIG_ABISA_EB_USB_AUDIO` | `y` (`-DFILE_SUFFIX=usb`) | Enable USB audio output |
| `CONFIG_ABISA_EB_RTT_STREAM` | `y` (`-DFILE_SUFFIX=usb`) | Enable `abisa stream` on RTT channel 1 |
| `CONFIG_ABISA_EB_AUDIO_TARGET_MS` | `40` | USB/RTT audio buffer target (`ms`) |
| `CONFIG_BT_DEVICE_NAME` | `"abisa earbud"` | Advertised GAP name |

## Tests

`tests/test_bud.c` tests the earbud controller against a fake stack and end to end with the
assistant's gate (`tests/bud.cmake`).
