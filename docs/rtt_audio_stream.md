# Audio on RTT Channel 1: `abisa audio grab` and `abisa stream`

The assistant and earbud emulator USB builds (`-DFILE_SUFFIX=usb`) send audio over SEGGER RTT
channel 1 (16 KB up buffer `abisa_grab`), so recording only needs the debugger USB cable:

| Property | Assistant (`apps/assistant`) | Earbud Emulator (`apps/earbud`) |
| :--- | :--- | :--- |
| **Commands** | `abisa audio grab <ms> [pcm\|ulaw]` (1 capture); `abisa stream on\|off` (continuous) | `abisa stream on\|off` (continuous) |
| **Channels** | 2 interleaved: left = gated earbud view, right = raw received audio | 1: decoded earbud audio |
| **Format** | Capture: 16-bit PCM or G.711 mu-law; stream: mu-law | G.711 mu-law |
| **Sample rate** | 16000 Hz | 16000 Hz |
| **Stream chunk** | `500ms` (8000 samples/ch, 16000 bytes) | `500ms` (8000 samples/ch, 8000 bytes) |
| **Out of BIG** | Silence on both channels | Zero samples |

Streams run continuously on the device clock with silence during gaps so recordings stay
time-aligned across gate mutes/unmutes. The earbud reads its own PCM ring (leaving USB untouched);
the assistant sends the same stereo audio as its USB output.

Chunks that can't be queued (10-chunk buffer on Assistant, 4 on Earbud) or stall > 2 s on RTT are
dropped, counted, and leave a `seq` gap. Captures and streams can't run at the same time. Run
`abisa stream off` (or `abisa stream` / `abisa audio` on Assistant; `abisa status` on Earbud) to
see sent/dropped counts.

## Chunk layout

All integers are little-endian:

| Offset | Size | Field | Value |
| :--- | :--- | :--- | :--- |
| `0` | 4 | Magic | `PGRB` |
| `4` | 1 | Version | `1` |
| `5` | 1 | Format | `0`: 16-bit PCM, `1`: G.711 mu-law |
| `6` | 1 | Channels | `2` (assistant) or `1` (earbud) |
| `7` | 1 | Reserved | `0` |
| `8` | 4 | Rate | Sample rate (Hz per channel) |
| `12` | 4 | Frames | Samples per channel in this chunk |
| `16` | 4 | `start_ms` | Device uptime at 1st sample (for log alignment) |
| `20` | 4 | `seq` | `+1` per capture/chunk; a gap means dropped chunks |
| `24` | `Frames × Channels × (2 or 1)` | Samples | Interleaved, channel 0 first |
| `…` | 4 | Tail magic | `PGRE` |
| `…` | 4 | CRC-32 | zlib CRC-32 of the samples |

## Recording

```sh
tools/rtt_bridge.py --serial <dk serial> --block <_SEGGER_RTT address> --port 19031 --data eb.bin
# (add --log eb.log to also capture RTT channel 0 shell/log output)
# on device shell: abisa stream on ... abisa stream off
tools/abisa_grab.py eb.bin --concat eb.wav     # 1 WAV, with silence for dropped chunks
tools/abisa_grab.py asst.bin --out grabs/      # 1 WAV per capture or chunk
```

`abisa_grab.py` skips incomplete or bad-CRC chunks (normal when stopping mid-chunk) and reports
silent stretches for each WAV.
