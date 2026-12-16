#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Turn the audio captures and streams on RTT channel 1 into WAV files, and measure them.

`abisa audio grab <ms> [pcm|ulaw]` on the assistant keeps the stereo output it
sends to USB (left: as a gated earbud would play it; right: the received
audio) and then sends it on RTT channel 1, which `tools/rtt_bridge.py --data
<file>` appends to a file. `abisa stream on` on the assistant (stereo) or on the
earbud's USB build (mono: the earbud's audio, silent while it is out of the
BIG) sends the same frames continuously instead, 1 per 500ms of mu-law
audio. Each frame there is:

    "PGRB", version (1), format (0: 16-bit little-endian, 1: mu-law),
    channels (2 or 1), reserved, rate (u32), frames (u32), start_ms (u32: the
    device's uptime at the first frame), seq (u32: +1 per frame);
    the samples, interleaved left/right;
    "PGRE", CRC-32 (zlib) of the samples (u32).

For each complete capture this writes grab_<seq>.wav (16-bit) and reports, per
channel, the level and the stretches of silence: when only the left channel
is silent, the earbud model had gated it. Times are both relative to the
capture and in the device's uptime, to line up with its log. With --concat,
it joins a stream's frames into one WAV instead, with silence for dropped
frames (a gap in seq) and for the time between streams, and reports that.

    tools/abisa_grab.py rx_grab.bin --out grabs/
    tools/abisa_grab.py eb_stream.bin --concat eb_stream.wav
"""

from __future__ import annotations

import argparse
import json
import math
import pathlib
import struct
import sys
import wave
import zlib

HEAD = struct.Struct("<4sBBBBIIII")
TAIL_MAGIC = b"PGRE"
SILENT_DBFS = -60.0
BLOCK_MS = 10
MIN_SILENCE_MS = 20
MAX_SILENCE_GAP_MS = 60000


def ulaw_decode(u: int) -> int:
    """G.711 mu-law to a 16-bit sample, as the assistant's abisa_pcm_ulaw_decode()."""
    v = ~u & 0xFF
    exponent = (v >> 4) & 0x07
    x = (((v & 0x0F) << 3) + 0x84) << exponent
    x -= 0x84
    return -x if v & 0x80 else x


ULAW_TABLE = [ulaw_decode(u) for u in range(256)]


def parse(data: bytes) -> list[dict]:
    """Find the captures in a channel 1 dump. Each: header fields, status, samples."""
    out = []
    pos = 0
    while True:
        i = data.find(b"PGRB", pos)
        if i < 0 or len(data) - i < HEAD.size:
            break
        magic, ver, fmt, ch, _, rate, frames, start_ms, seq = HEAD.unpack_from(data, i)
        cap = {"seq": seq, "version": ver, "format": "ulaw" if fmt == 1 else "pcm",
               "channels": ch, "rate": rate, "frames": frames, "start_ms": start_ms,
               "offset": i}
        width = 1 if fmt == 1 else 2
        size = frames * ch * width
        end = i + HEAD.size + size
        if magic != b"PGRB" or ver != 1 or ch == 0 or rate == 0 or fmt > 1:
            pos = i + 4
            continue
        if end + 8 > len(data):
            cap["status"] = "incomplete"
            out.append(cap)
            pos = i + 4
            continue
        body = data[i + HEAD.size:end]
        tail, crc = struct.unpack_from("<4sI", data, end)
        if tail != TAIL_MAGIC or zlib.crc32(body) != crc:
            cap["status"] = "bad_crc"
            out.append(cap)
            pos = i + 4
            continue
        if fmt == 1:
            samples = [ULAW_TABLE[b] for b in body]
        else:
            samples = list(struct.unpack(f"<{frames * ch}h", body))
        cap["status"] = "ok"
        cap["samples"] = samples
        out.append(cap)
        pos = end + 8
    return out


def write_wav(path: pathlib.Path, cap: dict) -> None:
    """A 16-bit WAV of a capture."""
    with wave.open(str(path), "wb") as w:
        w.setnchannels(cap["channels"])
        w.setsampwidth(2)
        w.setframerate(cap["rate"])
        w.writeframes(struct.pack(f"<{len(cap['samples'])}h", *cap["samples"]))


def concat(caps: list[dict]) -> dict | None:
    """One capture from a stream's frames, in their order in the dump.

    Frames of one stream follow each other: a gap in seq (frames dropped on the
    device) becomes that many frames of silence. Otherwise (a stream stopped and
    started again, or the device restarted) the time between them, from
    start_ms, becomes silence. Frames of another rate or channel count than the
    first are left out.
    """
    ok = [c for c in caps if c["status"] == "ok"]
    if not ok:
        return None
    rate, ch = ok[0]["rate"], ok[0]["channels"]
    ok = [c for c in ok if c["rate"] == rate and c["channels"] == ch]
    out: list[int] = []
    dropped = 0
    streams = 1
    prev = None
    for c in ok:
        if prev is not None:
            prev_ms = prev["frames"] * 1000 // rate
            dseq = (c["seq"] - prev["seq"]) & 0xFFFFFFFF
            dt_ms = (c["start_ms"] - prev["start_ms"]) & 0xFFFFFFFF
            max_pad_samples = MAX_SILENCE_GAP_MS * rate // 1000 * ch
            if 1 <= dseq <= 1000 and abs(dt_ms - dseq * prev_ms) <= max(50, prev_ms // 10):
                dropped += dseq - 1
                pad = min((dseq - 1) * prev["frames"] * ch, max_pad_samples)
                out.extend([0] * pad)
            else:
                streams += 1
                gap_ms = dt_ms - prev_ms if dt_ms < 0x80000000 else 0
                gap_ms = min(max(gap_ms, 0), MAX_SILENCE_GAP_MS)
                out.extend([0] * (gap_ms * rate // 1000 * ch))
        out.extend(c["samples"])
        prev = c
    return {"seq": ok[0]["seq"], "version": ok[0]["version"], "format": ok[0]["format"],
            "channels": ch, "rate": rate, "frames": len(out) // ch,
            "start_ms": ok[0]["start_ms"], "offset": ok[0]["offset"], "status": "ok",
            "samples": out, "chunks": len(ok), "dropped": dropped, "streams": streams}


def block_levels(cap: dict) -> list[list[float]]:
    """RMS in dBFS per BLOCK_MS block, per channel."""
    ch = cap["channels"]
    n = cap["rate"] * BLOCK_MS // 1000
    if n <= 0:
        return [[] for _ in range(ch)]
    s = cap["samples"]
    levels: list[list[float]] = [[] for _ in range(ch)]
    for b in range(cap["frames"] // n):
        for c in range(ch):
            acc = 0
            for k in range(b * n, (b + 1) * n):
                v = s[k * ch + c]
                acc += v * v
            mean = acc / n
            levels[c].append(10 * math.log10(mean / 32768.0 ** 2) if mean > 0 else -96.0)
    return levels


def silences(flags: list[bool]) -> list[tuple[int, int]]:
    """[start, end) block ranges where flags hold, at least MIN_SILENCE_MS long."""
    out, start = [], None
    for i, f in enumerate(flags + [False]):
        if f and start is None:
            start = i
        elif not f and start is not None:
            if (i - start) * BLOCK_MS >= MIN_SILENCE_MS:
                out.append((start, i))
            start = None
    return out


def analyze(cap: dict) -> dict:
    """Levels and silent stretches of a stereo capture (left gated, right continuous)."""
    lv = block_levels(cap)
    left, right = lv[0], lv[1] if len(lv) > 1 else lv[0]
    quiet_l = [x < SILENT_DBFS for x in left]
    quiet_r = [x < SILENT_DBFS for x in right]

    def spans(ranges: list[tuple[int, int]]) -> list[dict]:
        return [{"from_ms": a * BLOCK_MS, "to_ms": b * BLOCK_MS,
                 "uptime_from": cap["start_ms"] + a * BLOCK_MS,
                 "uptime_to": cap["start_ms"] + b * BLOCK_MS} for a, b in ranges]

    playing = [i for i in range(len(left)) if not quiet_l[i] and not quiet_r[i]]
    diff = (sum(left[i] - right[i] for i in playing) / len(playing)) if playing else None
    return {
        "seq": cap["seq"], "format": cap["format"], "rate": cap["rate"],
        "ms": cap["frames"] * 1000 // cap["rate"], "start_ms": cap["start_ms"],
        "left_dbfs_max": max(left, default=-96.0), "right_dbfs_max": max(right, default=-96.0),
        "lr_diff_db": diff,
        "left_only_silent": spans(silences([a and not b for a, b in zip(quiet_l, quiet_r)])),
        "both_silent": spans(silences([a and b for a, b in zip(quiet_l, quiet_r)])),
        "right_silent": spans(silences(quiet_r)),
    }


def describe(a: dict) -> str:
    """One capture's report, as text."""
    lines = [f"capture {a['seq']}: {a['ms']}ms, {a['format']}, {a['rate']} Hz, "
             f"uptime {a['start_ms']}..{a['start_ms'] + a['ms']}ms"]
    diff = "n/a" if a["lr_diff_db"] is None else f"{a['lr_diff_db']:+.1f} dB"
    lines.append(f"  peak block level: left {a['left_dbfs_max']:.1f} dBFS, "
                 f"right {a['right_dbfs_max']:.1f} dBFS; left minus right while both play: {diff}")
    for key, what in (("left_only_silent", "left silent, right playing (gated)"),
                      ("both_silent", "both silent (no audio)")):
        for s in a[key]:
            lines.append(f"  {what}: {s['from_ms']}..{s['to_ms']}ms "
                         f"(uptime {s['uptime_from']}..{s['uptime_to']})")
    if not a["left_only_silent"] and not a["both_silent"]:
        lines.append("  no silent stretch on either channel")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False)
    parser.add_argument("data", type=pathlib.Path, help="RTT channel 1 dump (rtt_bridge --data)")
    parser.add_argument("--out", type=pathlib.Path, help="directory for grab_<seq>.wav")
    parser.add_argument("--concat", type=pathlib.Path,
                        help="join the frames of a stream (abisa stream) into this WAV")
    parser.add_argument("--json", action="store_true", help="print the analysis as JSON")
    args = parser.parse_args(argv)

    caps = parse(args.data.read_bytes())
    for cap in caps:
        if cap["status"] != "ok":
            print(f"capture {cap['seq']}: {cap['status']} (at byte {cap['offset']})",
                  file=sys.stderr)
    if args.concat is not None:
        joined = concat(caps)
        if joined is None:
            print("no complete frames to join", file=sys.stderr)
            return 1
        write_wav(args.concat, joined)
        report = analyze(joined)
        report.update({k: joined[k] for k in ("chunks", "dropped", "streams")})
        if args.json:
            print(json.dumps(report, indent=1))
        else:
            print(f"{args.concat}: {joined['chunks']} frames joined, {joined['dropped']} "
                  f"dropped, {joined['streams']} stream(s)")
            print(describe(report))
        return 0
    if args.out is not None:
        args.out.mkdir(parents=True, exist_ok=True)
    reports = []
    for cap in caps:
        if cap["status"] != "ok":
            continue
        if args.out is not None:
            write_wav(args.out / f"grab_{cap['seq']}.wav", cap)
        reports.append(analyze(cap))
    if args.json:
        print(json.dumps(reports, indent=1))
    else:
        for r in reports:
            print(describe(r))
    return 0 if reports or not caps else 1


if __name__ == "__main__":
    sys.exit(main())
