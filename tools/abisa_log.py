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

"""Parser and summary analyzer for ABISA firmware and simulator logs.

Reads lines matching docs/log_format.md:
    <uptime_ms> <T|A|E|#> <TAG> key=value ...
Legacy `R` side lines are accepted as Assistant (`A`).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import pathlib
import re
import sys
from typing import Iterable


LINE_RE = re.compile(
    r"^\s*(?:\[[^\]]+\]\s*)?(-?\d+)\s+([TAER#])\s+([A-Z0-9_]{2,6})(?:\s+(.*))?$"
)
KV_RE = re.compile(r'([A-Za-z0-9_]+)=("[^"]*"|\S+)')

RESULT_CHARS = {
    "O": "ok",
    "X": "tamper",
    "L": "loss",
    "S": "slip",
    "G": "gap",
    "N": "noframes",
    "A": "ambiguous",
    "U": "unresolved",
    "P": "unplaced",
    "B": "unsupported_bis",
}


@dataclass
class LogEvent:
    """One parsed log record from broadcaster (T), assistant (A/R), earbud (E), or boot (#)."""

    ms: int
    side: str
    tag: str
    fields: dict[str, str]
    raw: str


@dataclass
class SideSummary:
    """Aggregated summary of a parsed log stream."""

    lines_parsed: int = 0
    boot_kats: dict[str, str] = field(default_factory=dict)
    kat_timings_us: dict[str, int] = field(default_factory=dict)
    tx_payloads: int = 0
    tx_nowr: dict[str, int] = field(default_factory=dict)
    tx_faults_applied: dict[str, int] = field(default_factory=dict)
    tx_slips_mon: int = 0
    tx_slips_inj: int = 0
    rx_payloads: int = 0
    rx_hash_counts: dict[str, int] = field(default_factory=dict)
    rx_alerts: dict[str, int] = field(default_factory=dict)
    rx_infos: dict[str, int] = field(default_factory=dict)
    rx_first_ok_ms: list[int] = field(default_factory=list)
    rx_gate_deauths: int = 0
    rx_gate_reauths: int = 0
    rx_gate_contested: int = 0
    earbud_events: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        """Convert summary into a JSON-serializable dictionary."""
        ok = self.rx_hash_counts.get("ok", 0)
        tam = self.rx_hash_counts.get("tamper", 0)
        cant = sum(
            cnt for name, cnt in self.rx_hash_counts.items() if name not in {"ok", "tamper"}
        )
        return {
            "lines_parsed": self.lines_parsed,
            "boot_kats": self.boot_kats,
            "kat_timings_us": self.kat_timings_us,
            "tx": {
                "payloads": self.tx_payloads,
                "nowr": self.tx_nowr,
                "faults_applied": self.tx_faults_applied,
                "slips_mon": self.tx_slips_mon,
                "slips_inj": self.tx_slips_inj,
            },
            "assistant": {
                "payloads": self.rx_payloads,
                "hashes_ok": ok,
                "hashes_tamper": tam,
                "hashes_cant_verify": cant,
                "hash_breakdown": self.rx_hash_counts,
                "alerts": self.rx_alerts,
                "infos": self.rx_infos,
                "first_ok_ms": self.rx_first_ok_ms,
                "gate_deauths": self.rx_gate_deauths,
                "gate_reauths": self.rx_gate_reauths,
                "gate_contested": self.rx_gate_contested,
            },
            "earbud": {
                "events": self.earbud_events,
            },
        }


def strip_ansi(text: str) -> str:
    """Strip ANSI terminal escape sequences (such as shell color codes)."""
    return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)


def parse_line(raw: str) -> LogEvent | None:
    """Parse one log line, returning None when it is not an ABISA structured line."""
    clean = strip_ansi(raw).strip("\r\n")
    match = LINE_RE.match(clean)
    if not match:
        return None
    ms = int(match.group(1))
    side = match.group(2)
    tag = match.group(3)
    rest = match.group(4) or ""
    fields: dict[str, str] = {}
    for key, val in KV_RE.findall(rest):
        if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        fields[key] = val
    return LogEvent(ms=ms, side=side, tag=tag, fields=fields, raw=clean)


def parse_lines(lines: Iterable[str]) -> list[LogEvent]:
    """Parse an iterable of raw log lines into structured LogEvent records."""
    events: list[LogEvent] = []
    for raw in lines:
        ev = parse_line(raw)
        if ev is not None:
            events.append(ev)
    return events


def parse_file(path: pathlib.Path) -> list[LogEvent]:
    """Read and parse a log file."""
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return parse_lines(handle)


def unwrap_u16(seq: Iterable[int]) -> list[int]:
    """Unwrap 16-bit modular counters into a monotonic signed integer sequence."""
    out: list[int] = []
    epoch = 0
    prev: int | None = None
    for val in seq:
        c16 = val & 0xFFFF
        if prev is not None:
            diff = c16 - prev
            if diff < -32768:
                epoch += 65536
            elif diff > 32768:
                epoch -= 65536
        prev = c16
        out.append(epoch + c16)
    return out


def summarize(events: Iterable[LogEvent]) -> SideSummary:
    """Aggregate key ABISA acceptance counters from parsed events."""
    ev_list = list(events)
    has_explicit_first_ok = any(
        e.side in {"A", "R"} and e.tag == "INF" and e.fields.get("kind") == "first_ok"
        for e in ev_list
    )
    pa_sync_ms: int | None = None
    s = SideSummary()
    for ev in ev_list:
        s.lines_parsed += 1
        f = ev.fields
        if ev.side == "#" and ev.tag == "KAT":
            for k in ("cmac", "rfc8032", "payload", "sign", "psa_init", "extra_key"):
                if k in f:
                    s.boot_kats[k] = f[k]
            for k in ("us", "verify_us", "sign_us"):
                if k in f and f[k].isdigit():
                    s.kat_timings_us[k] = int(f[k])
        elif ev.side == "T":
            if ev.tag == "PAY":
                s.tx_payloads += 1
            elif ev.tag == "NOWR":
                why = f.get("why", "unknown")
                s.tx_nowr[why] = s.tx_nowr.get(why, 0) + 1
            elif ev.tag == "FLT" and f.get("ev") == "apply":
                kind = f.get("kind", "unknown")
                s.tx_faults_applied[kind] = s.tx_faults_applied.get(kind, 0) + 1
            elif ev.tag == "SLIP":
                if f.get("src") == "mon":
                    s.tx_slips_mon += 1
                else:
                    s.tx_slips_inj += 1
        elif ev.side in {"A", "R"}:
            if ev.tag == "SYNC":
                if f.get("pa") == "synced":
                    pa_sync_ms = ev.ms
                elif f.get("pa") == "lost":
                    pa_sync_ms = None
            elif ev.tag == "PAY":
                s.rx_payloads += 1
                res = f.get("res", "")
                for ch in res:
                    label = RESULT_CHARS.get(ch, f"unknown_{ch}")
                    s.rx_hash_counts[label] = s.rx_hash_counts.get(label, 0) + 1
                if not has_explicit_first_ok and pa_sync_ms is not None and "O" in res:
                    s.rx_first_ok_ms.append(max(0, ev.ms - pa_sync_ms))
                    pa_sync_ms = None
            elif ev.tag == "ALR":
                kind = f.get("kind", "unknown")
                s.rx_alerts[kind] = s.rx_alerts.get(kind, 0) + 1
            elif ev.tag == "INF":
                kind = f.get("kind", "unknown")
                s.rx_infos[kind] = s.rx_infos.get(kind, 0) + 1
                if kind == "first_ok" and "v" in f:
                    try:
                        s.rx_first_ok_ms.append(int(f["v"]))
                    except ValueError:
                        pass
            elif ev.tag == "GATE":
                act = f.get("act", "")
                bud = f.get("bud", "")
                if act == "deauth" and bud == "-":
                    s.rx_gate_deauths += 1
                elif act == "reauth" and bud == "-":
                    s.rx_gate_reauths += 1
                elif act == "contested":
                    s.rx_gate_contested += 1
        elif ev.side == "E":
            s.earbud_events[ev.tag] = s.earbud_events.get(ev.tag, 0) + 1
    return s


def format_human(summary: SideSummary) -> str:
    """Format a human-readable summary report."""
    data = summary.to_dict()
    asst = data["assistant"]
    tx = data["tx"]
    assert isinstance(asst, dict) and isinstance(tx, dict)
    lines = [
        f"Parsed events: {summary.lines_parsed}",
    ]
    if summary.boot_kats:
        kats = ", ".join(f"{k}={v}" for k, v in sorted(summary.boot_kats.items()))
        timings = ", ".join(f"{k}={v}" for k, v in sorted(summary.kat_timings_us.items()))
        lines.append(f"Boot KATs: {kats}" + (f" ({timings})" if timings else ""))
    if summary.tx_payloads or summary.tx_nowr or summary.tx_faults_applied:
        lines.append(
            f"TX: payloads={tx['payloads']} mon_slips={tx['slips_mon']} "
            f"inj_slips={tx['slips_inj']} nowr={tx['nowr']} faults={tx['faults_applied']}"
        )
    if summary.rx_payloads or summary.rx_alerts or summary.rx_infos:
        lines.append(
            f"Assistant: payloads={asst['payloads']} ok={asst['hashes_ok']} "
            f"tamper={asst['hashes_tamper']} cant={asst['hashes_cant_verify']} "
            f"alerts={asst['alerts']}"
        )
        lines.append(
            f"Assistant gate: deauths={asst['gate_deauths']} reauths={asst['gate_reauths']} "
            f"contested={asst['gate_contested']} first_ok_ms={asst['first_ok_ms']}"
        )
    if summary.earbud_events:
        lines.append(f"Earbud: events={summary.earbud_events}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("logs", nargs="+", type=pathlib.Path, help="Log file(s) to parse")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = parser.parse_args(argv)

    all_events: list[LogEvent] = []
    for path in args.logs:
        all_events.extend(parse_file(path))
    summary = summarize(all_events)
    if args.json:
        print(json.dumps(summary.to_dict(), indent=2, sort_keys=True))
    else:
        print(format_human(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
