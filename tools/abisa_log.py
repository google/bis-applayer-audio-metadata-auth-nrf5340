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

A stream carries payload version 1 (4-octet hashes, 16-bit counter) or version 2 (8-octet
hashes, 8-bit counter, coverage credit) and may switch between them while it runs, so the
version is decided line by line; a payload line without `v=` is version 1. The summary holds
the totals over both versions and, under `versions`, the same figures for each version.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import pathlib
import re
import sys
from typing import Iterable, Sequence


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

# Bits of the counter as each payload version sends it (version 2 wraps 255 -> 0).
COUNTER_BITS = {1: 16, 2: 8}

# While the broadcaster switches version, an unwritten payload (`T NOWR`) is of the new
# version when its counter is one of this many, starting at the first counter of that version.
SWITCH_SPAN = 64


@dataclass
class LogEvent:
    """One parsed log record from broadcaster (T), assistant (A/R), earbud (E), or boot (#)."""

    ms: int
    side: str
    tag: str
    fields: dict[str, str]
    raw: str


def _bump(tally: dict[str, int], key: str) -> None:
    tally[key] = tally.get(key, 0) + 1


def _int_field(fields: dict[str, str], key: str) -> int | None:
    """A field that holds a decimal number, or None when it is absent or something else."""
    val = fields.get(key, "")
    return int(val) if val.isascii() and val.isdigit() else None


@dataclass
class SideSummary:
    """Aggregated summary of a parsed log stream, or of 1 payload version's lines in it."""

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
    rx_gate_deauths_by_why: dict[str, int] = field(default_factory=dict)
    rx_gate_reauths: int = 0
    rx_gate_contested: int = 0
    # Version 2 coverage credit (0..10): the lowest value on any line, the times it reached 0
    # (`A INF kind=credit v=0`), and the assistant's own running figures from `A STAT`.
    rx_credit_min: int | None = None
    rx_credit_zero: int = 0
    rx_stat_crmin: int | None = None
    rx_stat_crout: int | None = None
    earbud_events: dict[str, int] = field(default_factory=dict)
    # The same figures for the lines of each payload version (1 and 2), keyed by version.
    versions: dict[int, SideSummary] = field(default_factory=dict)

    def version(self, version: int) -> SideSummary:
        """The part of this summary that counts the lines of 1 payload version."""
        return self.versions.setdefault(version, SideSummary())

    def add_tx(self, ev: LogEvent) -> None:
        """Count 1 broadcaster line."""
        f = ev.fields
        if ev.tag == "PAY":
            self.tx_payloads += 1
        elif ev.tag == "NOWR":
            _bump(self.tx_nowr, f.get("why", "unknown"))
        elif ev.tag == "FLT" and f.get("ev") == "apply":
            _bump(self.tx_faults_applied, f.get("kind", "unknown"))
        elif ev.tag == "SLIP":
            if f.get("src") == "mon":
                self.tx_slips_mon += 1
            else:
                self.tx_slips_inj += 1

    def add_asst(self, ev: LogEvent, first_ok_ms: int | None) -> None:
        """Count 1 assistant line; first_ok_ms is the join-to-first-verified time it gives."""
        f = ev.fields
        if ev.tag == "PAY":
            self.rx_payloads += 1
            for ch in f.get("res", ""):
                _bump(self.rx_hash_counts, RESULT_CHARS.get(ch, f"unknown_{ch}"))
            self._add_credit(_int_field(f, "cr"))
        elif ev.tag == "ALR":
            _bump(self.rx_alerts, f.get("kind", "unknown"))
        elif ev.tag == "INF":
            kind = f.get("kind", "unknown")
            _bump(self.rx_infos, kind)
            if kind == "credit":
                self._add_credit(_int_field(f, "v"))
                if f.get("v") == "0":
                    self.rx_credit_zero += 1
        elif ev.tag == "GATE":
            act = f.get("act", "")
            bud = f.get("bud", "")
            if act == "deauth" and bud == "-":
                self.rx_gate_deauths += 1
                _bump(self.rx_gate_deauths_by_why, f.get("why", "unknown"))
            elif act == "reauth" and bud == "-":
                self.rx_gate_reauths += 1
            elif act == "contested":
                self.rx_gate_contested += 1
        elif ev.tag == "STAT":
            self._add_credit(_int_field(f, "cr"))
            crmin = _int_field(f, "crmin")
            crout = _int_field(f, "crout")
            if crmin is not None and (self.rx_stat_crmin is None or crmin < self.rx_stat_crmin):
                self.rx_stat_crmin = crmin
            if crout is not None and (self.rx_stat_crout is None or crout > self.rx_stat_crout):
                self.rx_stat_crout = crout
        if first_ok_ms is not None:
            self.rx_first_ok_ms.append(first_ok_ms)

    def _add_credit(self, credit: int | None) -> None:
        if credit is not None and (self.rx_credit_min is None or credit < self.rx_credit_min):
            self.rx_credit_min = credit

    def tx_dict(self) -> dict[str, object]:
        """The broadcaster figures as a JSON-serializable dictionary."""
        return {
            "payloads": self.tx_payloads,
            "nowr": self.tx_nowr,
            "faults_applied": self.tx_faults_applied,
            "slips_mon": self.tx_slips_mon,
            "slips_inj": self.tx_slips_inj,
        }

    def assistant_dict(self) -> dict[str, object]:
        """The assistant figures as a JSON-serializable dictionary."""
        ok = self.rx_hash_counts.get("ok", 0)
        tam = self.rx_hash_counts.get("tamper", 0)
        cant = sum(
            cnt for name, cnt in self.rx_hash_counts.items() if name not in {"ok", "tamper"}
        )
        return {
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
        }

    def has_credit(self) -> bool:
        """Whether any line told about the version 2 coverage credit."""
        return (
            self.rx_credit_min is not None
            or self.rx_stat_crmin is not None
            or self.rx_stat_crout is not None
            or "credit" in self.rx_gate_deauths_by_why
        )

    def credit_dict(self) -> dict[str, int | None]:
        """The version 2 coverage credit figures as a JSON-serializable dictionary.

        lowest: the lowest credit on any line (`cr=` of `A PAY` and `A STAT`, `v=` of
        `A INF kind=credit`); reached_0: the times it reached 0; deauths: the gate's
        deauthentications because of it (`why=credit`); stat_crmin and stat_crout: the lowest
        `crmin=` and the highest `crout=` of the `A STAT` lines, which the assistant counts
        from the start of its stream (None without such a line).
        """
        return {
            "lowest": self.rx_credit_min,
            "reached_0": self.rx_credit_zero,
            "deauths": self.rx_gate_deauths_by_why.get("credit", 0),
            "stat_crmin": self.rx_stat_crmin,
            "stat_crout": self.rx_stat_crout,
        }

    def version_dict(self, version: int) -> dict[str, object]:
        """What the lines of 1 payload version add up to, as a JSON-serializable dictionary.

        The same `tx` and `assistant` figures as the whole summary, plus the gate's
        deauthentications by cause and, for version 2, the coverage credit figures.
        """
        asst = self.assistant_dict()
        asst["gate_deauths_by_why"] = self.rx_gate_deauths_by_why
        if version == 2:
            asst["credit"] = self.credit_dict()
        return {"tx": self.tx_dict(), "assistant": asst}

    def to_dict(self) -> dict[str, object]:
        """Convert summary into a JSON-serializable dictionary."""
        return {
            "lines_parsed": self.lines_parsed,
            "boot_kats": self.boot_kats,
            "kat_timings_us": self.kat_timings_us,
            "tx": self.tx_dict(),
            "assistant": self.assistant_dict(),
            "earbud": {
                "events": self.earbud_events,
            },
            "versions": {
                str(ver): part.version_dict(ver) for ver, part in sorted(self.versions.items())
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


def counter_modulus(version: int) -> int:
    """Number of values of the counter that a payload version sends: 65536 or 256."""
    return 1 << COUNTER_BITS.get(version, 16)


class _VersionTracker:
    """Follows the payload version of the broadcaster's or of the assistant's lines."""

    def __init__(self) -> None:
        self.cur: int | None = None  # version the stream carries now; None until a line tells
        self.pay: int | None = None  # version of the last PAY line (its PAYH lines follow it)
        self.old: int | None = None  # broadcaster: the version it leaves, during a switch
        self.first_c: int | None = None  # broadcaster: first counter of the version it takes

    def broadcaster(self, ev: LogEvent) -> int | None:
        """Version of 1 `T` line, or None while no line has told it yet."""
        f = ev.fields
        stated = _int_field(f, "v")
        kind = f.get("kind") if ev.tag == "INF" else None
        if ev.tag == "PAY":
            # A payload line tells its own version: ` v=2` at its end, or version 1.
            self.pay = stated or 1
            # A replay is an old payload sent again, and during a switch the payloads of the
            # version being left may still come: neither changes what the stream carries now.
            if f.get("flt") != "replay" and (self.old is None or self.pay == self.cur):
                self.cur, self.old = self.pay, None
            return self.pay
        if ev.tag == "PAYH":
            return self.pay if self.pay is not None else self.cur
        if kind == "start":
            self.cur, self.old = stated or 1, None
        elif kind == "proto" and stated:
            # `abisa proto`: from here on the lines are of the new version, except for the
            # payloads of the old one that were still under way.
            self.old, self.cur, self.first_c = self.cur, stated, _int_field(f, "c")
        elif ev.tag == "NOWR" and self.old is not None and self.cur is not None:
            # Dropped by the switch (`why=proto`), or its counter is not one of the first of
            # the new version: a payload of the version being left.
            counter = _int_field(f, "c")
            if f.get("why") == "proto" or (
                counter is not None
                and self.first_c is not None
                and (counter - self.first_c) % counter_modulus(self.cur) >= SWITCH_SPAN
            ):
                return self.old
            self.old = None
        return self.cur

    def assistant(self, ev: LogEvent) -> int | None:
        """Version of 1 `A` line, or None while no line has told it yet."""
        f = ev.fields
        stated = _int_field(f, "v")
        kind = f.get("kind") if ev.tag == "INF" else None
        if ev.tag == "PAY":
            # A payload line tells its own version: ` v=2 cr=<credit>` at its end, or version 1.
            self.cur = self.pay = stated or 1
        elif ev.tag == "PAYH":
            return self.pay if self.pay is not None else self.cur
        elif stated and (ev.tag == "ALR" or kind == "version"):
            # An alert tells the version of its payload when it knows it (`malformed` doesn't),
            # and `kind=version` tells that the stream switched. On other INF lines `v=` is
            # the value of the event, not a version.
            self.cur = stated
        elif kind == "credit" or (ev.tag == "GATE" and f.get("why") == "credit"):
            # The coverage credit exists in version 2 only.
            if self.cur is None:
                self.cur = 2
            return 2
        return self.cur


def event_versions(events: Sequence[LogEvent]) -> list[int]:
    """Payload version (1 or 2) that each event belongs to; 0 for boot and earbud lines.

    The version is decided line by line, for the broadcaster's lines and for the assistant's
    lines apart, because a stream may switch version while it runs (`abisa proto`). A payload
    line tells its own version (`v=2`, or version 1 without `v=`); a line that doesn't tell
    takes the version its stream carries at that point. Lines before the first one that tells
    take that one's version, and a log that never tells is version 1.
    """
    trackers = {"T": _VersionTracker(), "A": _VersionTracker()}
    waiting: dict[str, list[int]] = {"T": [], "A": []}
    out: list[int] = []
    for idx, ev in enumerate(events):
        side = "A" if ev.side == "R" else ev.side
        if side not in trackers:
            out.append(0)
            continue
        tracker = trackers[side]
        version = tracker.broadcaster(ev) if side == "T" else tracker.assistant(ev)
        if version is None:
            waiting[side].append(idx)
            version = 1
        elif waiting[side]:
            for early in waiting[side]:
                out[early] = version
            waiting[side].clear()
        out.append(version)
    return out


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


class CounterUnwrapper:
    """Turns the counters of a stream, as its payloads send them, into 1 rising sequence.

    Version 1 counters have 16 bits and version 2 counters have 8 (they wrap 255 -> 0 every
    51.2 s at 200ms per payload). Within a run of 1 version, each counter is put next to the
    one before it: the nearest value with those low bits, as unwrap_u16() does for version 1.
    The first counter after a switch of version is put after every counter before it.
    """

    def __init__(self) -> None:
        self._version = 0
        self._raw = 0
        self._base = 0
        self._top: int | None = None

    def feed(self, version: int, counter: int) -> int:
        """The unwrapped value of the next payload's counter."""
        modulus = counter_modulus(version)
        raw = counter & (modulus - 1)
        if self._top is None:
            self._base = 0
        elif version != self._version:
            self._base = ((self._top - raw) // modulus + 1) * modulus
        else:
            diff = raw - self._raw
            if diff < -(modulus >> 1):
                self._base += modulus
            elif diff > modulus >> 1:
                self._base -= modulus
        self._version = version
        self._raw = raw
        value = self._base + raw
        self._top = value if self._top is None else max(self._top, value)
        return value


def summarize(events: Iterable[LogEvent]) -> SideSummary:
    """Aggregate key ABISA acceptance counters from parsed events, in all and per version."""
    ev_list = list(events)
    has_explicit_first_ok = any(
        e.side in {"A", "R"} and e.tag == "INF" and e.fields.get("kind") == "first_ok"
        for e in ev_list
    )
    pa_sync_ms: int | None = None
    s = SideSummary()
    for ev, version in zip(ev_list, event_versions(ev_list)):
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
            for part in (s, s.version(version)):
                part.add_tx(ev)
        elif ev.side in {"A", "R"}:
            first_ok_ms: int | None = None
            if ev.tag == "SYNC":
                if f.get("pa") == "synced":
                    pa_sync_ms = ev.ms
                elif f.get("pa") == "lost":
                    pa_sync_ms = None
            elif ev.tag == "PAY":
                if not has_explicit_first_ok and pa_sync_ms is not None and "O" in f.get("res", ""):
                    first_ok_ms = max(0, ev.ms - pa_sync_ms)
                    pa_sync_ms = None
            elif ev.tag == "INF" and f.get("kind") == "first_ok" and "v" in f:
                try:
                    first_ok_ms = int(f["v"])
                except ValueError:
                    pass
            for part in (s, s.version(version)):
                part.add_asst(ev, first_ok_ms)
        elif ev.side == "E":
            s.earbud_events[ev.tag] = s.earbud_events.get(ev.tag, 0) + 1
    return s


def format_credit(credit: dict[str, int | None], by_why: dict[str, int]) -> str:
    """One line with the version 2 coverage credit figures and the deauthentications by cause.

    Takes credit_dict() and the gate's deauthentications by cause (`why=`): those for the
    credit are shown apart from those for alerts and tamper verdicts.
    """
    lowest = "-" if credit["lowest"] is None else str(credit["lowest"])
    other = sum(cnt for why, cnt in by_why.items() if why not in {"credit", "alert", "tamper"})
    text = (
        f"Version 2 credit: lowest={lowest} reached_0={credit['reached_0']} | "
        f"deauths: credit={by_why.get('credit', 0)} alert={by_why.get('alert', 0)} "
        f"tamper={by_why.get('tamper', 0)}"
    )
    if other:
        text += f" other={other}"
    if credit["stat_crmin"] is not None or credit["stat_crout"] is not None:
        text += f" | A STAT: crmin={credit['stat_crmin']} crout={credit['stat_crout']}"
    return text


def _format_stream(part: SideSummary, prefix: str = "") -> list[str]:
    """The TX, Assistant and gate lines of a summary, or of 1 version's part of it."""
    tx = part.tx_dict()
    asst = part.assistant_dict()
    lines: list[str] = []
    if part.tx_payloads or part.tx_nowr or part.tx_faults_applied:
        lines.append(
            f"{prefix}TX: payloads={tx['payloads']} mon_slips={tx['slips_mon']} "
            f"inj_slips={tx['slips_inj']} nowr={tx['nowr']} faults={tx['faults_applied']}"
        )
    if part.rx_payloads or part.rx_alerts or part.rx_infos:
        lines.append(
            f"{prefix}Assistant: payloads={asst['payloads']} ok={asst['hashes_ok']} "
            f"tamper={asst['hashes_tamper']} cant={asst['hashes_cant_verify']} "
            f"alerts={asst['alerts']}"
        )
        lines.append(
            f"{prefix}Assistant gate: deauths={asst['gate_deauths']} "
            f"reauths={asst['gate_reauths']} "
            f"contested={asst['gate_contested']} first_ok_ms={asst['first_ok_ms']}"
        )
    return lines


def format_human(summary: SideSummary) -> str:
    """Format a human-readable summary report.

    A log with version 1 lines only gives the totals alone. Otherwise a line names the payload
    versions seen, each version's own figures follow when there is more than 1 version, and
    version 2 adds its coverage credit figures.
    """
    lines = [
        f"Parsed events: {summary.lines_parsed}",
    ]
    if summary.boot_kats:
        kats = ", ".join(f"{k}={v}" for k, v in sorted(summary.boot_kats.items()))
        timings = ", ".join(f"{k}={v}" for k, v in sorted(summary.kat_timings_us.items()))
        lines.append(f"Boot KATs: {kats}" + (f" ({timings})" if timings else ""))
    lines.extend(_format_stream(summary))
    versions = sorted(summary.versions)
    if versions and versions != [1]:
        lines.append("Payload versions: " + ", ".join(str(ver) for ver in versions))
        for ver in versions:
            part = summary.versions[ver]
            if len(versions) > 1:
                lines.extend(_format_stream(part, f"Version {ver} "))
            if ver == 2 and part.has_credit():
                lines.append(format_credit(part.credit_dict(), part.rx_gate_deauths_by_why))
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
