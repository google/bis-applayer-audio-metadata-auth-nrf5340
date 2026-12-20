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

"""Cross-log comparator for ABISA TX, Assistant, and optional black-box peer logs.

Lines up broadcaster (T PAY / T FLT / T NOWR) and assistant (A PAY / A ALR / A GATE;
legacy R also accepted) logs by counter and timestamp, estimates clock offset, and
evaluates acceptance metrics A1, A2, A4, A6, A7, and A9 (see docs/log_format.md and
docs/bringup.md).

The 2 logs may hold payloads of version 1 and of version 2. A payload is matched within its
own version, by counter and timestamp; the 8-bit counter of version 2 is unwrapped before the
payloads are put in order. The report gives the totals and, under `versions`, the same
figures for each version, with the coverage credit figures for version 2.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import pathlib
import re
import sys

import abisa_log


A9_LIMIT_MS = 600
A9_FROZEN_LIMIT_MS = 1000
MATCH_PRE_MS = 150
MATCH_POST_MS = 2000
TAIL_MS = 1500
TYPICAL_DELIVERY_MS = 50

# The alert each fault usually raises. A `T FLT` line tells it in its `exp=` token; this table
# serves the lines without one (arm lines, and logs from before the token).
FAULT_DEFAULT_EXPECT: dict[str, str] = {
    "alter": "altered",
    "alter45": "altered|unplaceable",
    "extra": "extra_frames",
    "skip": "missing_frames",
    "skippay": "missing_frames",
    "freeze": "frozen_pa",
    "replay": "replay",
    "badsig": "signature",
    "bcid": "broadcast_id",
    "malformed": "malformed",
}

# An alert that is as right for a fault as the one its `exp=` token names.
FAULT_ALSO_ACCEPTED: dict[str, str] = {
    "alter45": "unplaceable",
}

# A slip the broadcaster's monitor saw the controller make (`T SLIP kind=early src=mon`):
# frames that were hashed but never sent. A version 1 assistant takes 1 or 2 of them as a
# benign slip; to a version 2 assistant they are audio taken out, so there it is scored as a
# fault that must raise an alert, as an injected early slip is (`exp=alr:missing_frames`).
MON_SLIP_KIND = "ctl_drop"
MON_SLIP_EXPECT = "missing_frames"

# Hashes of a payload that was never written (`T NOWR` has no hash list), until a payload
# line of that version tells: 4 per BIS in version 1, 2 per BIS in version 2.
DEFAULT_HASHES = {1: 4, 2: 2}


@dataclass
class TxPayloadRec:
    """Broadcaster payload record keyed by unwrapped counter."""

    ms: int
    counter: int
    ts: int
    nhashes: int
    faulted: bool
    version: int = 1
    raw: int = 0


@dataclass
class FaultInstance:
    """Injected broadcaster fault window and expected assistant alert."""

    kind: str
    expected_alert: str | None
    arm_ms: int
    apply_ms: int | None = None
    end_ms: int | None = None
    expected_applies: int = 1
    applies: int = 0
    expects_end: bool = False
    n_right: int = 0
    n_other: int = 0
    latency_ms: int | None = None
    version: int = 1
    exp_seen: bool = False

    def take_exp(self, alert: str | None) -> None:
        """Take what an `exp=` token says: it overrides the fault's usual alert.

        The first token decides, also when it expects no alert (`cv:<reason>`, `ok`); a later
        one only adds an alert to a fault that expected none.
        """
        if alert is not None or not self.exp_seen:
            self.expected_alert = alert
        self.exp_seen = True


def _hash_count_from_tx(fields: dict[str, str], default_nh: int) -> int:
    h_str = fields.get("h", "")
    if not h_str or h_str == "-":
        return default_nh
    return len(h_str.split(","))


def _expected_alert_kind(kind: str, exp_tok: str) -> str | None:
    """Alert kinds ("a|b") that a fault should raise, or None when it should raise none.

    The `exp=` token of the `T FLT` line decides: `alr:<kind>` names the alert, `cv:<reason>`
    (can't verify) and `ok` (verifies) expect none. The token differs between payload
    versions: an early slip is `cv:slip` in version 1 and `alr:missing_frames` in version 2.
    """
    if not exp_tok:
        return FAULT_DEFAULT_EXPECT.get(kind)
    alerts = [p.split(":", 1)[1] for p in exp_tok.split("|") if p.startswith("alr:")]
    if not alerts:
        return None
    also = FAULT_ALSO_ACCEPTED.get(kind)
    if also and also not in alerts:
        alerts.append(also)
    return "|".join(alerts)


def _alert_matches(actual: str, expected_spec: str) -> bool:
    allowed = set(expected_spec.split("|"))
    if actual in allowed:
        return True
    # Frame drops/insertions near boundaries can legitimately surface as altered.
    if actual == "altered" and ("missing_frames" in allowed or "extra_frames" in allowed):
        return True
    return False


def _estimate_clock_offset(offsets: list[int]) -> int:
    if not offsets:
        return 0
    ordered = sorted(offsets)
    p05 = ordered[len(ordered) // 20]
    return p05 - TYPICAL_DELIVERY_MS


PA_FAULT_KINDS = frozenset({"freeze", "replay", "badsig", "bcid", "malformed", "version"})
DURATION_FAULT_KINDS = frozenset({"alter45", "suspend", "freeze"})


def _fault_slot(kind: str) -> str:
    return "pa" if kind in PA_FAULT_KINDS else "frame"


def _expected_applies(kind: str, fields: dict[str, str]) -> int:
    if kind == "slip_pair":
        return 2
    n_tok = fields.get("n", "")
    if n_tok.isdigit() and int(n_tok) > 0:
        return int(n_tok)
    return 1


def _fault_expects_end(kind: str, expected_applies: int) -> bool:
    return kind in DURATION_FAULT_KINDS or (kind == "replay" and expected_applies > 1)


def _score_faults(tamper_faults: list[FaultInstance], stop_cutoff_ms: int) -> dict[str, int]:
    """A4 and A9 over faults that were applied and should raise an alert."""
    missed_faults = 0
    wrong_class = 0
    max_latency_ms = 0
    late_alerts = 0
    scored_faults = 0

    for finst in tamper_faults:
        assert finst.apply_ms is not None and finst.expected_alert is not None
        total_alr = finst.n_right + finst.n_other
        if total_alr == 0 and finst.apply_ms >= stop_cutoff_ms:
            continue
        scored_faults += 1
        if total_alr == 0:
            missed_faults += 1
            continue
        if finst.n_right == 0:
            wrong_class += 1
        assert finst.latency_ms is not None
        max_latency_ms = max(max_latency_ms, finst.latency_ms)
        limit = A9_FROZEN_LIMIT_MS if "frozen_pa" in finst.expected_alert else A9_LIMIT_MS
        if finst.latency_ms > limit:
            late_alerts += 1

    return {
        "a4_tamper_faults": scored_faults,
        "a4_missed": missed_faults,
        "a4_wrong_class": wrong_class,
        "a9_max_latency_ms": max_latency_ms,
        "a9_late_alerts": late_alerts,
    }


def _verified_pct(ok_hashes: int, broadcast_hashes: int) -> float:
    return 100.0 * ok_hashes / broadcast_hashes if broadcast_hashes > 0 else 0.0


def analyze_pair(
    tx_events: list[abisa_log.LogEvent],
    rx_events: list[abisa_log.LogEvent],
) -> dict[str, object]:
    """Align TX and Assistant events and score A1, A2, A4, A6, A7, and A9."""
    tx_records: list[TxPayloadRec] = []
    tx_by_key: dict[tuple[int, int, int], TxPayloadRec] = {}
    unwrapper = abisa_log.CounterUnwrapper()
    default_nh = dict(DEFAULT_HASHES)
    faults: list[FaultInstance] = []
    open_faults: dict[str, FaultInstance] = {}
    last_tx_ms = 0
    hashing = True

    for ev, ver in zip(tx_events, abisa_log.event_versions(tx_events)):
        if ev.side != "T":
            continue
        last_tx_ms = max(last_tx_ms, ev.ms)
        f = ev.fields
        if ev.tag == "PAY" and f.get("h") != "-":
            try:
                c_air = int(f["c"])
                ts = int(f["ts"])
            except (KeyError, ValueError):
                continue
            nh = _hash_count_from_tx(f, default_nh.get(ver, 4))
            default_nh[ver] = nh
            rec = TxPayloadRec(
                ms=ev.ms,
                counter=unwrapper.feed(ver, c_air),
                ts=ts,
                nhashes=nh,
                faulted="flt" in f,
                version=ver,
                raw=c_air,
            )
            tx_records.append(rec)
            # Matched within its version: a version 1 payload never stands for a version 2 one.
            if ts >= 0 and not rec.faulted:
                tx_by_key[(ver, c_air, ts)] = rec
        elif ev.tag == "PAYH" and tx_records:
            h_str = f.get("h", "")
            c_str = f.get("c", "")
            i_str = f.get("i", "0")
            if h_str and h_str != "-" and c_str.isdigit() and i_str.isdigit():
                last = tx_records[-1]
                if last.raw == int(c_str):
                    last.nhashes = max(last.nhashes, int(i_str) + len(h_str.split(",")))
                    default_nh[last.version] = last.nhashes
        elif ev.tag == "NOWR":
            c_field = f.get("c", "")
            if c_field.isdigit():
                tx_records.append(
                    TxPayloadRec(
                        ms=ev.ms,
                        counter=unwrapper.feed(ver, int(c_field)),
                        ts=-1,
                        nhashes=default_nh.get(ver, 4),
                        faulted=False,
                        version=ver,
                        raw=int(c_field),
                    )
                )
        elif ev.tag == "INF":
            if f.get("kind") == "start":
                hashing = f.get("hash", "1") != "0"
            elif f.get("kind") in {"hash_on", "hash_off"}:
                hashing = f.get("kind") == "hash_on"
        elif ev.tag == "SLIP":
            if ver == 2 and hashing and f.get("kind") == "early" and f.get("src") == "mon":
                faults.append(
                    FaultInstance(
                        kind=MON_SLIP_KIND,
                        expected_alert=MON_SLIP_EXPECT,
                        arm_ms=ev.ms,
                        apply_ms=ev.ms,
                        end_ms=ev.ms,
                        applies=1,
                        version=ver,
                        exp_seen=True,
                    )
                )
        elif ev.tag == "FLT":
            phase = f.get("ev", "")
            kind = f.get("kind", "unknown")
            if kind == "clear" and phase == "apply":
                for cur in open_faults.values():
                    cur.end_ms = max(cur.end_ms or ev.ms, ev.ms)
                    faults.append(cur)
                open_faults.clear()
                continue
            slot = _fault_slot(kind)
            exp_alert = _expected_alert_kind(kind, f.get("exp", ""))
            cur_open = open_faults.get(slot)
            if phase == "arm":
                if cur_open is not None:
                    faults.append(cur_open)
                exp_n = _expected_applies(kind, f)
                open_faults[slot] = FaultInstance(
                    kind=kind,
                    expected_alert=exp_alert,
                    arm_ms=ev.ms,
                    expected_applies=exp_n,
                    expects_end=_fault_expects_end(kind, exp_n),
                    version=ver,
                    exp_seen="exp" in f,
                )
            elif phase == "apply":
                if cur_open is None or cur_open.kind != kind:
                    if cur_open is not None:
                        faults.append(cur_open)
                    exp_n = _expected_applies(kind, f)
                    cur_open = FaultInstance(
                        kind=kind,
                        expected_alert=exp_alert,
                        arm_ms=ev.ms,
                        apply_ms=ev.ms,
                        end_ms=ev.ms,
                        expected_applies=exp_n,
                        applies=1,
                        expects_end=_fault_expects_end(kind, exp_n),
                        version=ver,
                        exp_seen="exp" in f,
                    )
                    open_faults[slot] = cur_open
                else:
                    if "exp" in f:
                        cur_open.take_exp(exp_alert)
                    if cur_open.apply_ms is None:
                        cur_open.apply_ms = ev.ms
                    cur_open.end_ms = max(cur_open.end_ms or ev.ms, ev.ms)
                    cur_open.applies += 1
                if not cur_open.expects_end and cur_open.applies >= cur_open.expected_applies:
                    faults.append(cur_open)
                    del open_faults[slot]
            elif phase == "end" and cur_open is not None and cur_open.kind == kind:
                if "exp" in f:
                    cur_open.take_exp(exp_alert)
                cur_open.end_ms = max(cur_open.end_ms or ev.ms, ev.ms)
                faults.append(cur_open)
                del open_faults[slot]

    for cur in open_faults.values():
        faults.append(cur)

    offsets: list[int] = []
    first_ok_matched_key: tuple[int, int, int] | None = None
    first_ok_rx_ms: int | None = None
    ok_after_first: dict[int, int] = {}
    ok_since_matched: dict[int, int] = {}
    seen_first_ok = False
    rx_alerts: list[tuple[int, str, int, int]] = []

    for ev, ver in zip(rx_events, abisa_log.event_versions(rx_events)):
        if ev.side not in {"A", "R"}:
            continue
        f = ev.fields
        if ev.tag == "PAY":
            res = f.get("res", "")
            c_str = f.get("c", "")
            ts_str = f.get("ts", "")
            matched_now = False
            if c_str.isdigit() and ts_str.isdigit():
                key = (ver, int(c_str), int(ts_str))
                if key in tx_by_key:
                    offsets.append(ev.ms - tx_by_key[key].ms)
                    if "O" in res and first_ok_matched_key is None:
                        first_ok_matched_key = key
                        matched_now = True
                if "O" in res and not seen_first_ok:
                    seen_first_ok = True
                    first_ok_rx_ms = ev.ms
            if seen_first_ok:
                ok_after_first[ver] = ok_after_first.get(ver, 0) + res.count("O")
            if first_ok_matched_key is not None or matched_now:
                ok_since_matched[ver] = ok_since_matched.get(ver, 0) + res.count("O")
        elif ev.tag == "ALR":
            c_val = int(f["c"]) if f.get("c", "").lstrip("-").isdigit() else -1
            rx_alerts.append((ev.ms, f.get("kind", "unknown"), c_val, ver))

    clock_offset_ms = _estimate_clock_offset(offsets)

    # A2: the hashes of every payload from the first verified one on, written or not.
    counted: list[TxPayloadRec] = []
    ok_hashes = ok_after_first
    if first_ok_matched_key is not None:
        first_cu = tx_by_key[first_ok_matched_key].counter
        counted = [r for r in tx_records if r.counter >= first_cu]
        ok_hashes = ok_since_matched
    elif first_ok_rx_ms is not None and tx_records:
        est_tx_ms = first_ok_rx_ms - clock_offset_ms
        counted = [r for r in tx_records if r.ms >= est_tx_ms]
    scored_ok_hashes = sum(ok_hashes.values())
    broadcast_hashes_after_first = sum(r.nhashes for r in counted)

    tamper_faults = [
        finst
        for finst in faults
        if finst.expected_alert is not None and finst.apply_ms is not None
    ]
    false_alerts: list[dict[str, object]] = []
    false_by_version: dict[int, int] = {}

    for ams, akind, c_val, ver in rx_alerts:
        candidates: list[FaultInstance] = []
        for finst in reversed(tamper_faults):
            assert finst.apply_ms is not None and finst.expected_alert is not None
            end_ms = finst.end_ms if finst.end_ms is not None else finst.apply_ms
            win_lo = finst.apply_ms + clock_offset_ms - MATCH_PRE_MS
            win_hi = end_ms + clock_offset_ms + MATCH_POST_MS
            if win_lo <= ams <= win_hi:
                candidates.append(finst)
        chosen: FaultInstance | None = None
        for finst in candidates:
            assert finst.expected_alert is not None
            if _alert_matches(akind, finst.expected_alert):
                chosen = finst
                break
        if chosen is None and candidates:
            chosen = candidates[0]
        if chosen is not None:
            assert chosen.apply_ms is not None and chosen.expected_alert is not None
            if chosen.latency_ms is None:
                chosen.latency_ms = max(0, ams - (chosen.apply_ms + clock_offset_ms))
            if _alert_matches(akind, chosen.expected_alert):
                chosen.n_right += 1
            else:
                chosen.n_other += 1
        else:
            detail: dict[str, object] = {"ms": ams, "kind": akind, "c": c_val}
            if ver != 1:
                # As in the logs: no `v` means version 1, where `c` has 16 bits, not 8.
                detail["v"] = ver
            false_alerts.append(detail)
            false_by_version[ver] = false_by_version.get(ver, 0) + 1

    stop_cutoff_ms = last_tx_ms - TAIL_MS
    scores = _score_faults(tamper_faults, stop_cutoff_ms)

    tx_sum = abisa_log.summarize(tx_events)
    rx_sum = abisa_log.summarize(rx_events)

    versions: dict[str, dict[str, object]] = {}
    for ver in sorted(set(tx_sum.versions) | set(rx_sum.versions)):
        tx_part = tx_sum.version(ver)
        rx_part = rx_sum.version(ver)
        ver_faults = [finst for finst in tamper_faults if finst.version == ver]
        ver_scores = _score_faults(ver_faults, stop_cutoff_ms)
        ver_ok = ok_hashes.get(ver, 0)
        ver_broadcast = sum(r.nhashes for r in counted if r.version == ver)
        part: dict[str, object] = {
            "tx_payloads": sum(1 for r in tx_records if r.version == ver),
            "asst_payloads": rx_part.rx_payloads,
            "a1_false_alerts": false_by_version.get(ver, 0),
            "a2_verified_pct": round(_verified_pct(ver_ok, ver_broadcast), 2),
            "a2_ok_hashes": ver_ok,
            "a2_broadcast_hashes": ver_broadcast,
            "a3_first_ok_ms": rx_part.rx_first_ok_ms,
            "a4_tamper_faults": ver_scores["a4_tamper_faults"],
            "a4_missed": ver_scores["a4_missed"],
            "a4_wrong_class": ver_scores["a4_wrong_class"],
            "a6_gate_deauths": rx_part.rx_gate_deauths,
            "a6_gate_reauths": rx_part.rx_gate_reauths,
            "a6_deauths_by_why": rx_part.rx_gate_deauths_by_why,
            "a7_tx_monitor_slips": tx_part.tx_slips_mon,
            "a9_max_latency_ms": ver_scores["a9_max_latency_ms"],
            "a9_late_alerts": ver_scores["a9_late_alerts"],
        }
        if ver == 2:
            # Controller slips that the monitor saw and that are among the faults above.
            part["a4_monitor_slip_faults"] = sum(
                1 for finst in ver_faults if finst.kind == MON_SLIP_KIND
            )
            part["credit"] = rx_part.credit_dict()
        versions[str(ver)] = part

    return {
        "clock_offset_ms": clock_offset_ms,
        "tx_payloads": len(tx_records),
        "asst_payloads": rx_sum.rx_payloads,
        "a1_false_alerts": len(false_alerts),
        "false_alert_details": false_alerts,
        "a2_verified_pct": round(_verified_pct(scored_ok_hashes, broadcast_hashes_after_first), 2),
        "a2_ok_hashes": scored_ok_hashes,
        "a2_broadcast_hashes": broadcast_hashes_after_first,
        "a3_first_ok_ms": rx_sum.rx_first_ok_ms,
        "a4_tamper_faults": scores["a4_tamper_faults"],
        "a4_missed": scores["a4_missed"],
        "a4_wrong_class": scores["a4_wrong_class"],
        "a6_gate_deauths": rx_sum.rx_gate_deauths,
        "a6_gate_reauths": rx_sum.rx_gate_reauths,
        "a7_tx_monitor_slips": tx_sum.tx_slips_mon,
        "a9_max_latency_ms": scores["a9_max_latency_ms"],
        "a9_late_alerts": scores["a9_late_alerts"],
        "versions": versions,
    }


def format_versions(report: dict[str, object]) -> list[str]:
    """Lines about the payload versions of a report; none for a version 1 run.

    A line names the versions seen; each version's own figures follow when there is more than
    1 version; version 2 adds its coverage credit figures.
    """
    versions = report.get("versions")
    if not isinstance(versions, dict) or not versions or list(versions) == ["1"]:
        return []
    lines = ["Payload versions: " + ", ".join(versions)]
    for ver, part in versions.items():
        if len(versions) > 1:
            lines.append(
                f"Version {ver}: tx_pay={part['tx_payloads']} asst_pay={part['asst_payloads']} | "
                f"A1 false_alerts={part['a1_false_alerts']} | "
                f"A2 verified={part['a2_verified_pct']:.2f}% "
                f"({part['a2_ok_hashes']}/{part['a2_broadcast_hashes']}) | "
                f"A4 faults={part['a4_tamper_faults']} missed={part['a4_missed']} "
                f"wrong_class={part['a4_wrong_class']} | "
                f"A6 deauths={part['a6_gate_deauths']} reauths={part['a6_gate_reauths']} | "
                f"A7 mon_slips={part['a7_tx_monitor_slips']} | "
                f"A9 max_latency={part['a9_max_latency_ms']}ms (late={part['a9_late_alerts']})"
            )
        if "credit" in part:
            line = abisa_log.format_credit(part["credit"], part["a6_deauths_by_why"])
            if part["a4_monitor_slip_faults"]:
                line += f" | A4 counts {part['a4_monitor_slip_faults']} monitored early slips"
            lines.append(line)
    return lines


def analyze_peer_blackbox(
    path: pathlib.Path,
    alert_pattern: str,
    ok_pattern: str,
) -> dict[str, int]:
    """Count black-box peer log matches using caller-supplied regex patterns."""
    alert_re = re.compile(alert_pattern)
    ok_re = re.compile(ok_pattern)
    alerts = 0
    oks = 0
    lines = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            lines += 1
            clean = abisa_log.strip_ansi(raw)
            if alert_re.search(clean):
                alerts += 1
            if ok_re.search(clean):
                oks += 1
    return {"lines": lines, "ok_matches": oks, "alert_matches": alerts}


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--tx", required=True, type=pathlib.Path, help="Broadcaster log file")
    parser.add_argument(
        "--asst",
        "--rx",
        dest="asst",
        required=True,
        type=pathlib.Path,
        help="Assistant log file",
    )
    parser.add_argument("--peer", type=pathlib.Path, help="Optional black-box peer log file")
    parser.add_argument(
        "--peer-alert-re",
        default=r"(?i)\b(tamper|alert|altered|replay|frozen)\b",
        help="Regex matching alert lines in --peer",
    )
    parser.add_argument(
        "--peer-ok-re",
        default=r"(?i)\b(verified|hash_ok|ok)\b",
        help="Regex matching verified lines in --peer",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on any false alert, missed fault, or wrong alert class",
    )
    args = parser.parse_args(argv)

    report = analyze_pair(abisa_log.parse_file(args.tx), abisa_log.parse_file(args.asst))
    if args.peer is not None:
        report["peer"] = analyze_peer_blackbox(args.peer, args.peer_alert_re, args.peer_ok_re)

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"Alignment: offset(asst-tx)={report['clock_offset_ms']}ms, "
            f"tx_pay={report['tx_payloads']}, asst_pay={report['asst_payloads']}"
        )
        print(
            f"A1 false_alerts={report['a1_false_alerts']} | "
            f"A2 verified={report['a2_verified_pct']:.2f}% "
            f"({report['a2_ok_hashes']}/{report['a2_broadcast_hashes']}) | "
            f"A3 first_ok_ms={report['a3_first_ok_ms']}"
        )
        print(
            f"A4 faults={report['a4_tamper_faults']} missed={report['a4_missed']} "
            f"wrong_class={report['a4_wrong_class']} | "
            f"A6 deauths={report['a6_gate_deauths']} reauths={report['a6_gate_reauths']} | "
            f"A7 mon_slips={report['a7_tx_monitor_slips']} | "
            f"A9 max_latency={report['a9_max_latency_ms']}ms (late={report['a9_late_alerts']})"
        )
        for line in format_versions(report):
            print(line)
        if "peer" in report:
            print(f"Peer (black-box): {report['peer']}")

    if args.strict and (
        report["a1_false_alerts"] != 0
        or report["a4_missed"] != 0
        or report["a4_wrong_class"] != 0
    ):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
