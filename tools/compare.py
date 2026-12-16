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


@dataclass
class TxPayloadRec:
    """Broadcaster payload record keyed by unwrapped counter."""

    ms: int
    counter: int
    ts: int
    nhashes: int
    faulted: bool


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


def _hash_count_from_tx(fields: dict[str, str], default_nh: int) -> int:
    h_str = fields.get("h", "")
    if not h_str or h_str == "-":
        return default_nh
    return len(h_str.split(","))


def _expected_alert_kind(kind: str, exp_tok: str) -> str | None:
    if kind in FAULT_DEFAULT_EXPECT:
        return FAULT_DEFAULT_EXPECT[kind]
    if exp_tok.startswith("alr:"):
        return exp_tok.split(":", 1)[1]
    if "|" in exp_tok:
        parts = [p.split(":", 1)[1] for p in exp_tok.split("|") if p.startswith("alr:")]
        return "|".join(parts) if parts else None
    return None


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


def analyze_pair(
    tx_events: list[abisa_log.LogEvent],
    rx_events: list[abisa_log.LogEvent],
) -> dict[str, object]:
    """Align TX and Assistant events and score A1, A2, A4, A6, A7, and A9."""
    tx_pay_raw: list[tuple[int, int, int, int, bool]] = []
    default_nh = 4
    faults: list[FaultInstance] = []
    open_faults: dict[str, FaultInstance] = {}
    last_tx_ms = 0

    for ev in tx_events:
        if ev.side != "T":
            continue
        last_tx_ms = max(last_tx_ms, ev.ms)
        f = ev.fields
        if ev.tag == "PAY" and f.get("h") != "-":
            try:
                c16 = int(f["c"])
                ts = int(f["ts"])
            except (KeyError, ValueError):
                continue
            nh = _hash_count_from_tx(f, default_nh)
            default_nh = nh
            tx_pay_raw.append((ev.ms, c16, ts, nh, "flt" in f))
        elif ev.tag == "PAYH" and tx_pay_raw:
            h_str = f.get("h", "")
            c_str = f.get("c", "")
            i_str = f.get("i", "0")
            if h_str and h_str != "-" and c_str.isdigit() and i_str.isdigit():
                c16 = int(c_str)
                last_ms, last_c16, last_ts, last_nh, last_flt = tx_pay_raw[-1]
                if last_c16 == c16:
                    nh = max(last_nh, int(i_str) + len(h_str.split(",")))
                    default_nh = nh
                    tx_pay_raw[-1] = (last_ms, last_c16, last_ts, nh, last_flt)
        elif ev.tag == "NOWR":
            c_field = f.get("c", "")
            if c_field.isdigit():
                tx_pay_raw.append((ev.ms, int(c_field), -1, default_nh, False))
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
                    )
                    open_faults[slot] = cur_open
                else:
                    if exp_alert and cur_open.expected_alert is None:
                        cur_open.expected_alert = exp_alert
                    if cur_open.apply_ms is None:
                        cur_open.apply_ms = ev.ms
                    cur_open.end_ms = max(cur_open.end_ms or ev.ms, ev.ms)
                    cur_open.applies += 1
                if not cur_open.expects_end and cur_open.applies >= cur_open.expected_applies:
                    faults.append(cur_open)
                    del open_faults[slot]
            elif phase == "end" and cur_open is not None and cur_open.kind == kind:
                cur_open.end_ms = max(cur_open.end_ms or ev.ms, ev.ms)
                faults.append(cur_open)
                del open_faults[slot]

    for cur in open_faults.values():
        faults.append(cur)

    unwrapped_tx = abisa_log.unwrap_u16(item[1] for item in tx_pay_raw)
    tx_by_key: dict[tuple[int, int], TxPayloadRec] = {}
    tx_records: list[TxPayloadRec] = []
    for (ms, c16, ts, nh, is_flt), cu in zip(tx_pay_raw, unwrapped_tx):
        rec = TxPayloadRec(ms=ms, counter=cu, ts=ts, nhashes=nh, faulted=is_flt)
        tx_records.append(rec)
        if ts >= 0 and not is_flt:
            tx_by_key[(c16, ts)] = rec

    offsets: list[int] = []
    first_ok_matched_key: tuple[int, int] | None = None
    first_ok_rx_ms: int | None = None
    rx_ok_after_first = 0
    rx_ok_since_matched = 0
    seen_first_ok = False
    rx_alerts: list[tuple[int, str, int]] = []

    for ev in rx_events:
        if ev.side not in {"A", "R"}:
            continue
        f = ev.fields
        if ev.tag == "PAY":
            res = f.get("res", "")
            c_str = f.get("c", "")
            ts_str = f.get("ts", "")
            matched_now = False
            if c_str.isdigit() and ts_str.isdigit():
                key = (int(c_str), int(ts_str))
                if key in tx_by_key:
                    offsets.append(ev.ms - tx_by_key[key].ms)
                    if "O" in res and first_ok_matched_key is None:
                        first_ok_matched_key = key
                        matched_now = True
                if "O" in res and not seen_first_ok:
                    seen_first_ok = True
                    first_ok_rx_ms = ev.ms
            if seen_first_ok:
                rx_ok_after_first += res.count("O")
            if first_ok_matched_key is not None or matched_now:
                rx_ok_since_matched += res.count("O")
        elif ev.tag == "ALR":
            c_val = int(f["c"]) if f.get("c", "").lstrip("-").isdigit() else -1
            rx_alerts.append((ev.ms, f.get("kind", "unknown"), c_val))

    clock_offset_ms = _estimate_clock_offset(offsets)

    broadcast_hashes_after_first = 0
    scored_ok_hashes = rx_ok_after_first
    if first_ok_matched_key is not None:
        first_cu = tx_by_key[first_ok_matched_key].counter
        broadcast_hashes_after_first = sum(
            r.nhashes for r in tx_records if r.counter >= first_cu
        )
        scored_ok_hashes = rx_ok_since_matched
    elif first_ok_rx_ms is not None and tx_records:
        est_tx_ms = first_ok_rx_ms - clock_offset_ms
        broadcast_hashes_after_first = sum(
            r.nhashes for r in tx_records if r.ms >= est_tx_ms
        )
    a2_pct = (
        100.0 * scored_ok_hashes / broadcast_hashes_after_first
        if broadcast_hashes_after_first > 0
        else 0.0
    )

    tamper_faults = [
        finst
        for finst in faults
        if finst.expected_alert is not None and finst.apply_ms is not None
    ]
    false_alerts: list[dict[str, object]] = []

    for ams, akind, c_val in rx_alerts:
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
            false_alerts.append({"ms": ams, "kind": akind, "c": c_val})

    missed_faults = 0
    wrong_class = 0
    max_latency_ms = 0
    late_alerts = 0
    scored_faults = 0
    stop_cutoff_ms = last_tx_ms - TAIL_MS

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

    tx_sum = abisa_log.summarize(tx_events)
    rx_sum = abisa_log.summarize(rx_events)
    return {
        "clock_offset_ms": clock_offset_ms,
        "tx_payloads": len(tx_records),
        "asst_payloads": rx_sum.rx_payloads,
        "a1_false_alerts": len(false_alerts),
        "false_alert_details": false_alerts,
        "a2_verified_pct": round(a2_pct, 2),
        "a2_ok_hashes": scored_ok_hashes,
        "a2_broadcast_hashes": broadcast_hashes_after_first,
        "a3_first_ok_ms": rx_sum.rx_first_ok_ms,
        "a4_tamper_faults": scored_faults,
        "a4_missed": missed_faults,
        "a4_wrong_class": wrong_class,
        "a6_gate_deauths": rx_sum.rx_gate_deauths,
        "a6_gate_reauths": rx_sum.rx_gate_reauths,
        "a7_tx_monitor_slips": tx_sum.tx_slips_mon,
        "a9_max_latency_ms": max_latency_ms,
        "a9_late_alerts": late_alerts,
    }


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
