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

"""Host test suite for tools/abisa_log.py, compare.py, ota_run.py, rtt_bridge.py, abisa_grab.py."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import pathlib
import pty
import random
import re
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
from typing import Any, Callable
import wave
import zlib


def _run(cmd: list[str], expect_rc: int | None = 0) -> subprocess.CompletedProcess[str]:
    """Run a command and check its exit code (None: any exit code will do)."""
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if expect_rc is not None and proc.returncode != expect_rc:
        raise AssertionError(
            f"Command {cmd} exited {proc.returncode} (expected {expect_rc}):\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def test_unit_parsing(tools_dir: pathlib.Path) -> None:
    """Test abisa_log line parsing, counter unwrapping, and both payload versions' line forms."""
    sys.path.insert(0, str(tools_dir))
    import abisa_log  # pylint: disable=import-outside-toplevel

    ev = abisa_log.parse_line(
        "\x1b[1;32m[00:00:01.050] 1050 # KAT cmac=ok verify_us=4120\x1b[0m\r\n"
    )
    assert ev is not None
    assert ev.ms == 1050 and ev.side == "#" and ev.tag == "KAT"
    assert ev.fields["cmac"] == "ok" and ev.fields["verify_us"] == "4120"

    unwrapped = abisa_log.unwrap_u16([65534, 65535, 0, 1, 0, 65535])
    assert unwrapped == [65534, 65535, 65536, 65537, 65536, 65535], unwrapped

    # Exercise concurrent frame + PA fault tracking and pre-capture first_ok in compare.py.
    import compare  # pylint: disable=import-outside-toplevel

    tx_lines = [
        "1000 T PAY c=10 ts=100 lag=8002 f=0-19 h=aaaa,bbbb,cccc,dddd bid=123456",
        "1200 T FLT kind=alter ev=arm n=1 w=0",
        "1210 T FLT kind=badsig ev=arm n=1",
        "1300 T FLT kind=alter ev=apply c=11 w=0 exp=alr:altered",
        "1320 T PAY c=11 ts=101 lag=8002 f=20-39 h=1111,2222,3333,4444 bid=123456 flt=badsig",
        "1320 T FLT kind=badsig ev=apply c=11 bit=5 exp=alr:signature",
        "1500 T PAY c=12 ts=102 lag=8002 f=40-59 h=5555,6666,7777,8888 bid=123456",
        "4000 T STAT frames=500",
    ]
    asst_lines = [
        # Payload c=9 arrived from just before TX log capture started (test both A and legacy R):
        "950 A PAY c=9 ts=99 lag=2 res=OOOO ok=4 cv=0 tm=0",
        "1050 A PAY c=10 ts=100 lag=2 res=OOOO ok=8 cv=0 tm=0",
        "1360 R ALR kind=signature c=11 w=0 n=0",
        "1380 A ALR kind=altered c=11 w=0 n=1",
        "1550 A PAY c=12 ts=102 lag=2 res=OOOO ok=12 cv=0 tm=0",
    ]
    tx_ev = [e for ln in tx_lines if (e := abisa_log.parse_line(ln)) is not None]
    asst_ev = [e for ln in asst_lines if (e := abisa_log.parse_line(ln)) is not None]
    rep = compare.analyze_pair(tx_ev, asst_ev)
    assert rep["a1_false_alerts"] == 0, rep
    assert rep["a4_tamper_faults"] == 2, rep
    assert rep["a4_missed"] == 0, rep
    assert rep["a4_wrong_class"] == 0, rep
    assert rep["a2_ok_hashes"] == 8 and rep["a2_broadcast_hashes"] == 12, rep

    # 1-shot fault closes on apply (doesn't stretch to swallow a later false alert),
    # multi-shot alter n=2 stays 1 fault instance, and T PAYH extends hash count past 8.
    tx_lines_2 = [
        "1000 T PAY c=1 ts=10 lag=8002 f=0-49 h=0,1,2,3,4,5,6,7 bid=123456",
        "1000 T PAYH c=1 i=8 h=8,9",
        "1200 T FLT kind=alter ev=arm n=2 w=0",
        "1300 T FLT kind=alter ev=apply c=2 w=0 exp=alr:altered",
        "1500 T FLT kind=alter ev=apply c=3 w=0 exp=alr:altered",
        "10000 T FLT kind=clear ev=apply",
    ]
    asst_lines_2 = [
        "1050 A PAY c=1 ts=10 lag=2 res=OOOOOOOOOO ok=10 cv=0 tm=0",
        "1350 A ALR kind=altered c=2 w=0 n=1",
        "9000 A ALR kind=altered c=40 w=0 n=1",
    ]
    rep2 = compare.analyze_pair(
        [e for ln in tx_lines_2 if (e := abisa_log.parse_line(ln)) is not None],
        [e for ln in asst_lines_2 if (e := abisa_log.parse_line(ln)) is not None],
    )
    assert rep2["a4_tamper_faults"] == 1, rep2
    assert rep2["a1_false_alerts"] == 1, rep2
    assert rep2["a2_ok_hashes"] == 10 and rep2["a2_broadcast_hashes"] == 10, rep2

    # abisa_log captures # KAT extra_key=invalid.
    kat_ev = abisa_log.parse_line("50 # KAT extra_key=invalid")
    assert kat_ev is not None
    kat_sum = abisa_log.summarize([kat_ev])
    assert kat_sum.boot_kats.get("extra_key") == "invalid", kat_sum.boot_kats

    # Payload version 2 next to version 1.
    _check_v2_lines(abisa_log)
    _check_line_versions(abisa_log)
    _check_counter_unwrap(abisa_log)
    _check_v2_faults(abisa_log, compare)
    _check_exp_tokens(abisa_log, compare)
    _check_version_switch(abisa_log, compare)


def _hashes(version: int, counter: int, count: int) -> str:
    """Made-up hashes as a payload line shows them: 8 hex digits in version 1, 16 in version 2."""
    digits = 8 if version == 1 else 16
    return ",".join(
        hashlib.sha256(f"{version}/{counter}/{idx}".encode("ascii")).hexdigest()[:digits]
        for idx in range(count)
    )


def _tx_pay(ms: int, counter: int, ts: int, version: int) -> str:
    """A `T PAY` line as the broadcaster writes it: ` v=2` ends a version 2 line."""
    line = (
        f"{ms} T PAY c={counter} ts={ts} lag=8000 f={counter * 20} "
        f"h={_hashes(version, counter, 4 if version == 1 else 2)} bid=c710c5"
    )
    return line + (" v=2" if version == 2 else "")


def _asst_pay(ms: int, counter: int, ts: int, version: int, res: str = "", credit: int = 10) -> str:
    """An `A PAY` line as the assistant writes it: ` v=2 cr=<credit>` ends a version 2 line."""
    res = res or ("OOOO" if version == 1 else "OO")
    line = f"{ms} A PAY c={counter} ts={ts} lag=8000 s0=16777254 d=0 res={res} ok=0 tam=0 cv=0"
    return line + (f" v=2 cr={credit}" if version == 2 else "")


def _events(abisa_log: types.ModuleType, lines: list[str]) -> list[Any]:
    """Parse log lines, every one of which must be a structured line."""
    events = []
    for line in lines:
        ev = abisa_log.parse_line(line)
        assert ev is not None, line
        events.append(ev)
    return events


def _by_time(lines: list[str]) -> list[str]:
    """Log lines in the order of their uptime, as a log has them."""
    return sorted(lines, key=lambda line: int(line.split()[0]))


# Version 2 lines as the firmware and the simulator write them.
V2_TX_LINES = [
    "1 T INF kind=start bid=c710c5 b=1 n=2 sdu=40 q=2 sp=100 hash=1 lag=1 v=2",
    "4777 T PAY c=253 ts=1780406433 lag=8000 f=460 h=3f29d8f391541c40,0c420306e59929d8 "
    "bid=c710c5 v=2",
    "4940 T FLT kind=malformed ev=arm n=1 mk=rsv",
    "4977 T PAY c=254 ts=1780406433 lag=8000 f=480 h=3b3e93e2a69e490a,2b8e05854ebe1c7a "
    "bid=c710c5 flt=malformed v=2",
    "4977 T FLT kind=malformed ev=apply c=254 mk=rsv len=98 exp=alr:malformed",
    "5176 T PAY c=255 ts=1780406434 lag=8000 f=500 h=3e973e8d8dad2875,4301ac6c1416635e "
    "bid=c710c5 v=2",
    "5376 T NOWR c=0 f=520-539 why=skippay",
    "7996 T SLIP kind=early n=2 f=801 src=inj",
    "7996 T FLT kind=slip_early ev=apply f=801-802 n=2 c=1 exp=alr:missing_frames",
    "13461 T FLT kind=slip_pair ev=apply f=1342 n=1 exp=ok",
    "74546 T FLT kind=version ev=apply c=79 v=3 exp=cv:unsupported",
    "116486 T SLIP kind=early n=1 f=11647 src=mon",
]
V2_ASST_LINES = [
    "15094 A SYNC pa=synced bid=c710c5",
    "15353 A PAY c=239 ts=1780406430 lag=8000 s0=- d=0 res=NN ok=0 tam=0 cv=2 v=2 cr=10",
    "15353 A PAYH c=239 pa=114c0bd1ee4f37d1,63ee6fd46788dae4 "
    "rx=----------------,----------------",
    "15763 A INF kind=locked v=0",
    "15763 A PAY c=241 ts=1780406431 lag=8000 s0=16777234 d=0 res=OO ok=2 tam=0 cv=4 v=2 cr=10",
    "15852 A INF kind=credit v=9",
    "18196 A ALR kind=malformed c=0 w=0 n=7",
    "18196 A GATE act=deauth bud=- why=alert n=1 en=1",
    "21562 A ALR kind=missing_frames c=14 w=1 n=2 v=2",
    "22522 A INF kind=credit v=0",
    "22522 A GATE act=deauth bud=- why=credit n=2 en=1",
    "22522 A GATE act=deauth bud=0 src=1 bis=0",
    "24333 A INF kind=credit v=1",
    "24397 A GATE act=reauth bud=- why=verified n=1 en=1",
    "24796 A INF kind=counter_jump v=2",
    "25000 A STAT ok=2 tam=0 cv=4 loss=0 slip=0 gap=0 nof=2 amb=0 unr=0 unp=0 alr=2 slips=0 "
    "gaps=0 pay=2 rep=0 first_ok_ms=669 cr=3 crmin=0 crout=1 qdrop=0/0",
]


def _check_v2_lines(abisa_log: types.ModuleType) -> None:
    """The version 2 line forms parse, and the summary counts them under version 2."""
    tx_ev = _events(abisa_log, V2_TX_LINES)
    asst_ev = _events(abisa_log, V2_ASST_LINES)
    assert abisa_log.event_versions(tx_ev) == [2] * len(tx_ev)
    assert abisa_log.event_versions(asst_ev) == [2] * len(asst_ev)

    # ` v=2` ends a payload line, a hash has 16 hex digits, and `A PAY` tells the credit.
    pay = tx_ev[1].fields
    assert pay["v"] == "2" and pay["c"] == "253" and pay["bid"] == "c710c5", pay
    assert [len(h) for h in pay["h"].split(",")] == [16, 16], pay
    assert tx_ev[3].fields["flt"] == "malformed" and tx_ev[3].fields["v"] == "2"
    assert tx_ev[9].fields["exp"] == "ok" and tx_ev[8].fields["exp"] == "alr:missing_frames"
    assert asst_ev[1].fields["cr"] == "10" and asst_ev[1].fields["res"] == "NN"
    assert asst_ev[2].fields["rx"] == "----------------,----------------"

    summary = abisa_log.summarize(tx_ev + asst_ev)
    assert sorted(summary.versions) == [2], summary.versions
    part = summary.versions[2]
    assert part.tx_payloads == 3 and part.tx_nowr == {"skippay": 1}, part
    assert part.tx_faults_applied == {
        "malformed": 1, "slip_early": 1, "slip_pair": 1, "version": 1,
    }, part.tx_faults_applied
    assert (part.tx_slips_mon, part.tx_slips_inj) == (1, 1), part
    assert part.rx_payloads == 2 and part.rx_hash_counts == {"noframes": 2, "ok": 2}, part
    assert part.rx_alerts == {"malformed": 1, "missing_frames": 1}, part.rx_alerts
    assert part.rx_infos["credit"] == 3, part.rx_infos
    # Deauthentications for the credit apart from those for alerts and tamper verdicts.
    assert part.rx_gate_deauths == 2 and part.rx_gate_reauths == 1, part
    assert part.rx_gate_deauths_by_why == {"alert": 1, "credit": 1}, part
    # Lowest credit on any line (`cr=`, `kind=credit v=`), times at 0, and the A STAT figures.
    assert part.credit_dict() == {
        "lowest": 0, "reached_0": 1, "deauths": 1, "stat_crmin": 0, "stat_crout": 1,
    }, part.credit_dict()
    assert summary.rx_first_ok_ms == [669], summary.rx_first_ok_ms

    # The totals are what the version 2 part holds, and the JSON has both.
    as_json = summary.to_dict()
    assert list(as_json["versions"]) == ["2"], as_json["versions"]
    assert as_json["versions"]["2"]["tx"] == as_json["tx"], as_json
    v2_asst = as_json["versions"]["2"]["assistant"]
    assert v2_asst["credit"]["reached_0"] == 1 and v2_asst["credit"]["lowest"] == 0, v2_asst
    assert v2_asst["gate_deauths_by_why"] == {"alert": 1, "credit": 1}, v2_asst
    assert {k: v2_asst[k] for k in as_json["assistant"]} == as_json["assistant"], as_json
    text = abisa_log.format_human(summary)
    assert "Payload versions: 2\n" in text, text
    assert (
        "Version 2 credit: lowest=0 reached_0=1 | deauths: credit=1 alert=1 tamper=0 | "
        "A STAT: crmin=0 crout=1"
    ) in text, text

    # Version 1 lines (no `v=`; the 3 credit fields of `A STAT` stay at 10, 10 and 0): the
    # summary is what it was, and the same figures stand once more under version 1.
    v1_ev = _events(abisa_log, [
        "1 T INF kind=start bid=c710c5 b=1 n=4 sdu=40 q=2 sp=100 hash=1 lag=1 v=1",
        _tx_pay(176, 4326, 100, 1),
        "15094 A SYNC pa=synced bid=c710c5",
        _asst_pay(15542, 4326, 100, 1),
        "16000 A GATE act=deauth bud=- why=alert n=1 en=1",
        "25000 A STAT ok=4 tam=0 cv=0 loss=0 slip=0 gap=0 nof=0 amb=0 unr=0 unp=0 alr=0 slips=0 "
        "gaps=0 pay=1 rep=0 first_ok_ms=448 cr=10 crmin=10 crout=0 qdrop=0/0",
    ])
    assert abisa_log.event_versions(v1_ev) == [1] * len(v1_ev)
    v1_sum = abisa_log.summarize(v1_ev)
    v1_json = v1_sum.to_dict()
    assert list(v1_json["versions"]) == ["1"], v1_json["versions"]
    assert v1_json["versions"]["1"]["tx"] == v1_json["tx"], v1_json
    v1_asst = v1_json["versions"]["1"]["assistant"]
    assert "credit" not in v1_asst and v1_asst["gate_deauths_by_why"] == {"alert": 1}, v1_asst
    assert v1_json["assistant"]["hashes_ok"] == 4 and v1_json["tx"]["payloads"] == 1, v1_json
    v1_text = abisa_log.format_human(v1_sum)
    assert "version" not in v1_text.lower() and "credit" not in v1_text, v1_text


def _check_line_versions(abisa_log: types.ModuleType) -> None:
    """A line that tells no version takes the one its stream carries at that point."""
    # Lines before the first one that tells take its version; boot and earbud lines have none;
    # a `malformed` alert has no `v=`; the legacy `R` side is the assistant.
    early = _events(abisa_log, [
        "10 # KAT cmac=ok",
        "100 A SYNC pa=synced bid=c710c5",
        "150 R ALR kind=malformed c=0 w=0 n=7",
        _asst_pay(200, 7, 100, 2),
        "300 E BUD act=scan src=1",
    ])
    assert abisa_log.event_versions(early) == [0, 2, 2, 2, 0]
    # A log that never tells is version 1.
    silent = _events(abisa_log, ["100 A SYNC pa=synced bid=1", "200 A INF kind=hash_off v=0"])
    assert abisa_log.event_versions(silent) == [1, 1]
    # `v=` is a version on payload and alert lines only: on other INF lines it is the event's
    # value, and on a `version` fault it is the unsupported version that was sent.
    values = _events(abisa_log, [
        _asst_pay(100, 4326, 100, 1),
        "200 A INF kind=counter_jump v=2",
        "300 A ALR kind=altered c=4327 w=0 n=1",
        _tx_pay(100, 4326, 100, 1),
        "200 T FLT kind=version ev=apply c=4327 v=3 exp=cv:unsupported",
        "300 T NOWR c=4328 f=40-59 why=coalesced",
    ])
    assert abisa_log.event_versions(values) == [1] * 6
    # A replayed payload is an old one: it doesn't change what the stream carries now.
    replay = _events(abisa_log, [
        _tx_pay(1000, 9, 100, 2),
        "1100 T PAY c=4330 ts=90 lag=8000 f=- h=- bid=c710c5 flt=replay",
        "1100 T FLT kind=replay ev=apply c=4330 age=3 exp=alr:replay",
        "1300 T NOWR c=10 f=200-219 why=frozen",
    ])
    assert abisa_log.event_versions(replay) == [2, 1, 2, 2]
    # The credit is version 2's: its lines tell the version when nothing else has yet.
    credit = _events(abisa_log, [
        "100 A GATE act=add bud=0 src=- bis=1",
        "200 A INF kind=credit v=9",
        "300 A GATE act=deauth bud=- why=credit n=1 en=1",
    ])
    assert abisa_log.event_versions(credit) == [2, 2, 2]


def _check_counter_unwrap(abisa_log: types.ModuleType) -> None:
    """Counters unwrap by version: 16 bits in version 1, 8 bits in version 2 (255 -> 0)."""

    def unwrap(pairs: list[tuple[int, int]]) -> list[int]:
        unwrapper = abisa_log.CounterUnwrapper()
        return [unwrapper.feed(version, counter) for version, counter in pairs]

    assert abisa_log.counter_modulus(1) == 65536 and abisa_log.counter_modulus(2) == 256
    # Version 2 wraps 255 -> 0; a payload logged late (255 after 1) stays next to its place.
    assert unwrap([(2, c) for c in (254, 255, 0, 1, 255, 2)]) == [254, 255, 256, 257, 255, 258]
    assert unwrap([(2, c % 256) for c in range(250, 850)]) == list(range(250, 850))
    # Version 1 gives what unwrap_u16() gives, also at a step of half the range.
    rng = random.Random(2026)
    walk = [65534, 65535, 0, 1, 0, 65535, 300, 40000, 7]
    for _ in range(2000):
        walk.append((walk[-1] + rng.choice((-3, -1, 1, 1, 1, 2, 30000, 32768))) % 65536)
    assert unwrap([(1, c) for c in walk]) == abisa_log.unwrap_u16(walk)
    # A switch of version: the counter carries on, and version 2 sends its low 8 bits.
    switch = [(1, 4328), (1, 4329), (2, 234), (2, 235), (2, 255), (2, 0), (1, 4356), (1, 4357)]
    assert unwrap(switch) == [4328, 4329, 4330, 4331, 4351, 4352, 4356, 4357]
    # A log that starts in version 2 knows the low 8 bits only: version 1 then goes after it.
    assert unwrap([(2, 250), (2, 5), (1, 100), (1, 101)]) == [250, 261, 65636, 65637]


def _fault_logs(version: int) -> tuple[list[str], list[str]]:
    """Broadcaster and assistant lines of 1 short run in a payload version.

    60 payloads from counter 250 on (so version 2 wraps 255 -> 0), all received and verified,
    with the assistant's clock 13 s ahead. There is an injected early slip, an injected pair of
    late slips, and a slip of the controller that the monitor saw. Each `T FLT` line has the
    `exp=` token of its version: an early slip raises an alert in version 2 and is benign in
    version 1; a late slip verifies in version 2 and can't be verified in version 1.
    """
    v2 = version == 2
    tx = [
        f"1 T INF kind=start bid=c710c5 b=1 n={2 if v2 else 4} sdu=40 q=2 sp=100 hash=1 lag=1 "
        f"v={version}",
    ]
    asst = ["13900 A SYNC pa=synced bid=c710c5"]
    for idx in range(60):
        counter = (250 + idx) % 256 if v2 else 250 + idx
        tx.append(_tx_pay(1000 + 200 * idx, counter, 100 + idx // 5, version))
        asst.append(_asst_pay(14050 + 200 * idx, counter, 100 + idx // 5, version))
    early = "alr:missing_frames" if v2 else "cv:slip"
    late = "ok" if v2 else "cv:slip"
    tx += [
        "1500 T FLT kind=slip_early ev=arm n=1",
        "1510 T SLIP kind=early n=1 f=5041 src=inj",
        f"1510 T FLT kind=slip_early ev=apply f=5041 n=1 c=252 exp={early}",
        "5000 T FLT kind=slip_pair ev=arm n=1 ms=300 slip=late",
        "5010 T SLIP kind=late n=1 f=5400 src=inj",
        f"5010 T FLT kind=slip_pair ev=apply f=5400 n=1 exp={late}",
        "5310 T SLIP kind=late n=1 f=5430 src=inj",
        f"5310 T FLT kind=slip_pair ev=apply f=5430 n=1 exp={late}",
        "9000 T SLIP kind=early n=1 f=5800 src=mon",
    ]
    tail = " v=2" if v2 else ""
    asst += [
        f"14900 A ALR kind=missing_frames c=252 w=1 n=1{tail}",
        f"22300 A ALR kind=altered c=34 w=1 n=1{tail}",
        f"22500 A ALR kind=missing_frames c=35 w=0 n=1{tail}",
    ]
    return _by_time(tx), _by_time(asst)


def _check_v2_faults(abisa_log: types.ModuleType, compare: types.ModuleType) -> None:
    """compare.py scores the same events by each version's own expectations."""
    tx2, asst2 = _fault_logs(2)
    rep2 = compare.analyze_pair(_events(abisa_log, tx2), _events(abisa_log, asst2))
    assert rep2["clock_offset_ms"] == 13000, rep2
    # All 60 payloads match across the 255 -> 0 wrap, 2 hashes each.
    assert rep2["tx_payloads"] == 60 and rep2["asst_payloads"] == 60, rep2
    assert rep2["a2_ok_hashes"] == 120 and rep2["a2_broadcast_hashes"] == 120, rep2
    assert rep2["a2_verified_pct"] == 100.0, rep2
    # Version 2: the early slip and the controller's slip must raise an alert, and did; the late
    # slips verify. Nothing is a false alert.
    assert rep2["a1_false_alerts"] == 0 and rep2["false_alert_details"] == [], rep2
    assert (rep2["a4_tamper_faults"], rep2["a4_missed"], rep2["a4_wrong_class"]) == (2, 0, 0), rep2
    assert rep2["a9_max_latency_ms"] == 390 and rep2["a9_late_alerts"] == 0, rep2
    assert rep2["a7_tx_monitor_slips"] == 1, rep2
    assert list(rep2["versions"]) == ["2"], rep2["versions"]
    part2 = rep2["versions"]["2"]
    assert part2["a4_monitor_slip_faults"] == 1 and part2["a4_tamper_faults"] == 2, part2
    assert part2["credit"]["lowest"] == 10 and part2["credit"]["reached_0"] == 0, part2
    for key in ("tx_payloads", "asst_payloads", "a1_false_alerts", "a2_ok_hashes",
                "a2_broadcast_hashes", "a2_verified_pct", "a4_missed", "a9_max_latency_ms"):
        assert part2[key] == rep2[key], (key, part2[key], rep2[key])
    lines2 = compare.format_versions(rep2)
    assert lines2[0] == "Payload versions: 2" and len(lines2) == 2, lines2
    assert lines2[1] == (
        "Version 2 credit: lowest=10 reached_0=0 | deauths: credit=0 alert=0 tamper=0 | "
        "A4 counts 1 monitored early slips"
    ), lines2

    # An alert while late slips are under way is a false one (they verify in version 2); its
    # detail tells the version, as its counter has 8 bits.
    extra = _by_time(asst2 + ["18200 A ALR kind=altered c=14 w=0 n=1 v=2"])
    rep2x = compare.analyze_pair(_events(abisa_log, tx2), _events(abisa_log, extra))
    assert rep2x["a1_false_alerts"] == 1 and rep2x["a4_tamper_faults"] == 2, rep2x
    assert rep2x["false_alert_details"] == [
        {"ms": 18200, "kind": "altered", "c": 14, "v": 2},
    ], rep2x
    assert rep2x["versions"]["2"]["a1_false_alerts"] == 1, rep2x

    # With hashing off the controller's slip takes no hashed frame: the 2 alerts are false.
    unhashed = _by_time(tx2 + ["8900 T INF kind=hash_off c=33"])
    rep2u = compare.analyze_pair(_events(abisa_log, unhashed), _events(abisa_log, asst2))
    assert rep2u["a1_false_alerts"] == 2 and rep2u["a4_tamper_faults"] == 1, rep2u

    # Version 1, the same events: the slips are benign there, so all 3 alerts are false ones,
    # and the report of a version 1 run has no version lines.
    tx1, asst1 = _fault_logs(1)
    rep1 = compare.analyze_pair(_events(abisa_log, tx1), _events(abisa_log, asst1))
    assert rep1["a2_ok_hashes"] == 240 and rep1["a2_broadcast_hashes"] == 240, rep1
    assert rep1["a1_false_alerts"] == 3 and rep1["a4_tamper_faults"] == 0, rep1
    assert rep1["false_alert_details"][0] == {"ms": 14900, "kind": "missing_frames", "c": 252}
    assert list(rep1["versions"]) == ["1"] and "credit" not in rep1["versions"]["1"], rep1
    assert rep1["versions"]["1"]["a1_false_alerts"] == 3, rep1
    assert compare.format_versions(rep1) == [], rep1

    # A version 1 payload never stands for a version 2 one with the same counter and timestamp.
    cross = compare.analyze_pair(
        _events(abisa_log, [_tx_pay(1000, 5, 100, 1)]),
        _events(abisa_log, [_asst_pay(1500, 5, 100, 2)]),
    )
    same = compare.analyze_pair(
        _events(abisa_log, [_tx_pay(1000, 5, 100, 2)]),
        _events(abisa_log, [_asst_pay(1500, 5, 100, 2)]),
    )
    assert cross["clock_offset_ms"] == 0 and same["clock_offset_ms"] == 450, (cross, same)
    assert sorted(cross["versions"]) == ["1", "2"], cross
    assert cross["versions"]["1"]["tx_payloads"] == 1, cross
    assert cross["versions"]["2"]["tx_payloads"] == 0, cross

    # More than 4 hashes in version 2: `T PAYH` has the rest, and an unwritten payload counts
    # as many.
    wide_tx = [
        f"1000 T PAY c=7 ts=100 lag=8000 f=140 h={_hashes(2, 7, 4)} bid=c710c5 v=2",
        f"1000 T PAYH c=7 i=4 h={_hashes(2, 8, 2)}",
        "1200 T NOWR c=8 f=160-179 why=coalesced",
    ]
    wide_asst = [_asst_pay(1050, 7, 100, 2, res="OOOOOO")]
    wide = compare.analyze_pair(_events(abisa_log, wide_tx), _events(abisa_log, wide_asst))
    assert wide["a2_ok_hashes"] == 6 and wide["a2_broadcast_hashes"] == 12, wide


def _check_exp_tokens(abisa_log: types.ModuleType, compare: types.ModuleType) -> None:
    """The `exp=` token of a `T FLT` line decides which alert, if any, the fault must raise."""

    def score(fault_lines: list[str], alert: str) -> tuple[int, int, int]:
        """Scored faults, wrong-class faults and false alerts for 1 fault and 1 alert."""
        tx = [_tx_pay(1000, 10, 100, 1)] + fault_lines + ["9000 T STAT frames=900"]
        asst = [_asst_pay(1050, 10, 100, 1), f"1400 A ALR kind={alert} c=11 w=0 n=1"]
        rep = compare.analyze_pair(_events(abisa_log, tx), _events(abisa_log, asst))
        return rep["a4_tamper_faults"], rep["a4_wrong_class"], rep["a1_false_alerts"]

    arm = "1200 T FLT kind=skip ev=arm n=3"
    # `alr:<kind>`: that alert is right. Without a token (older logs), the fault's usual alert.
    hit = "1300 T FLT kind=skip ev=apply c=11 f=221-223 n=3"
    assert score([arm, hit + " exp=alr:missing_frames"], "missing_frames") == (1, 0, 0)
    assert score([arm, hit], "missing_frames") == (1, 0, 0)
    assert score([arm, hit + " exp=alr:missing_frames"], "replay") == (1, 1, 0)
    # `ok` (verifies) and `cv:<reason>` (can't verify) expect no alert, whatever the fault
    # usually raises: the alert is a false one.
    assert score([arm, hit + " exp=ok"], "missing_frames") == (0, 0, 1)
    assert score([arm, hit + " exp=cv:slip"], "missing_frames") == (0, 0, 1)
    assert score(["1300 T FLT kind=suspend ev=apply f=221 ms=1000 drop=0 c=11 exp=cv:gap"],
                 "altered") == (0, 0, 1)
    # A token can name more than 1 alert, and a fault the tools don't know still counts.
    assert score(["1300 T FLT kind=later ev=apply c=11 exp=alr:replay|alr:frozen_pa"],
                 "frozen_pa") == (1, 0, 0)
    # `alter45` may also show as `unplaceable`, though its token names `altered`.
    alter45 = [
        "1200 T FLT kind=alter45 ev=arm ms=1000",
        "1300 T FLT kind=alter45 ev=apply c=11 f=221 np=4 exp=alr:altered",
        "2300 T FLT kind=alter45 ev=end c=11-15 f=221-319 exp=alr:altered",
    ]
    assert score(alter45, "unplaceable") == (1, 0, 0)
    assert score(alter45, "altered") == (1, 0, 0)


def _check_version_switch(abisa_log: types.ModuleType, compare: types.ModuleType) -> None:
    """A stream that switches version while it runs: version 1, version 2, version 1 again.

    The counter carries on over each switch (4326.. in version 1, then 234..255, 0..3 in
    version 2 for 4330..4355, then 4356..). The payload that the first switch dropped and the
    last version 2 payload, written after the second switch, are of the version being left.
    """
    v2_counters = list(range(234, 256)) + [0, 1, 2, 3]
    tx = ["1000 T INF kind=start bid=c710c5 b=1 n=4 sdu=40 q=2 sp=100 hash=1 lag=1 v=1"]
    tx += [_tx_pay(1200 + 200 * idx, 4326 + idx, 100, 1) for idx in range(3)]
    tx += [
        "1700 T INF kind=proto v=2 n=2 c=234",
        "1705 T NOWR c=4329 f=86580-86599 why=proto",
    ]
    tx += [
        _tx_pay(2000 + 200 * idx, counter, 101 + idx // 5, 2)
        for idx, counter in enumerate(v2_counters)
    ]
    tx += ["6900 T INF kind=proto v=1 n=4 c=4356"]
    tx += [_tx_pay(7200 + 200 * idx, 4356 + idx, 107, 1) for idx in range(3)]
    tx = _by_time(tx)

    # The assistant, 13 s ahead: it misses 10 version 2 payloads (the credit runs out) and
    # needs 1 payload to verify again after each switch.
    asst = [_asst_pay(14250 + 200 * idx, 4326 + idx, 100, 1) for idx in range(3)]
    asst += ["15040 A INF kind=version v=2"]
    for idx, counter in enumerate(v2_counters):
        if not 10 <= idx < 20:
            res = "NN" if idx == 0 else "OO"
            credit = min(10, 2 * (idx - 20)) if idx >= 20 else 10
            asst.append(_asst_pay(15050 + 200 * idx, counter, 101 + idx // 5, 2, res, credit))
    asst += [f"{17100 + 100 * step} A INF kind=credit v={9 - step}" for step in range(10)]
    asst += [
        "17500 A ALR kind=malformed c=0 w=0 n=7",
        "18000 A GATE act=deauth bud=- why=credit n=1 en=1",
        "18000 A GATE act=deauth bud=0 src=1 bis=0",
        "19060 A INF kind=credit v=1",
        "19460 A GATE act=reauth bud=- why=verified n=1 en=1",
        "20240 A INF kind=version v=1",
        _asst_pay(20250, 4356, 107, 1, "NNNN"),
        _asst_pay(20450, 4357, 107, 1),
        _asst_pay(20650, 4358, 107, 1),
    ]
    asst = _by_time(asst)
    tx_ev = _events(abisa_log, tx)
    asst_ev = _events(abisa_log, asst)

    # Line by line: the switch line is of the new version, the dropped payload of the old one.
    assert abisa_log.event_versions(tx_ev) == [1] * 4 + [2, 1] + [2] * 25 + [1, 2] + [1] * 3
    asst_versions = abisa_log.event_versions(asst_ev)
    assert asst_versions[:4] == [1, 1, 1, 2] and asst_versions[-4:] == [1, 1, 1, 1]
    assert set(asst_versions[3:-4]) == {2}, asst_versions

    summary = abisa_log.summarize(tx_ev + asst_ev)
    assert sorted(summary.versions) == [1, 2], summary.versions
    part1, part2 = summary.versions[1], summary.versions[2]
    assert (part1.tx_payloads, part2.tx_payloads, summary.tx_payloads) == (6, 26, 32), summary
    assert part1.tx_nowr == {"proto": 1} and part2.tx_nowr == {}, summary
    assert (part1.rx_payloads, part2.rx_payloads) == (6, 16), summary
    assert part1.rx_hash_counts == {"ok": 20, "noframes": 4}, part1.rx_hash_counts
    assert part2.rx_hash_counts == {"noframes": 2, "ok": 30}, part2.rx_hash_counts
    assert part2.rx_alerts == {"malformed": 1} and part1.rx_alerts == {}, summary
    assert part2.rx_infos == {"version": 1, "credit": 11} and part1.rx_infos == {"version": 1}
    assert part2.credit_dict()["lowest"] == 0 and part2.credit_dict()["reached_0"] == 1, part2
    assert part2.rx_gate_deauths_by_why == {"credit": 1} and part1.rx_gate_deauths == 0, summary
    text = abisa_log.format_human(summary)
    for want in (
        "TX: payloads=32 ",
        "Payload versions: 1, 2\n",
        "Version 1 TX: payloads=6 ",
        "Version 1 Assistant: payloads=6 ok=20 tamper=0 cant=4 ",
        "Version 2 TX: payloads=26 ",
        "Version 2 Assistant: payloads=16 ok=30 tamper=0 cant=2 ",
        "Version 2 credit: lowest=0 reached_0=1 | deauths: credit=1 alert=0 tamper=0",
    ):
        assert want in text, (want, text)

    # compare.py: every payload from the first verified one on counts, in each version: 7 of
    # version 1 with 4 hashes (1 of them never written) and 26 of version 2 with 2 hashes.
    rep = compare.analyze_pair(tx_ev, asst_ev)
    assert rep["clock_offset_ms"] == 13000 and rep["tx_payloads"] == 33, rep
    assert (rep["a2_ok_hashes"], rep["a2_broadcast_hashes"]) == (50, 80), rep
    assert rep["a2_verified_pct"] == 62.5, rep
    assert rep["a1_false_alerts"] == 1, rep
    assert rep["false_alert_details"] == [{"ms": 17500, "kind": "malformed", "c": 0, "v": 2}], rep
    ver1, ver2 = rep["versions"]["1"], rep["versions"]["2"]
    assert (ver1["tx_payloads"], ver1["asst_payloads"]) == (7, 6), ver1
    assert (ver2["tx_payloads"], ver2["asst_payloads"]) == (26, 16), ver2
    assert (ver1["a2_ok_hashes"], ver1["a2_broadcast_hashes"]) == (20, 28), ver1
    assert (ver2["a2_ok_hashes"], ver2["a2_broadcast_hashes"]) == (30, 52), ver2
    assert (ver1["a2_verified_pct"], ver2["a2_verified_pct"]) == (71.43, 57.69), (ver1, ver2)
    assert (ver1["a1_false_alerts"], ver2["a1_false_alerts"]) == (0, 1), (ver1, ver2)
    assert ver2["credit"] == {
        "lowest": 0, "reached_0": 1, "deauths": 1, "stat_crmin": None, "stat_crout": None,
    }, ver2
    assert ver2["a6_deauths_by_why"] == {"credit": 1} and "credit" not in ver1, (ver1, ver2)
    lines = compare.format_versions(rep)
    assert lines[0] == "Payload versions: 1, 2", lines
    assert lines[1].startswith("Version 1: tx_pay=7 asst_pay=6 | A1 false_alerts=0 | "), lines
    assert "A2 verified=57.69% (30/52)" in lines[2], lines
    assert lines[3].startswith("Version 2 credit: lowest=0 reached_0=1 | "), lines

    # An assistant that joins at counter 254: the payloads from there on count, across the
    # 255 -> 0 wrap and the switch back to version 1 (6 of version 2 and 3 of version 1).
    joined = [ev for ev in asst_ev if ev.ms >= 19050]
    late = compare.analyze_pair(tx_ev, joined)
    assert (late["a2_ok_hashes"], late["a2_broadcast_hashes"]) == (20, 24), late
    assert late["versions"]["2"]["a2_broadcast_hashes"] == 12, late
    assert late["versions"]["1"]["a2_broadcast_hashes"] == 12, late


# What a clean 1-minute simulator run must reach in each payload version: verified hashes, and
# the share of the broadcast hashes that they are. A version 2 payload has half as many hashes
# (2 per BIS, each over 100ms, not 4 over 50ms each), and a lost frame costs it a 100ms window,
# so the same channel leaves a larger share unverified: the simulator asks 96% of version 2
# where it asks 98% of version 1.
SIM_CLEAN_MIN = {1: (800, 98.0), 2: (400, 96.0)}


def _sim(abisa_sim: pathlib.Path, log_dir: pathlib.Path, proto: int, scenario: str,
         *options: str, expect_rc: int | None = 0) -> str:
    """Run a simulator scenario in a payload version; returns the simulator's report."""
    proc = _run(
        [
            str(abisa_sim),
            "--scenario", scenario,
            "--proto", str(proto),
            "--seed", "1",
            "--log-dir", str(log_dir),
            *options,
        ],
        expect_rc,
    )
    return proc.stdout


def _sim_fields(report: str, prefix: str) -> dict[str, str]:
    """The key=value fields of the first line of the simulator's report that starts so."""
    for line in report.splitlines():
        if line.strip().startswith(prefix):
            return dict(re.findall(r"(\w+)=(\S+)", line))
    raise AssertionError(f"The simulator's report has no '{prefix}' line:\n{report}")


def _tool_json(tools_dir: pathlib.Path, tool: str, *args: str) -> dict[str, Any]:
    """Run a tool with --json; returns what it printed."""
    out = _run([sys.executable, str(tools_dir / tool), "--json", *args])
    result: dict[str, Any] = json.loads(out.stdout)
    return result


def _logs(log_dir: pathlib.Path) -> list[str]:
    """The 2 logs of a simulator run, as abisa_log.py takes them."""
    return [str(log_dir / "tx.log"), str(log_dir / "asst.log")]


def _pair(log_dir: pathlib.Path) -> list[str]:
    """The 2 logs of a simulator run, as compare.py takes them."""
    return ["--tx", str(log_dir / "tx.log"), "--asst", str(log_dir / "asst.log")]


def _check_counts_against_sim(
    report: str,
    log_dir: pathlib.Path,
    log_json: dict[str, Any],
    proto: int,
) -> None:
    """abisa_log.py counts what the simulator counted in its own report of the run."""
    tx = _sim_fields(report, "tx:")
    rx = _sim_fields(report, "rx:")
    gate = _sim_fields(report, "A6 gate:")
    asst = log_json["assistant"]
    # A PA write is a payload line or, while hashing is off, a placeholder.
    tx_text = (log_dir / "tx.log").read_text(encoding="utf-8")
    placeholders = tx_text.count(" T INF kind=placeholder ")
    assert log_json["tx"]["payloads"] + placeholders == int(tx["pa_writes"]), (tx, log_json["tx"])
    assert sum(log_json["tx"]["nowr"].values()) == int(tx["nowrite"]), (tx, log_json["tx"])
    assert asst["payloads"] == int(rx["payload_events"]), (rx, asst)
    assert sum(asst["alerts"].values()) == int(rx["alerts"]), (rx, asst)
    assert asst["gate_deauths"] == int(gate["deauths"]), (gate, asst)
    assert asst["gate_reauths"] == int(gate["reauths"]), (gate, asst)

    # The run has 1 payload version: that version's part of the summary is the whole summary.
    assert list(log_json["versions"]) == [str(proto)], log_json["versions"]
    part = log_json["versions"][str(proto)]
    assert part["tx"] == log_json["tx"], (part["tx"], log_json["tx"])
    assert {key: part["assistant"][key] for key in asst} == asst, (part["assistant"], asst)
    by_why = part["assistant"]["gate_deauths_by_why"]
    assert sum(by_why.values()) == asst["gate_deauths"], (by_why, asst)
    if proto == 1:
        assert "credit" not in part["assistant"], part["assistant"]
        return

    # Version 2: the coverage credit figures are the verifier's own. It counts them from the
    # join, so they are the log's when the assistant joined once.
    credit = part["assistant"]["credit"]
    want = _sim_fields(report, "credit:")
    assert by_why.get("credit", 0) == credit["deauths"], (by_why, credit)
    if rx["joins"] == "1":
        assert credit["lowest"] == int(want["lowest"]), (credit, want)
        assert credit["reached_0"] == int(want["ran_out"]), (credit, want)
        assert credit["deauths"] == int(want["deauths_by_credit"]), (credit, want)


def _check_report_version(report: dict[str, Any], proto: int) -> None:
    """compare.py on a run with 1 payload version: that version's part is the whole report."""
    assert list(report["versions"]) == [str(proto)], report["versions"]
    part = report["versions"][str(proto)]
    for key in (
        "tx_payloads", "asst_payloads", "a1_false_alerts", "a2_verified_pct", "a2_ok_hashes",
        "a2_broadcast_hashes", "a3_first_ok_ms", "a4_tamper_faults", "a4_missed",
        "a4_wrong_class", "a6_gate_deauths", "a6_gate_reauths", "a7_tx_monitor_slips",
        "a9_max_latency_ms", "a9_late_alerts",
    ):
        assert part[key] == report[key], (key, part[key], report[key])
    assert sum(part["a6_deauths_by_why"].values()) == report["a6_gate_deauths"], part
    assert ("credit" in part) == (proto == 2), part


def _check_matched_hashes(tools_dir: pathlib.Path, log_dir: pathlib.Path, proto: int) -> None:
    """Payloads matched by version, counter and timestamp carry the same hashes in both logs.

    The broadcaster logs the hashes it signed (`T PAY h=`) and the assistant those it got in
    the PA (`A PAYH pa=`): 8 hex digits each in version 1 and 16 in version 2. The version 2
    counter wraps 255 -> 0 within the run, so the timestamp has to tell the payloads apart.
    """
    sys.path.insert(0, str(tools_dir))
    import abisa_log  # pylint: disable=import-outside-toplevel

    tx_ev = abisa_log.parse_file(log_dir / "tx.log")
    asst_ev = abisa_log.parse_file(log_dir / "asst.log")
    sent: dict[tuple[int, str, str], str] = {}
    for ev, version in zip(tx_ev, abisa_log.event_versions(tx_ev)):
        if ev.tag == "PAY" and ev.fields.get("h", "-") != "-" and "flt" not in ev.fields:
            key = (version, ev.fields["c"], ev.fields["ts"])
            assert key not in sent, key
            sent[key] = ev.fields["h"]
    matched = 0
    last: tuple[int, str, str] | None = None
    for ev, version in zip(asst_ev, abisa_log.event_versions(asst_ev)):
        assert version in (0, proto), ev.raw
        if ev.tag == "PAY":
            last = (version, ev.fields["c"], ev.fields["ts"])
        elif ev.tag == "PAYH" and last in sent:
            assert ev.fields["pa"] == sent[last], (last, ev.raw, sent[last])
            digits = {len(pa_hash) for pa_hash in ev.fields["pa"].split(",")}
            assert digits == {8 if proto == 1 else 16}, ev.raw
            matched += 1
    assert matched > 200, matched


def _check_sim_version(
    tools_dir: pathlib.Path,
    abisa_sim: pathlib.Path,
    work: pathlib.Path,
    proto: int,
) -> None:
    """The clean, faults and controller-slip runs of 1 payload version, through both tools."""
    ok_min, a2_min = SIM_CLEAN_MIN[proto]
    work.mkdir()
    clean_dir = work / "clean"
    report = _sim(abisa_sim, clean_dir, proto, "clean", "--minutes", "1")

    log_json = _tool_json(tools_dir, "abisa_log.py", *_logs(clean_dir))
    assert log_json["tx"]["payloads"] > 200, log_json["tx"]
    assert log_json["assistant"]["hashes_ok"] > ok_min, log_json["assistant"]
    assert len(log_json["assistant"]["first_ok_ms"]) == 1, log_json["assistant"]
    _check_counts_against_sim(report, clean_dir, log_json, proto)
    _check_matched_hashes(tools_dir, clean_dir, proto)

    # Version 1: the summary as it was. Version 2: it also names the version and the credit.
    log_human = _run([sys.executable, str(tools_dir / "abisa_log.py"), *_logs(clean_dir)]).stdout
    assert "TX: payloads=" in log_human and "Assistant: payloads=" in log_human, log_human
    assert ("Payload versions: 2\n" in log_human) == (proto == 2), log_human
    assert ("Version 2 credit: lowest=" in log_human) == (proto == 2), log_human
    assert len(log_human.splitlines()) == (4 if proto == 1 else 6), log_human

    peer_log = work / "peer.log"
    peer_log.write_text("100 I peer hash_ok cnt=4\n200 W peer tamper alert\n", encoding="utf-8")

    clean_rep = _tool_json(
        tools_dir, "compare.py", *_pair(clean_dir), "--peer", str(peer_log), "--strict"
    )
    assert clean_rep["a1_false_alerts"] == 0, clean_rep
    assert clean_rep["a2_verified_pct"] >= a2_min, clean_rep
    assert clean_rep["a2_ok_hashes"] == log_json["assistant"]["hashes_ok"], clean_rep
    assert clean_rep["peer"]["ok_matches"] == 1
    assert clean_rep["peer"]["alert_matches"] == 1
    _check_report_version(clean_rep, proto)
    cmp_human = _run([sys.executable, str(tools_dir / "compare.py"), *_pair(clean_dir)]).stdout
    assert cmp_human.startswith("Alignment: offset(asst-tx)="), cmp_human
    assert ("Payload versions: 2\n" in cmp_human) == (proto == 2), cmp_human
    assert len(cmp_human.splitlines()) == (3 if proto == 1 else 5), cmp_human

    # Verify --strict catches a false assistant alert (also tests legacy --rx alias).
    false_alert = "99999 A ALR kind=altered c=4400 w=0 n=1\n"
    if proto == 2:
        false_alert = "99999 A ALR kind=altered c=40 w=0 n=1 v=2\n"
    bad_asst = work / "bad_asst.log"
    bad_asst.write_text(
        (clean_dir / "asst.log").read_text(encoding="utf-8") + false_alert,
        encoding="utf-8",
    )
    _run(
        [
            sys.executable,
            str(tools_dir / "compare.py"),
            "--tx", str(clean_dir / "tx.log"),
            "--rx", str(bad_asst),
            "--strict",
        ],
        expect_rc=1,
    )

    faults_dir = work / "faults"
    report = _sim(abisa_sim, faults_dir, proto, "faults", "--minutes", "2")
    log_json = _tool_json(tools_dir, "abisa_log.py", *_logs(faults_dir))
    _check_counts_against_sim(report, faults_dir, log_json, proto)
    faults_rep = _tool_json(tools_dir, "compare.py", *_pair(faults_dir), "--strict")
    assert faults_rep["a1_false_alerts"] == 0, faults_rep
    assert faults_rep["a4_tamper_faults"] >= 20, faults_rep
    assert faults_rep["a4_missed"] == 0, faults_rep
    assert faults_rep["a4_wrong_class"] == 0, faults_rep
    assert faults_rep["a9_late_alerts"] == 0, faults_rep
    _check_report_version(faults_rep, proto)

    # Slips of the controller that the broadcaster's monitor saw (frames hashed but never
    # sent): benign in version 1; audio taken out in version 2, where each must raise an alert
    # and none of those alerts is a false one. The simulator may fail its own thresholds here.
    drop_dir = work / "drop"
    _sim(abisa_sim, drop_dir, proto, "clean", "--minutes", "1", "--drop-hz", "0.2",
         expect_rc=None)
    drop_rep = _tool_json(tools_dir, "compare.py", *_pair(drop_dir))
    assert drop_rep["a7_tx_monitor_slips"] >= 1, drop_rep
    assert drop_rep["a1_false_alerts"] == 0, drop_rep
    if proto == 1:
        assert drop_rep["a4_tamper_faults"] == 0, drop_rep
    else:
        slips = drop_rep["versions"]["2"]["a4_monitor_slip_faults"]
        assert drop_rep["a4_tamper_faults"] == slips >= 1, drop_rep
        assert drop_rep["a4_missed"] < slips and drop_rep["a4_wrong_class"] == 0, drop_rep


def _check_sim_credit(tools_dir: pathlib.Path, abisa_sim: pathlib.Path, work: pathlib.Path) -> None:
    """The simulator's coverage credit scenario (version 2 only): the credit runs out."""
    report = _sim(abisa_sim, work, 2, "credit", "--minutes", "1.2")
    log_json = _tool_json(tools_dir, "abisa_log.py", *_logs(work))
    _check_counts_against_sim(report, work, log_json, 2)
    credit = log_json["versions"]["2"]["assistant"]["credit"]
    assert credit["lowest"] == 0 and credit["reached_0"] >= 1 and credit["deauths"] >= 1, credit
    assert credit["deauths"] <= credit["reached_0"], credit

    # Blackouts and pauses raise no alert: no fault to detect and no false alert.
    rep = _tool_json(tools_dir, "compare.py", *_pair(work), "--strict")
    assert rep["a1_false_alerts"] == 0 and rep["a4_missed"] == 0, rep
    _check_report_version(rep, 2)
    assert rep["versions"]["2"]["credit"] == credit, (rep["versions"]["2"], credit)
    assert rep["versions"]["2"]["a6_deauths_by_why"]["credit"] == credit["deauths"], rep
    human = _run([sys.executable, str(tools_dir / "compare.py"), *_pair(work)]).stdout
    want = (
        f"Version 2 credit: lowest=0 reached_0={credit['reached_0']} | "
        f"deauths: credit={credit['deauths']} "
    )
    assert want in human, human


def test_sim_integration(
    tools_dir: pathlib.Path,
    abisa_sim: pathlib.Path,
    tmp: pathlib.Path,
) -> None:
    """Run abisa_sim scenarios in payload versions 1 and 2; verify abisa_log.py and compare.py."""
    for proto in (1, 2):
        _check_sim_version(tools_dir, abisa_sim, tmp / f"sim_v{proto}", proto)
    _check_sim_credit(tools_dir, abisa_sim, tmp / "sim_credit")


def _serve_pty(mfd: int, stop_ev: threading.Event, answer: Callable[[str], list[str]]) -> None:
    """Stand for a DK's shell on a PTY: answer each line it gets with the lines answer() gives."""
    buf = b""
    while not stop_ev.is_set():
        ready, _, _ = select.select([mfd], [], [], 0.05)
        if not ready:
            continue
        try:
            chunk = os.read(mfd, 1024)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            for reply in answer(line.decode("utf-8", errors="replace").strip()):
                os.write(mfd, (reply + "\n").encode("utf-8"))


def _ota_run_fake(
    tools_dir: pathlib.Path,
    out_dir: pathlib.Path,
    answers: tuple[Callable[[str], list[str]], Callable[[str], list[str]]],
    options: list[str],
    expect_rc: int = 0,
) -> dict[str, Any]:
    """Run ota_run.py on 2 PTYs that stand for the broadcaster and the assistant DK.

    answers: what the broadcaster and the assistant reply to a shell line. Returns the run's
    session.json.
    """
    tx_m, tx_s = pty.openpty()
    rx_m, rx_s = pty.openpty()
    stop_ev = threading.Event()
    threads = [
        threading.Thread(target=_serve_pty, args=(mfd, stop_ev, answer), daemon=True)
        for mfd, answer in zip((tx_m, rx_m), answers)
    ]
    for thread in threads:
        thread.start()
    try:
        _run(
            [
                sys.executable,
                str(tools_dir / "ota_run.py"),
                "--tx-pty", os.ttyname(tx_s),
                "--asst-pty", os.ttyname(rx_s),
                "--out-dir", str(out_dir),
                *options,
            ],
            expect_rc,
        )
    finally:
        stop_ev.set()
        for thread in threads:
            thread.join(timeout=1.0)
        for fd in (tx_m, tx_s, rx_m, rx_s):
            try:
                os.close(fd)
            except OSError:
                pass
    session: dict[str, Any] = json.loads((out_dir / "session.json").read_text(encoding="utf-8"))
    return session


def _check_ota_proto(tools_dir: pathlib.Path, tmp: pathlib.Path) -> None:
    """ota_run.py --proto: the version is selected, checked and told, with the credit figures."""
    sys.path.insert(0, str(tools_dir))
    import ota_run  # pylint: disable=import-outside-toplevel

    # The preset suites: as they were without --proto and for version 1. For version 2 the
    # early slip, which raises an alert there, moves from the benign suite to the faults.
    for name, steps in ota_run.PRESET_SUITES.items():
        assert ota_run.suite_steps(name, None) == steps and ota_run.suite_steps(name, 1) == steps
    benign = [cmd for _, _, cmd in ota_run.suite_steps("bringup_benign", None)]
    benign2 = [cmd for _, _, cmd in ota_run.suite_steps("bringup_benign", 2)]
    faults = [cmd for _, _, cmd in ota_run.suite_steps("bringup_faults", None)]
    faults2 = [cmd for _, _, cmd in ota_run.suite_steps("bringup_faults", 2)]
    slip = "abisa fault slip early 2"
    # The broadcaster refuses versions 1 and 2 as the unsupported version of this fault.
    assert "abisa fault version 3 3" in benign and "abisa fault version 2 3" not in benign
    assert slip in benign and benign2 == [cmd for cmd in benign if cmd != slip], benign2
    assert faults2[:-2] == faults[:-2] + ["abisa fault malformed rsv", slip], faults2
    assert faults2[-2:] == faults[-2:] == ["abisa status", "abisa status"], faults2
    assert ota_run.suite_steps("status", 2) == ota_run.PRESET_SUITES["status"]

    # proto_shown(): the reply to the command tells the version; without one, the payload
    # lines after the command do. Lines before the command, a replayed payload and what
    # follows a second command don't count.
    marker = "# HOST 1000 tx CMD abisa proto 2\n"
    reply = "payload version 2 (salted SHA-256, 2 x 100ms windows per BIS, 200ms payloads)\n"
    cases = {
        "reply": ("payload version 1 (old)\n" + marker + reply, 2),
        "payload_v2": (marker + _tx_pay(800, 10, 100, 2) + "\n", 2),
        "payload_v1": (_tx_pay(600, 9, 100, 2) + "\n" + marker + _tx_pay(800, 10, 100, 1) + "\n", 1),
        "replay": (
            marker + _tx_pay(800, 10, 100, 1) + "\n"
            + "900 T PAY c=5 ts=90 lag=8000 f=- h=- bid=c710c5 flt=replay v=2\n",
            1,
        ),
        "second": (
            marker + _tx_pay(800, 10, 100, 2) + "\n"
            + "# HOST 2000 tx CMD abisa proto 1\n" + _tx_pay(2200, 11, 100, 1) + "\n",
            2,
        ),
        "nothing": (marker + "abisa: wrong parameter count\n", None),
        "no_command": (reply + _tx_pay(800, 10, 100, 2) + "\n", None),
    }
    for name, (text, want) in cases.items():
        path = tmp / f"proto_{name}.log"
        path.write_text(text, encoding="utf-8")
        assert ota_run.proto_shown(path) == want, (name, ota_run.proto_shown(path), want)

    def tx_new(line: str) -> list[str]:
        """A broadcaster that takes `abisa proto` and writes payloads of that version."""
        if not line.startswith("abisa proto "):
            return []
        version = int(line.split()[-1])
        return [
            reply.strip(),
            f"700 T INF kind=proto v={version} n=2 c=10",
            _tx_pay(800, 10, 100, version),
            _tx_pay(1000, 11, 100, version),
        ]

    def asst_new(line: str) -> list[str]:
        """An assistant on a version 2 stream whose coverage credit ran out once."""
        if "abisa status" not in line:
            return []
        return [
            _asst_pay(13850, 10, 100, 2, credit=1),
            "13900 A INF kind=credit v=0",
            "13900 A GATE act=deauth bud=- why=credit n=1 en=1",
            _asst_pay(14050, 11, 100, 2, credit=0),
            "20000 A STAT ok=4 tam=0 cv=0 loss=0 slip=0 gap=0 nof=0 amb=0 unr=0 unp=0 alr=0 "
            "slips=0 gaps=0 pay=2 rep=0 first_ok_ms=450 cr=3 crmin=0 crout=1 qdrop=0/0",
        ]

    options = ["--proto-settle", "0.05", "--step", "0.05:asst:abisa status", "--duration", "0.6"]
    session = _ota_run_fake(
        tools_dir, tmp / "ota_proto2", (tx_new, asst_new), ["--proto", "2"] + options
    )
    assert session["proto"] == 2 and session["proto_confirmed"] is True, session
    assert session["payload_versions"] == {"tx": [2], "asst": [2]}, session
    assert session["credit"] == {
        "lowest": 0, "reached_0": 1, "deauths": 1, "stat_crmin": 0, "stat_crout": 1,
    }, session
    assert session["gate_deauths_by_why"] == {"credit": 1}, session
    tx_log = (tmp / "ota_proto2" / "tx.log").read_text(encoding="utf-8")
    assert " tx CMD abisa proto 2\n" in tx_log, tx_log

    def tx_old(line: str) -> list[str]:
        """A broadcaster build from before `abisa proto`: it stays in version 1."""
        return ["abisa: wrong parameter count", _tx_pay(800, 4326, 100, 1)] if line else []

    # Version 2 asked of a build that can't: the run fails, and the summary tells why.
    session = _ota_run_fake(
        tools_dir, tmp / "ota_proto_old", (tx_old, lambda line: []), ["--proto", "2"] + options,
        expect_rc=1,
    )
    assert session["proto"] == 2 and session["proto_confirmed"] is False, session
    assert session["payload_versions"] == {"tx": [1], "asst": []}, session
    assert "credit" not in session, session


def test_ota_runner(tools_dir: pathlib.Path, tmp: pathlib.Path) -> None:
    """Test ota_run.py --selftest, steps over PTYs, and the payload version selection."""
    _run([
        sys.executable,
        str(tools_dir / "ota_run.py"),
        "--selftest",
        "--out-dir", str(tmp / "ota_self"),
    ])

    tx_m, tx_s = pty.openpty()
    rx_m, rx_s = pty.openpty()
    peer_m, peer_s = pty.openpty()
    stop_ev = threading.Event()

    def stat_line(side: str) -> Callable[[str], list[str]]:
        return lambda line: [f"500 {side} STAT ok=4"] if "abisa" in line else []

    t1 = threading.Thread(target=_serve_pty, args=(tx_m, stop_ev, stat_line("T")), daemon=True)
    t2 = threading.Thread(target=_serve_pty, args=(rx_m, stop_ev, stat_line("A")), daemon=True)
    t1.start()
    t2.start()
    os.write(peer_m, b"100 I peer hash_ok\n")
    suite_dir = tmp / "ota_suite"
    try:
        _run([
            sys.executable,
            str(tools_dir / "ota_run.py"),
            "--tx-pty", os.ttyname(tx_s),
            "--asst-pty", os.ttyname(rx_s),
            "--peer-pty", os.ttyname(peer_s),
            "--step", "0.05:tx:abisa status",
            "--step", "0.05:asst:abisa status",
            "--duration", "0.15",
            "--out-dir", str(suite_dir),
        ])
    finally:
        stop_ev.set()
        t1.join(timeout=1.0)
        t2.join(timeout=1.0)
        for fd in (tx_m, tx_s, rx_m, rx_s, peer_m, peer_s):
            try:
                os.close(fd)
            except OSError:
                pass

    session = json.loads((suite_dir / "session.json").read_text(encoding="utf-8"))
    assert session["lines_captured"]["tx"] >= 1
    assert session["lines_captured"]["asst"] >= 1
    assert session["lines_captured"]["peer"] >= 1
    # Without --proto and without version 2 lines, the summary is what it was.
    assert sorted(session) == ["elapsed_s", "lines_captured", "suite"], session

    _check_ota_proto(tools_dir, tmp)


class _FakeRtt:
    """Stands in for the J-Link DLL: a shell that echoes each line it gets."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.pending = bytearray(b"boot line\r\n")
        self.written = bytearray()

    def rtt_read(self) -> bytes:
        """Return what the fake target has sent since the last call."""
        with self.lock:
            out = bytes(self.pending)
            self.pending.clear()
            return out

    def rtt_write(self, data: bytes) -> None:
        """Take host data; echo each complete line, as the shell does."""
        with self.lock:
            self.written += data
            while b"\n" in self.written:
                line, _, rest = bytes(self.written).partition(b"\n")
                self.written = bytearray(rest)
                self.pending += b"echo " + line.rstrip(b"\r") + b"\r\n"


def test_rtt_bridge(tools_dir: pathlib.Path, tmp: pathlib.Path) -> None:
    """Run rtt_bridge.serve() on a fake target: client lines reach it, its output reaches both."""
    sys.path.insert(0, str(tools_dir))
    import rtt_bridge  # pylint: disable=import-outside-toplevel

    fake = _FakeRtt()
    srv = rtt_bridge.listen(0)
    port = srv.getsockname()[1]
    log_path = tmp / "rtt.log"
    stop_ev = threading.Event()
    thread = threading.Thread(target=rtt_bridge.serve, args=(fake, srv, log_path, stop_ev),
                              daemon=True)
    thread.start()
    got = b""
    try:
        for cmd in (b"abisa status", b"abisa fault badsig"):
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                sock.settimeout(2)
                sock.sendall(cmd + b"\r\n")
                while b"echo " + cmd not in got:
                    chunk = sock.recv(1024)
                    if not chunk:
                        break
                    got += chunk
    finally:
        stop_ev.set()
        thread.join(timeout=2)
        srv.close()
    assert b"echo abisa status\r\n" in got, got
    assert b"echo abisa fault badsig\r\n" in got, got
    logged = log_path.read_bytes()
    assert logged.startswith(b"boot line\r\n"), logged
    assert b"echo abisa status" in logged and b"echo abisa fault badsig" in logged, logged


def test_rtt_bridge_client_reset(tools_dir: pathlib.Path, tmp: pathlib.Path) -> None:
    """A client that resets its connection doesn't stop the bridge; the next one is served."""
    sys.path.insert(0, str(tools_dir))
    import rtt_bridge  # pylint: disable=import-outside-toplevel

    fake = _FakeRtt()
    srv = rtt_bridge.listen(0)
    port = srv.getsockname()[1]
    stop_ev = threading.Event()
    thread = threading.Thread(target=rtt_bridge.serve,
                              args=(fake, srv, tmp / "reset.log", stop_ev), daemon=True)
    thread.start()
    got = b""
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=2)
        # Closing with a zero linger sends a reset, not a FIN.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.sendall(b"abisa status\r\n")
        time.sleep(0.2)
        sock.close()
        time.sleep(0.2)
        assert thread.is_alive(), "the bridge stopped on a client reset"
        with socket.create_connection(("127.0.0.1", port), timeout=2) as sock2:
            sock2.settimeout(2)
            sock2.sendall(b"abisa gate\r\n")
            while b"echo abisa gate" not in got:
                chunk = sock2.recv(1024)
                if not chunk:
                    break
                got += chunk
    finally:
        stop_ev.set()
        thread.join(timeout=2)
        srv.close()
    assert b"echo abisa gate\r\n" in got, got


class _FakeRttData(_FakeRtt):
    """A fake target that also sends binary data on RTT channel 1."""

    def __init__(self, data: bytes) -> None:
        super().__init__()
        self.data = bytearray(data)

    def rtt_read(self, size: int = 4096, channel: int = 0) -> bytes:  # pylint: disable=arguments-differ
        """Channel 0 as the base fake; channel 1 hands out the data in pieces."""
        if channel == 0:
            return super().rtt_read()
        with self.lock:
            out = bytes(self.data[:min(size, 1000)])
            del self.data[:len(out)]
            return out


def test_rtt_bridge_data(tools_dir: pathlib.Path, tmp: pathlib.Path) -> None:
    """With data_path, rtt_bridge.serve() appends RTT channel 1 to that file, byte for byte."""
    sys.path.insert(0, str(tools_dir))
    import rtt_bridge  # pylint: disable=import-outside-toplevel

    payload = bytes(range(256)) * 20
    fake = _FakeRttData(payload)
    srv = rtt_bridge.listen(0)
    stop_ev = threading.Event()
    data_path = tmp / "ch1.bin"
    thread = threading.Thread(target=rtt_bridge.serve,
                              args=(fake, srv, tmp / "rtt_data.log", stop_ev, data_path),
                              daemon=True)
    thread.start()
    try:
        for _ in range(200):
            if data_path.exists() and data_path.stat().st_size >= len(payload):
                break
            time.sleep(0.01)
    finally:
        stop_ev.set()
        thread.join(timeout=2)
        srv.close()
    assert data_path.read_bytes() == payload


def _ulaw_encode(s: int) -> int:
    """G.711 mu-law, as the receiver's abisa_pcm_ulaw_encode()."""
    sign = 0
    if s < 0:
        s, sign = -s, 0x80
    s = min(s, 32635) + 0x84
    exponent = 7
    mask = 0x4000
    while not s & mask and exponent > 0:
        exponent -= 1
        mask >>= 1
    return ~(sign | exponent << 4 | (s >> (exponent + 3)) & 0x0F) & 0xFF


def _capture(seq: int, ulaw: bool, start_ms: int) -> bytes:
    """One second at 16 kHz: a -12 dBFS 1 kHz tone, the left channel silent 300..600ms."""
    rate, frames = 16000, 16000
    lr = []
    for k in range(frames):
        v = int(8192 * math.sin(2 * math.pi * 1000 * k / rate))
        lr += [0 if 300 * 16 <= k < 600 * 16 else v, v]
    if ulaw:
        body = bytes(_ulaw_encode(v) for v in lr)
    else:
        body = struct.pack(f"<{len(lr)}h", *lr)
    head = struct.pack("<4sBBBBIIII", b"PGRB", 1, 1 if ulaw else 0, 2, 0, rate, frames,
                       start_ms, seq)
    return head + body + struct.pack("<4sI", b"PGRE", zlib.crc32(body))


def test_abisa_grab(tools_dir: pathlib.Path, tmp: pathlib.Path) -> None:
    """abisa_grab finds complete captures among noise, writes WAVs and finds the gated stretch."""
    sys.path.insert(0, str(tools_dir))
    import abisa_grab  # pylint: disable=import-outside-toplevel

    blob = (b"noise" + _capture(1, False, 5000) + _capture(2, True, 9000) +
            _capture(3, False, 12000)[:5000])
    caps = abisa_grab.parse(blob)
    assert [c["status"] for c in caps] == ["ok", "ok", "incomplete"], caps
    for cap, start in zip(caps[:2], (5000, 9000)):
        a = abisa_grab.analyze(cap)
        assert a["ms"] == 1000 and a["start_ms"] == start
        gated = a["left_only_silent"]
        assert len(gated) == 1, gated
        assert abs(gated[0]["from_ms"] - 300) <= 10 and abs(gated[0]["to_ms"] - 600) <= 10, gated
        assert gated[0]["uptime_from"] == start + gated[0]["from_ms"]
        assert not a["both_silent"]
        assert abs(a["right_dbfs_max"] - (-15.05)) < 0.5, a
        assert abs(a["lr_diff_db"]) < 0.5, a
        abisa_grab.write_wav(tmp / f"g{cap['seq']}.wav", cap)
        with wave.open(str(tmp / f"g{cap['seq']}.wav"), "rb") as w:
            assert w.getnchannels() == 2 and w.getframerate() == 16000
            assert w.getnframes() == 16000
    bad = bytearray(_capture(4, False, 0))
    bad[100] ^= 0xFF
    assert abisa_grab.parse(bytes(bad))[0]["status"] == "bad_crc"

    # Corrupt oversized PGRB header must not drop valid captures that follow it.
    huge_hdr = struct.pack("<4sBBBBIIII", b"PGRB", 1, 1, 1, 0, 16000, 0x0FFFFFFF, 0, 99)
    rec = abisa_grab.parse(huge_hdr + _mono_chunk(5, 1000, True))
    assert [c["status"] for c in rec] == ["incomplete", "ok"], rec
    assert rec[1]["seq"] == 5

    # Low sample rate (< 100 Hz) must not divide by zero in block_levels().
    assert abisa_grab.block_levels({"channels": 1, "rate": 50, "frames": 10, "samples": [0] * 10}) == [[]]

    # Extreme start_ms gap is capped at MAX_SILENCE_GAP_MS rather than exhausting memory.
    c1 = abisa_grab.parse(_mono_chunk(1, 1000, True))[0]
    c2 = abisa_grab.parse(_mono_chunk(2, 1000 + 500_000_000, True))[0]
    capped = abisa_grab.concat([c1, c2])
    assert capped is not None
    assert capped["frames"] == 16000 + (abisa_grab.MAX_SILENCE_GAP_MS * 16000 // 1000), capped["frames"]


def _mono_chunk(seq: int, start_ms: int, loud: bool, rate: int = 16000) -> bytes:
    """One 500ms mono mu-law frame of a stream (abisa stream on the earbud)."""
    frames = rate // 2
    # 0xFF: mu-law zero; 0x1F: a loud sample.
    body = bytes([0x1F if loud and (i // 8) % 2 else 0xFF for i in range(frames)])
    head = struct.pack("<4sBBBBIIII", b"PGRB", 1, 1, 1, 0, rate, frames, start_ms, seq)
    return head + body + struct.pack("<4sI", b"PGRE", zlib.crc32(body))


def test_abisa_grab_concat(tools_dir: pathlib.Path, tmp: pathlib.Path) -> None:
    """--concat joins a stream's frames, with silence for dropped frames and between streams."""
    sys.path.insert(0, str(tools_dir))
    import abisa_grab  # pylint: disable=import-outside-toplevel

    # Frames 7, 8, (9 dropped), 10, 11 (silent: gated), then a new stream 4 s later.
    blob = (_mono_chunk(7, 1000, True) + _mono_chunk(8, 1500, True) +
            _mono_chunk(10, 2500, True) + _mono_chunk(11, 3000, False) +
            _mono_chunk(12, 7500, True))
    caps = abisa_grab.parse(blob)
    assert [c["status"] for c in caps] == ["ok"] * 5, caps
    joined = abisa_grab.concat(caps)
    assert joined is not None
    assert joined["chunks"] == 5 and joined["dropped"] == 1 and joined["streams"] == 2, joined
    # 1000..3500ms on one timeline (5 x 500ms), then 4000ms of silence, then 500ms.
    assert joined["frames"] == 16000 * 7, joined["frames"]
    a = abisa_grab.analyze(joined)
    silent = [(s["from_ms"], s["to_ms"]) for s in a["both_silent"]]
    assert (1000, 1500) in silent and (2000, 6500) in silent, silent
    out = tmp / "stream.wav"
    assert abisa_grab.main([str(_write(tmp / "s.bin", blob)), "--concat", str(out)]) == 0
    with wave.open(str(out), "rb") as w:
        assert w.getnchannels() == 1 and w.getframerate() == 16000
        assert w.getnframes() == 16000 * 7


def _write(path: pathlib.Path, data: bytes) -> pathlib.Path:
    path.write_bytes(data)
    return path


def main() -> int:
    """Run all host tool tests."""
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--abisa-root", required=True, type=pathlib.Path)
    parser.add_argument("--abisa-sim", required=True, type=pathlib.Path)
    args = parser.parse_args()

    tools_dir = args.abisa_root / "tools"
    with tempfile.TemporaryDirectory(prefix="abisa_tools_test_") as tmp_str:
        tmp = pathlib.Path(tmp_str)
        test_unit_parsing(tools_dir)
        test_sim_integration(tools_dir, args.abisa_sim, tmp)
        test_ota_runner(tools_dir, tmp)
        test_rtt_bridge(tools_dir, tmp)
        test_rtt_bridge_client_reset(tools_dir, tmp)
        test_rtt_bridge_data(tools_dir, tmp)
        test_abisa_grab(tools_dir, tmp)
        test_abisa_grab_concat(tools_dir, tmp)
    print("PASS test_tools")
    return 0


if __name__ == "__main__":
    sys.exit(main())
