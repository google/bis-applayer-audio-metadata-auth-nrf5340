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

"""Over-the-air UART/PTY runner for ABISA DKs and bridged serial captures.

Captures broadcaster (TX), assistant (ASST), and optional black-box peer logs in
parallel while driving timed `abisa ...` shell commands for bring-up and OTA
test suites (see docs/bringup.md).

`--proto 1|2` selects the payload version on the broadcaster before the run (`abisa proto`).
The summary then tells that version and whether the broadcaster's log shows it. When the
captured logs hold version 2 lines, the summary also names the payload versions seen and
gives the assistant's coverage credit figures.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import pty
import re
import select
import sys
import termios
import threading
import time
from typing import Iterable, TextIO

import abisa_log


BAUD_MAP = {
    9600: termios.B9600,
    19200: termios.B19200,
    38400: termios.B38400,
    57600: termios.B57600,
    115200: termios.B115200,
}

PRESET_SUITES: dict[str, list[tuple[float, str, str]]] = {
    "status": [
        (0.2, "tx", "abisa status"),
        (0.2, "asst", "abisa status"),
        (1.0, "tx", ""),
    ],
    "bringup_faults": [
        (0.5, "tx", "abisa status"),
        (0.5, "asst", "abisa status"),
        (2.0, "tx", "abisa fault alter 1"),
        (3.0, "tx", "abisa fault alter45 1"),
        (3.0, "tx", "abisa fault extra 3"),
        (3.0, "tx", "abisa fault skip 5"),
        (3.0, "tx", "abisa fault skippay 1"),
        (3.0, "tx", "abisa fault freeze 3"),
        (4.5, "tx", "abisa fault replay"),
        (3.0, "tx", "abisa fault badsig"),
        (3.0, "tx", "abisa fault bcid"),
        (3.0, "tx", "abisa fault malformed len+1"),
        (3.0, "tx", "abisa fault malformed trunc"),
        (3.0, "tx", "abisa status"),
        (0.5, "asst", "abisa status"),
    ],
    "bringup_benign": [
        # A version no assistant takes: neither 1 nor 2 (the broadcaster refuses those).
        (0.5, "tx", "abisa fault version 3 3"),
        (4.0, "tx", "abisa fault suspend 1"),
        (3.0, "tx", "abisa fault slip late 2"),
        (3.0, "tx", "abisa fault slip early 2"),
        (3.0, "tx", "abisa fault slip pair late 300"),
        (3.0, "tx", "abisa hash off"),
        (2.0, "tx", "abisa hash on"),
        (3.0, "tx", "abisa lag off"),
        (3.0, "tx", "abisa lag on"),
        (2.0, "asst", "abisa status"),
    ],
}

# With --proto 2 the preset suites fit a version 2 stream. There an early slip is not benign:
# its frames were hashed but never sent, and the assistant reports them as missing frames. So
# it leaves bringup_benign and joins bringup_faults, with the fault that only version 2 has
# ("malformed rsv": the reserved octet 13 is not 0x00).
V2_EARLY_SLIP = "abisa fault slip early 2"
V2_MORE_FAULTS: list[tuple[float, str, str]] = [
    (3.0, "tx", "abisa fault malformed rsv"),
    (3.0, "tx", V2_EARLY_SLIP),
]

# --proto: seconds before `abisa proto` is sent (the captures start first).
PROTO_LEAD_S = 0.2

PROTO_REPLY_RE = re.compile(r"payload version (\d+)")


def suite_steps(name: str, proto: int | None) -> list[tuple[float, str, str]]:
    """Steps of a preset suite, as they fit the payload version selected with --proto."""
    steps = list(PRESET_SUITES[name])
    if proto != 2:
        return steps
    if name == "bringup_benign":
        steps = [step for step in steps if step[2] != V2_EARLY_SLIP]
    elif name == "bringup_faults":
        # Ahead of the 2 status commands that end the suite.
        steps[-2:-2] = V2_MORE_FAULTS
    return steps


def proto_shown(tx_log: pathlib.Path) -> int | None:
    """Payload version that the broadcaster's log shows after the first `abisa proto` command.

    The broadcaster's reply to the command tells it ("payload version <n> ..."). Without a
    reply (a build that has no such command, or a switch it refused), the last payload line
    after the command tells it: `v=2`, or version 1 without `v=`. None when the log has
    neither. A second `abisa proto` command ends the search.
    """
    reply: int | None = None
    payload: int | None = None
    sent = False
    with tx_log.open("r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            if raw.startswith("# HOST ") and " CMD abisa proto" in raw:
                if sent:
                    break
                sent = True
            elif sent:
                match = PROTO_REPLY_RE.search(raw)
                if match and reply is None:
                    reply = int(match.group(1))
                ev = abisa_log.parse_line(raw)
                if ev is not None and ev.side == "T" and ev.tag == "PAY":
                    if ev.fields.get("flt") != "replay":
                        stated = ev.fields.get("v", "")
                        payload = int(stated) if stated.isascii() and stated.isdigit() else 1
    return reply if reply is not None else payload


def log_figures(out_dir: pathlib.Path, names: Iterable[str], always: bool) -> dict[str, object]:
    """Payload versions and version 2 coverage credit figures of the captured logs.

    payload_versions: the versions of the payload lines in the broadcaster's and in the
    assistant's log. credit and gate_deauths_by_why (when the assistant's log has version 2
    lines): the lowest credit, the times it reached 0, and the deauthentications by cause,
    those for the credit apart from those for alerts and tamper verdicts.

    Empty when the logs hold no version 2 line, unless always is set: the summary of a
    version 1 run stays as it was.
    """
    seen: dict[str, list[int]] = {}
    figures: dict[str, object] = {"payload_versions": seen}
    for name in names:
        if name not in {"tx", "asst"}:
            continue
        summary = abisa_log.summarize(abisa_log.parse_file(out_dir / f"{name}.log"))
        seen[name] = [
            ver
            for ver, part in sorted(summary.versions.items())
            if (part.tx_payloads if name == "tx" else part.rx_payloads)
        ]
        part2 = summary.versions.get(2)
        if name == "asst" and part2 is not None and (part2.rx_payloads or part2.has_credit()):
            figures["credit"] = part2.credit_dict()
            figures["gate_deauths_by_why"] = part2.rx_gate_deauths_by_why
    if always or "credit" in figures or any(2 in vers for vers in seen.values()):
        return figures
    return {}


def configure_raw_tty(fd: int, baud: int) -> None:
    """Configure a serial port or PTY descriptor for 8N1 raw non-blocking I/O."""
    try:
        attrs = termios.tcgetattr(fd)
    except termios.error:
        return
    speed = BAUD_MAP.get(baud, termios.B115200)
    attrs[0] = 0  # iflag
    attrs[1] = 0  # oflag
    attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL  # cflag
    attrs[3] = 0  # lflag
    attrs[4] = speed
    attrs[5] = speed
    termios.tcsetattr(fd, termios.TCSANOW, attrs)


class PortCapture:
    """Background reader/writer for one serial or bridged UART PTY endpoint."""

    def __init__(self, name: str, dev_path: pathlib.Path, log_path: pathlib.Path, baud: int):
        self.name = name
        self.dev_path = dev_path
        self.log_path = log_path
        self.fd = os.open(str(dev_path), os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        configure_raw_tty(self.fd, baud)
        self._log: TextIO = log_path.open("w", encoding="utf-8")
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.lines_captured = 0
        self._thread = threading.Thread(target=self._run, name=f"ota_{name}", daemon=True)

    def start(self) -> None:
        """Start background capture thread."""
        self._thread.start()

    def send_cmd(self, cmd: str) -> None:
        """Write one shell command followed by CR+LF and record a host marker."""
        payload = (cmd.strip() + "\r\n").encode("utf-8")
        with self._lock:
            os.write(self.fd, payload)
            now_ms = int(time.monotonic() * 1000)
            if cmd.strip():
                self._log.write(f"# HOST {now_ms} {self.name} CMD {cmd.strip()}\n")
                self._log.flush()

    def _run(self) -> None:
        partial = b""
        while not self._stop.is_set():
            ready, _, _ = select.select([self.fd], [], [], 0.05)
            if not ready:
                continue
            try:
                chunk = os.read(self.fd, 4096)
            except BlockingIOError:
                continue
            except OSError:
                break
            if not chunk:
                break
            partial += chunk
            while b"\n" in partial:
                raw_line, partial = partial.split(b"\n", 1)
                text = raw_line.rstrip(b"\r").decode("utf-8", errors="replace")
                with self._lock:
                    self._log.write(text + "\n")
                    self._log.flush()
                    self.lines_captured += 1
        if partial:
            text = partial.rstrip(b"\r").decode("utf-8", errors="replace")
            with self._lock:
                self._log.write(text + "\n")
                self._log.flush()
                self.lines_captured += 1

    def close(self) -> None:
        """Stop capture thread and close descriptors."""
        self._stop.set()
        self._thread.join(timeout=2.0)
        with self._lock:
            self._log.close()
        try:
            os.close(self.fd)
        except OSError:
            pass


def run_selftest(out_dir: pathlib.Path) -> int:
    """Verify PTY capture and shell command sequencing over local loopback PTYs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    tx_host, tx_pty = pty.openpty()
    rx_host, rx_pty = pty.openpty()
    stop_ev = threading.Event()

    def fake_responder(host_fd: int, side: str) -> None:
        os.write(host_fd, b"10 # KAT cmac=ok rfc8032=ok payload=ok\n")
        buf = b""
        while not stop_ev.is_set():
            ready, _, _ = select.select([host_fd], [], [], 0.05)
            if not ready:
                continue
            try:
                data = os.read(host_fd, 1024)
            except OSError:
                break
            if not data:
                break
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                cmd = line.decode("utf-8", errors="replace").strip()
                if cmd == "abisa status":
                    reply = f"200 {side} INF kind=locked v=0\n"
                    os.write(host_fd, reply.encode("utf-8"))

    t_tx = threading.Thread(target=fake_responder, args=(tx_host, "T"), daemon=True)
    t_rx = threading.Thread(target=fake_responder, args=(rx_host, "A"), daemon=True)
    t_tx.start()
    t_rx.start()

    tx_cap: PortCapture | None = None
    rx_cap: PortCapture | None = None
    try:
        tx_cap = PortCapture("tx", pathlib.Path(os.ttyname(tx_pty)), out_dir / "tx.log", 115200)
        rx_cap = PortCapture(
            "asst", pathlib.Path(os.ttyname(rx_pty)), out_dir / "asst.log", 115200
        )
        tx_cap.start()
        rx_cap.start()
        time.sleep(0.1)
        tx_cap.send_cmd("abisa status")
        rx_cap.send_cmd("abisa status")
        time.sleep(0.2)
    finally:
        if tx_cap is not None:
            tx_cap.close()
        if rx_cap is not None:
            rx_cap.close()
        stop_ev.set()
        t_tx.join(timeout=1.0)
        t_rx.join(timeout=1.0)
        for fd in (tx_host, tx_pty, rx_host, rx_pty):
            try:
                os.close(fd)
            except OSError:
                pass

    tx_text = (out_dir / "tx.log").read_text(encoding="utf-8")
    rx_text = (out_dir / "asst.log").read_text(encoding="utf-8")
    if "200 T INF kind=locked" not in tx_text or "200 A INF kind=locked" not in rx_text:
        print("Selftest failed to capture simulated PTY responses", file=sys.stderr)
        return 1
    print("ota_run selftest: PASS")
    return 0


def parse_step(spec: str) -> tuple[float, str, str]:
    """Parse '<delay_s>:<target>:<command>' step argument."""
    parts = spec.split(":", 2)
    if len(parts) != 3:
        raise ValueError(f"Expected '<delay_s>:<tx|asst>:<cmd>', got: {spec}")
    target = "asst" if parts[1] == "rx" else parts[1]
    return float(parts[0]), target, parts[2]


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--tx-pty", type=pathlib.Path, help="Broadcaster DK serial/PTY path")
    parser.add_argument(
        "--asst-pty",
        "--rx-pty",
        dest="asst_pty",
        type=pathlib.Path,
        help="Assistant DK serial/PTY path",
    )
    parser.add_argument("--peer-pty", type=pathlib.Path, help="Optional peer UART/PTY path")
    parser.add_argument("--baud", type=int, default=115200, help="UART baud rate (default 115200)")
    parser.add_argument(
        "--suite",
        choices=sorted(PRESET_SUITES.keys()),
        help="Built-in command sequence to run",
    )
    parser.add_argument(
        "--step",
        action="append",
        default=[],
        help="Custom step '<delay_s>:<tx|asst>:<command>' (repeatable)",
    )
    parser.add_argument(
        "--proto",
        type=int,
        choices=(1, 2),
        help="Payload version to select on the broadcaster before the steps: sends "
        "'abisa proto <n>' (1: 4 hashes per BIS, each over 50ms; 2: 2 hashes per BIS, each "
        "over 100ms, and the coverage credit). With 2, the preset suites fit a version 2 "
        "stream: the early slip, which raises an alert there, moves from bringup_benign to "
        "bringup_faults, which also gets 'malformed rsv'. Default: the broadcaster keeps "
        "its version",
    )
    parser.add_argument(
        "--proto-settle",
        type=float,
        default=2.0,
        help="Seconds between 'abisa proto' and the first step, for the assistant to verify "
        "the new version (default 2.0)",
    )
    parser.add_argument("--duration", type=float, default=5.0, help="Tail capture seconds")
    parser.add_argument("--out-dir", required=True, type=pathlib.Path, help="Output directory")
    parser.add_argument("--selftest", action="store_true", help="Run local PTY loopback self-test")
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest(args.out_dir)

    if args.tx_pty is None and args.asst_pty is None:
        parser.error("At least one of --tx-pty or --asst-pty is required (or pass --selftest)")
    if args.proto is not None and args.tx_pty is None:
        parser.error("--proto needs --tx-pty: the payload version is selected on the broadcaster")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    ports: dict[str, PortCapture] = {}
    try:
        if args.tx_pty is not None:
            ports["tx"] = PortCapture("tx", args.tx_pty, args.out_dir / "tx.log", args.baud)
        if args.asst_pty is not None:
            ports["asst"] = PortCapture(
                "asst", args.asst_pty, args.out_dir / "asst.log", args.baud
            )
        if args.peer_pty is not None:
            ports["peer"] = PortCapture(
                "peer", args.peer_pty, args.out_dir / "peer.log", args.baud
            )

        for cap in ports.values():
            cap.start()

        steps: list[tuple[float, str, str]] = []
        if args.proto is not None:
            steps.append((PROTO_LEAD_S, "tx", f"abisa proto {args.proto}"))
            steps.append((max(0.0, args.proto_settle), "tx", ""))
        if args.suite:
            steps.extend(suite_steps(args.suite, args.proto))
        for raw_step in args.step:
            steps.append(parse_step(raw_step))

        t0 = time.monotonic()
        for delay_s, target, cmd in steps:
            time.sleep(max(0.0, delay_s))
            if target in ports and cmd:
                ports[target].send_cmd(cmd)
        time.sleep(max(0.0, args.duration))
        elapsed_s = round(time.monotonic() - t0, 3)
    finally:
        summary_lines = {}
        for name, cap in ports.items():
            cap.close()
            summary_lines[name] = cap.lines_captured

    meta: dict[str, object] = {
        "suite": args.suite,
        "elapsed_s": elapsed_s,
        "lines_captured": summary_lines,
    }
    # A version 1 run without --proto keeps the summary above as it is.
    meta.update(log_figures(args.out_dir, ports, args.proto is not None))
    status = 0
    if args.proto is not None:
        shown = proto_shown(args.out_dir / "tx.log")
        meta["proto"] = args.proto
        meta["proto_confirmed"] = None if shown is None else shown == args.proto
        if shown is None:
            print(
                "ota_run: the broadcaster's log shows neither a reply to 'abisa proto' nor a "
                "payload line, so its payload version is not confirmed",
                file=sys.stderr,
            )
        elif shown != args.proto:
            print(
                f"ota_run: the broadcaster's log shows payload version {shown}, not the "
                f"version {args.proto} asked for with --proto",
                file=sys.stderr,
            )
            status = 1
    (args.out_dir / "session.json").write_text(
        json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(meta, sort_keys=True))
    return status


if __name__ == "__main__":
    sys.exit(main())
