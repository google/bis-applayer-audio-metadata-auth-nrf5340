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
import json
import math
import os
import pathlib
import pty
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import wave
import zlib


def _run(cmd: list[str], expect_rc: int = 0) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != expect_rc:
        raise AssertionError(
            f"Command {cmd} exited {proc.returncode} (expected {expect_rc}):\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def test_unit_parsing(tools_dir: pathlib.Path) -> None:
    """Test abisa_log line parsing, ANSI stripping, and 16-bit counter unwrapping."""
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


def test_sim_integration(
    tools_dir: pathlib.Path,
    abisa_sim: pathlib.Path,
    tmp: pathlib.Path,
) -> None:
    """Run abisa_sim clean + faults scenarios and verify abisa_log.py and compare.py."""
    clean_dir = tmp / "clean"
    _run([
        str(abisa_sim),
        "--scenario", "clean",
        "--minutes", "1",
        "--seed", "1",
        "--log-dir", str(clean_dir),
    ])

    log_out = _run([
        sys.executable,
        str(tools_dir / "abisa_log.py"),
        "--json",
        str(clean_dir / "tx.log"),
        str(clean_dir / "asst.log"),
    ])
    log_json = json.loads(log_out.stdout)
    assert log_json["tx"]["payloads"] > 200
    assert log_json["assistant"]["hashes_ok"] > 800
    assert len(log_json["assistant"]["first_ok_ms"]) == 1

    log_human = _run([
        sys.executable,
        str(tools_dir / "abisa_log.py"),
        str(clean_dir / "tx.log"),
        str(clean_dir / "asst.log"),
    ])
    assert "TX summary" in log_human.stdout or "payloads" in log_human.stdout.lower()

    peer_log = tmp / "peer.log"
    peer_log.write_text("100 I peer hash_ok cnt=4\n200 W peer tamper alert\n", encoding="utf-8")

    cmp_clean = _run([
        sys.executable,
        str(tools_dir / "compare.py"),
        "--tx", str(clean_dir / "tx.log"),
        "--asst", str(clean_dir / "asst.log"),
        "--peer", str(peer_log),
        "--json",
        "--strict",
    ])
    clean_rep = json.loads(cmp_clean.stdout)
    assert clean_rep["a1_false_alerts"] == 0
    assert clean_rep["a2_verified_pct"] >= 98.0
    assert clean_rep["peer"]["ok_matches"] == 1
    assert clean_rep["peer"]["alert_matches"] == 1

    # Verify --strict catches a false assistant alert (also tests legacy --rx alias).
    bad_asst = tmp / "bad_asst.log"
    bad_asst.write_text(
        (clean_dir / "asst.log").read_text(encoding="utf-8")
        + "99999 A ALR kind=altered c=4400 w=0 n=1\n",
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

    faults_dir = tmp / "faults"
    _run([
        str(abisa_sim),
        "--scenario", "faults",
        "--minutes", "2",
        "--seed", "1",
        "--log-dir", str(faults_dir),
    ])
    cmp_faults = _run([
        sys.executable,
        str(tools_dir / "compare.py"),
        "--tx", str(faults_dir / "tx.log"),
        "--asst", str(faults_dir / "asst.log"),
        "--json",
        "--strict",
    ])
    faults_rep = json.loads(cmp_faults.stdout)
    assert faults_rep["a1_false_alerts"] == 0
    assert faults_rep["a4_tamper_faults"] >= 20
    assert faults_rep["a4_missed"] == 0
    assert faults_rep["a4_wrong_class"] == 0
    assert faults_rep["a9_late_alerts"] == 0


def test_ota_runner(tools_dir: pathlib.Path, tmp: pathlib.Path) -> None:
    """Test ota_run.py --selftest and preset --suite execution over PTYs."""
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

    def echo_pty(mfd: int, side: str) -> None:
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
                if b"abisa" in line:
                    os.write(mfd, f"500 {side} STAT ok=4\n".encode("utf-8"))

    t1 = threading.Thread(target=echo_pty, args=(tx_m, "T"), daemon=True)
    t2 = threading.Thread(target=echo_pty, args=(rx_m, "A"), daemon=True)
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
