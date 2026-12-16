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

"""Serve a DK's SEGGER RTT channel 0 (the abisa shell and logs) on a local TCP port.

The apps run their shell on the UART and on RTT channel 0. This bridge opens the
J-Link probe through the J-Link DLL, finds the RTT control block, appends
everything the target sends to a log file, and serves one TCP client at a time
on 127.0.0.1 (like J-Link Commander's -RTTTelnetPort): what the client sends
goes to the target's shell.

Unlike J-Link Commander it never updates the probe's firmware: it runs the
J-Link command string DisableAutoUpdateFW before it opens the probe. A probe
attached over USB/IP can't re-enumerate, so an update fails and leaves the DK
off the bus until it is power-cycled.

Example (the control block address is optional, from
`arm-zephyr-eabi-nm zephyr.elf | grep _SEGGER_RTT`):

    tools/rtt_bridge.py --serial 1050012345 --log tx_rtt.log --block 0x20001100
    printf 'abisa status\\r\\n' | nc -q 2 127.0.0.1 19021

With --data, it also appends RTT channel 1 to a file: the assistant's audio
captures (`abisa audio grab`) and the assistant's and the earbud's audio streams
(`abisa stream on`), which tools/abisa_grab.py turns into WAV files
(docs/rtt_audio_stream.md).
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import pathlib
import select
import signal
import socket
import sys
import threading
import time

DEFAULT_LIB = "/opt/SEGGER/JLink/libjlinkarm.so"
RTT_CMD_START = 0
RTT_CMD_STOP = 1
RTT_CMD_GETNUMBUF = 3
RTT_DIR_UP = 0
TIF_SWD = 1

LOG_FUNC = ctypes.CFUNCTYPE(None, ctypes.c_char_p)


class RttStart(ctypes.Structure):
    """Parameter of the RTT start command: the control block address, or 0 to search."""

    _fields_ = [
        ("config_block_address", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32 * 3),
    ]


class JLink:
    """The few J-Link DLL calls the bridge needs."""

    def __init__(self, lib: str, dll_log: pathlib.Path | None = None):
        self._dll_log = dll_log.open("a", encoding="utf-8") if dll_log else None
        self._log_cb = LOG_FUNC(self._on_log)
        self._err_cb = LOG_FUNC(self._on_error)
        self.opened = False
        self.quiet = False
        dll = ctypes.CDLL(lib)
        dll.JLINKARM_ExecCommand.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
        dll.JLINKARM_ExecCommand.restype = ctypes.c_int
        dll.JLINKARM_EMU_SelectByUSBSN.argtypes = [ctypes.c_uint32]
        dll.JLINKARM_EMU_SelectByUSBSN.restype = ctypes.c_int
        dll.JLINKARM_OpenEx.argtypes = [LOG_FUNC, LOG_FUNC]
        dll.JLINKARM_OpenEx.restype = ctypes.c_char_p
        dll.JLINKARM_GetFirmwareString.argtypes = [ctypes.c_char_p, ctypes.c_int]
        dll.JLINKARM_GetFirmwareString.restype = None
        dll.JLINKARM_TIF_Select.argtypes = [ctypes.c_int]
        dll.JLINKARM_TIF_Select.restype = ctypes.c_int
        dll.JLINKARM_SetSpeed.argtypes = [ctypes.c_uint32]
        dll.JLINKARM_SetSpeed.restype = None
        dll.JLINKARM_Connect.argtypes = []
        dll.JLINKARM_Connect.restype = ctypes.c_int
        dll.JLINKARM_Close.argtypes = []
        dll.JLINKARM_Close.restype = None
        dll.JLINK_RTTERMINAL_Control.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
        dll.JLINK_RTTERMINAL_Control.restype = ctypes.c_int
        dll.JLINK_RTTERMINAL_Read.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32]
        dll.JLINK_RTTERMINAL_Read.restype = ctypes.c_int
        dll.JLINK_RTTERMINAL_Write.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32]
        dll.JLINK_RTTERMINAL_Write.restype = ctypes.c_int
        self.dll = dll

    def _on_log(self, text: bytes | None) -> None:
        # Only until RTT runs: afterwards the DLL would log every poll.
        if self._dll_log is not None and text and not self.quiet:
            self._dll_log.write(text.decode("ascii", errors="replace").rstrip() + "\n")
            self._dll_log.flush()

    def _on_error(self, text: bytes | None) -> None:
        message = text.decode("ascii", errors="replace").rstrip() if text else ""
        print(f"J-Link error: {message}", file=sys.stderr, flush=True)

    def exec_command(self, command: str) -> str:
        """Run a J-Link command string; return its error text ('' on success)."""
        err = ctypes.create_string_buffer(256)
        self.dll.JLINKARM_ExecCommand(command.encode("ascii"), err, len(err))
        return err.value.decode("ascii", errors="replace")

    def open(self, serial: int, device: str, speed_khz: int, dll_telnet_port: int) -> str:
        """Open the probe with firmware updates disabled, connect; return the probe firmware."""
        for command in ("DisableAutoUpdateFW",
                        # The DLL's own RTT telnet server would take port 19021.
                        f"SetRTTTelnetPort {dll_telnet_port}"):
            err = self.exec_command(command)
            if err:
                raise RuntimeError(f"{command}: {err}")
        if self.dll.JLINKARM_EMU_SelectByUSBSN(serial) < 0:
            raise RuntimeError(f"no J-Link with serial number {serial}")
        res = self.dll.JLINKARM_OpenEx(self._log_cb, self._err_cb)
        if res:
            raise RuntimeError(f"open: {res.decode('ascii', errors='replace')}")
        self.opened = True
        firmware = ctypes.create_string_buffer(256)
        self.dll.JLINKARM_GetFirmwareString(firmware, len(firmware))
        err = self.exec_command(f"Device = {device}")
        if err:
            raise RuntimeError(f"Device = {device}: {err}")
        if self.dll.JLINKARM_TIF_Select(TIF_SWD) != 0:
            raise RuntimeError("SWD not available")
        self.dll.JLINKARM_SetSpeed(speed_khz)
        if self.dll.JLINKARM_Connect() < 0:
            raise RuntimeError(f"can't connect to {device}")
        return firmware.value.decode("ascii", errors="replace")

    def rtt_start(self, block_address: int, timeout_s: float) -> int:
        """Start RTT, wait for the control block; return the number of up buffers."""
        cfg = RttStart(block_address)
        if self.dll.JLINK_RTTERMINAL_Control(RTT_CMD_START, ctypes.byref(cfg)) < 0:
            raise RuntimeError("RTT start failed")
        deadline = time.monotonic() + timeout_s
        direction = ctypes.c_uint32(RTT_DIR_UP)
        while time.monotonic() < deadline:
            n = self.dll.JLINK_RTTERMINAL_Control(RTT_CMD_GETNUMBUF, ctypes.byref(direction))
            if n >= 0:
                return n
            time.sleep(0.05)
        raise RuntimeError("RTT control block not found")

    def rtt_read(self, size: int = 4096, channel: int = 0) -> bytes:
        """Return what the target has sent on an RTT up channel (0: shell and logs)."""
        buf = ctypes.create_string_buffer(size)
        n = self.dll.JLINK_RTTERMINAL_Read(channel, buf, size)
        if n < 0:
            raise RuntimeError(f"RTT read failed: {n}")
        return buf.raw[:n]

    def rtt_write(self, data: bytes, timeout_s: float = 2.0) -> None:
        """Send data to channel 0, waiting while the target's down buffer is full."""
        deadline = time.monotonic() + timeout_s
        while data:
            n = self.dll.JLINK_RTTERMINAL_Write(0, data, len(data))
            if n < 0:
                raise RuntimeError(f"RTT write failed: {n}")
            data = data[n:]
            if data:
                if time.monotonic() > deadline:
                    raise RuntimeError("RTT write timed out")
                time.sleep(0.01)

    def close(self) -> None:
        """Stop RTT and close the probe."""
        if self.opened:
            self.dll.JLINK_RTTERMINAL_Control(RTT_CMD_STOP, None)
            self.dll.JLINKARM_Close()
            self.opened = False
        if self._dll_log is not None:
            self._dll_log.close()
            self._dll_log = None


def listen(port: int) -> socket.socket:
    """Bind the local port (before the probe is touched, so a clash fails early)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(1)
    return srv


def serve(jlink, srv: socket.socket, log_path: pathlib.Path | None,
          stop: threading.Event | None = None,
          data_path: pathlib.Path | None = None) -> None:
    """Pump RTT channel 0 to the log (if given) and to one TCP client at a time, and back.

    With data_path, also append what the target sends on RTT channel 1 (binary
    audio captures, see tools/abisa_grab.py) to that file. A new client replaces
    the current one. `jlink` needs rtt_read() and rtt_write().
    """
    client: socket.socket | None = None
    data_cm = data_path.open("ab", buffering=0) if data_path is not None else contextlib.nullcontext()
    log_cm = log_path.open("ab", buffering=0) if log_path is not None else contextlib.nullcontext()
    try:
        with log_cm as log, data_cm as data_file:
            while stop is None or not stop.is_set():
                if data_file is not None:
                    while True:
                        chunk = jlink.rtt_read(channel=1)
                        if not chunk:
                            break
                        data_file.write(chunk)
                ready, _, _ = select.select([srv] + ([client] if client else []), [], [], 0.01)
                if srv in ready:
                    conn, _ = srv.accept()
                    if client is not None:
                        client.close()
                    client = conn
                if client is not None and client in ready:
                    try:
                        data = client.recv(1024)
                    except OSError:
                        data = b""  # the client reset the connection: drop it
                    if data:
                        jlink.rtt_write(data)
                    else:
                        client.close()
                        client = None
                out = jlink.rtt_read()
                if out:
                    if log is not None:
                        log.write(out)
                    if client is not None:
                        try:
                            client.sendall(out)
                        except OSError:
                            client.close()
                            client = None
    finally:
        if client is not None:
            client.close()


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False)
    parser.add_argument("--serial", required=True, type=int, help="J-Link serial number")
    parser.add_argument("--log", type=pathlib.Path,
                        help="file that gets everything the target sends on RTT channel 0 "
                             "(optional when --data is set)")
    parser.add_argument("--port", default=19021, type=int, help="local TCP port to serve")
    parser.add_argument("--block", default="0",
                        help="RTT control block address (default 0: search RAM)")
    parser.add_argument("--device", default="nRF5340_xxAA_APP", help="J-Link device name")
    parser.add_argument("--speed", default=4000, type=int, help="SWD clock in kHz")
    parser.add_argument("--lib", default=DEFAULT_LIB, help="path to libjlinkarm.so")
    parser.add_argument("--dll-log", type=pathlib.Path,
                        help="append the J-Link DLL log of the connection here")
    parser.add_argument("--dll-telnet-port", default=19020, type=int,
                        help="where to move the DLL's own RTT telnet server")
    parser.add_argument("--data", type=pathlib.Path,
                        help="append RTT channel 1 here (audio captures and streams; "
                             "tools/abisa_grab.py)")
    args = parser.parse_args(argv)
    if args.log is None and args.data is None:
        parser.error("at least one of --log or --data is required")

    srv = listen(args.port)
    jlink: JLink | None = None
    stop_ev = threading.Event()

    def on_signal(_signum: int, _frame: object) -> None:
        stop_ev.set()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    try:
        jlink = JLink(args.lib, args.dll_log)
        firmware = jlink.open(args.serial, args.device, args.speed, args.dll_telnet_port)
        print(f"probe firmware: {firmware}", flush=True)
        n_up = jlink.rtt_start(int(args.block, 0), timeout_s=10.0)
        jlink.quiet = True
        print(f"RTT up buffers: {n_up}; serving 127.0.0.1:{args.port}", flush=True)
        serve(jlink, srv, args.log, stop_ev, args.data)
    except RuntimeError as err:
        print(f"rtt_bridge: {err}", file=sys.stderr)
        return 1
    finally:
        srv.close()
        if jlink is not None:
            jlink.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
