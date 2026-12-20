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

"""Hardware-in-the-loop smoke test for the abisa broadcaster firmware."""

import re

from twister_harness import DeviceAdapter, Shell


def test_broadcaster_boot_kats_and_status(dut: DeviceAdapter, shell: Shell) -> None:
    lines = dut.readlines_until(regex=r"# KAT sign=", timeout=15.0)
    joined = "\n".join(lines)
    assert re.search(r"# KAT cmac=ok\b", joined), joined
    assert re.search(r"# KAT sha256=ok\b", joined), joined
    assert re.search(r"# KAT rfc8032=ok\b", joined), joined
    assert re.search(r"# KAT payload=ok\b", joined), joined
    assert re.search(r"# KAT payload_v2=ok\b", joined), joined
    assert re.search(r"# KAT sign=ok\b", joined), joined

    status_lines = shell.exec_command("abisa status")
    status = "\n".join(status_lines)
    assert "crypto ok (known-answer tests passed)" in status, status
    assert 'name "abisa TX"' in status, status
    assert "payload version 2 (salted SHA-256, 2 x 100ms windows per BIS" in status, status


def test_proto_runtime(dut: DeviceAdapter, shell: Shell) -> None:
    """abisa proto switches the payload version while streaming, and back."""

    def run(cmd: str) -> str:
        return "\n".join(shell.exec_command(cmd))

    out = run("abisa proto 1")
    assert "payload version 1 (AES-CMAC, 4 x 50ms windows per BIS, 200ms payloads)" in out, out
    out = run("abisa proto")
    assert "payload version 1" in out, out
    out = run("abisa proto 3")
    assert "proto: 1" in out, out
    out = run("abisa proto 2")
    want = "payload version 2 (salted SHA-256, 2 x 100ms windows per BIS, 200ms payloads)"
    assert want in out, out


def test_pa_interval_runtime(dut: DeviceAdapter, shell: Shell) -> None:
    """abisa pa changes the PA interval live, keeps it, and goes back to the default."""

    def run(cmd: str) -> str:
        return "\n".join(shell.exec_command(cmd))

    out = run("abisa pa 55")
    assert "PA interval 55ms: live now" in out, out
    out = run("abisa pa")
    assert "PA interval 55ms (saved)" in out, out
    out = run("abisa pa 102")
    assert "PA interval 102.5ms: live now" in out, out
    out = run("abisa pa 5")
    assert "10..1000" in out, out
    out = run("abisa pa default")
    assert "PA interval 100ms: live now" in out, out
    out = run("abisa pa")
    assert "PA interval 100ms (build default)" in out, out
