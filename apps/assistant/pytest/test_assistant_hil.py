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

"""Hardware-in-the-loop smoke test for the abisa assistant firmware."""

import re

from twister_harness import DeviceAdapter, Shell


def test_assistant_boot_kats_and_status(dut: DeviceAdapter, shell: Shell) -> None:
    lines = dut.readlines_until(regex=r"# KAT payload_v2=", timeout=15.0)
    joined = "\n".join(lines)
    assert re.search(r"# KAT cmac=ok\b", joined), joined
    assert re.search(r"# KAT sha256=ok\b", joined), joined
    assert re.search(r"# KAT rfc8032=ok\b", joined), joined
    assert re.search(r"# KAT payload=ok\b", joined), joined
    assert re.search(r"# KAT payload_v2=ok\b", joined), joined

    status_lines = shell.exec_command("abisa status")
    status = "\n".join(status_lines)
    assert "abisa assistant;" in status, status
    assert "crypto ok" in status, status
    assert "coverage credit 10/10" in status, status
