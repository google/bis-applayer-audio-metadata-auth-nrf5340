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

"""Hardware-in-the-loop smoke test for the abisa earbud firmware."""

from twister_harness import DeviceAdapter, Shell


def test_earbud_boot_and_status(dut: DeviceAdapter, shell: Shell) -> None:
    lines = dut.readlines_until(regex=r"E ADV act=on", timeout=15.0)
    joined = "\n".join(lines)
    assert "# BOOT app=earbud" in joined, joined
    assert "E ADV act=on err=0" in joined, joined

    status_lines = shell.exec_command("abisa status")
    status = "\n".join(status_lines)
    assert "abisa earbud;" in status, status
    assert "bud: src=-" in status, status
    assert "adv on" in status, status
