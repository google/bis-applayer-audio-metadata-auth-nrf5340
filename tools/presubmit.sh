#!/usr/bin/env bash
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
#
# Local presubmit suite for bis-applayer-audio-metadata-auth-nrf5340.
# Runs Apache-2.0 license header checks, Zephyr compliance checks, host ASan/UBSan
# unit + simulator tests, GCC static analysis (-fanalyzer), Zephyr native_sim
# Ztest integration suites (with ASan/UBSan), and the NCS/Zephyr Twister
# multi-config sysbuild firmware matrix on nrf5340dk/nrf5340/cpuapp.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ABISA_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
NCS_ROOT="${NCS_DIR:-$(cd "${ABISA_ROOT}/.." && pwd)}"
if [[ -x "${NCS_ROOT}/.venv/bin/python3" ]]; then
  VENV_PY="${NCS_ROOT}/.venv/bin/python3"
else
  VENV_PY="$(command -v python3)"
fi

ncs_run() {
  (
    cd "${NCS_ROOT}"
    nrfutil sdk-manager toolchain launch \
      --ncs-version v2.9.0 \
      --install-dir "${NCS_ROOT}/toolchains" \
      -- "$@"
  )
}

usage() {
  cat <<'EOF'
Usage: ./tools/presubmit.sh [options]

Default stages (when no --stage is given; requires NCS v2.9.0 for compliance/native/apps):
  headers, compliance, host, analyzer, native, apps

Standalone contributors (no NCS/Zephyr SDK) can run:
  ./tools/presubmit.sh --stage headers --stage host --stage analyzer

Options:
  --stage <name>          Run specific stage(s) (repeatable):
                            headers     Verify Google LLC + Apache-2.0 headers
                            compliance  Zephyr check_compliance.py checks (requires NCS)
                            host        Host CMake (-Werror, ASan, UBSan) + CTest gate
                            analyzer    GCC -fanalyzer interprocedural static analysis
                            native      Zephyr native_sim Ztest suites (ASan + UBSan, requires NCS)
                            coverage    Host + native_sim gcovr HTML/JSON coverage (requires NCS)
                            apps        Twister nrf5340dk sysbuild Kconfig matrix + sizes (requires NCS)
                            hil         On-device Twister pytest smoke (needs DK args, requires NCS)
  --commits <a..b>        Git commit range for compliance stage (default: HEAD~1..HEAD)
  --device-serial <path>  Serial port for --stage hil (e.g. /dev/ttyACM0)
  --serial-pty <script>   PTY helper script for --stage hil (e.g. bridged UART PTY)
  --west-flash-args <s..> Extra args passed to --west-flash (e.g. "--recover --dev-id <id>")
  -h, --help              Show this help
EOF
}

STAGES=()
COMMITS="HEAD~1..HEAD"
DEVICE_SERIAL=""
SERIAL_PTY=""
WEST_FLASH_ARGS=""

require_arg() {
  if [[ "$1" -lt 2 ]]; then
    echo "Option $2 requires an argument" >&2
    usage >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --stage)
      require_arg "$#" "$1"
      STAGES+=("$2")
      shift 2
      ;;
    --commits)
      require_arg "$#" "$1"
      COMMITS="$2"
      shift 2
      ;;
    --device-serial)
      require_arg "$#" "$1"
      DEVICE_SERIAL="$2"
      shift 2
      ;;
    --serial-pty)
      require_arg "$#" "$1"
      SERIAL_PTY="$2"
      shift 2
      ;;
    --west-flash-args)
      require_arg "$#" "$1"
      WEST_FLASH_ARGS="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ ${#STAGES[@]} -eq 0 ]]; then
  STAGES=(headers compliance host analyzer native apps)
fi

run_headers() {
  echo "=== [headers] Checking Copyright + Apache-2.0 license headers ==="
  "${VENV_PY}" - "${ABISA_ROOT}" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
exts = {
    ".c", ".h", ".py", ".cmake", ".yaml", ".yml", ".sh", ".conf", ".overlay",
    ".js", ".html", ".css", ".ps1", ".cmd",
}
names = {"CMakeLists.txt", "Kconfig", "Kconfig.abisa"}
bad = []
copyright_re = re.compile(r"Copyright 20\d\d Google LLC")

for p in sorted(root.rglob("*")):
    rel = p.relative_to(root)
    if any(
        part.startswith(("build", "twister-out"))
        or part in {".git", ".venv", "out", "__pycache__", ".pytest_cache"}
        for part in rel.parts
    ):
        continue
    if not p.is_file():
        continue
    if p.suffix not in exts and p.name not in names:
        continue
    head = "\n".join(p.read_text(encoding="utf-8", errors="replace").splitlines()[:22])
    if (
        not copyright_re.search(head)
        or 'Licensed under the Apache License, Version 2.0 (the "License");' not in head
        or "https://www.apache.org/licenses/LICENSE-2.0" not in head
        or "SPDX-License-Identifier:" in head
    ):
        bad.append(str(rel))

if bad:
    print("Files missing required full Google LLC Apache-2.0 header:", file=sys.stderr)
    for item in bad:
        print(f"  {item}", file=sys.stderr)
    sys.exit(1)
print("All checked source/build/config files carry required Apache-2.0 headers.")
PY
}

run_compliance() {
  local checker="${NCS_ROOT}/zephyr/scripts/ci/check_compliance.py"
  if [[ ! -f "${checker}" ]]; then
    echo "Error: Zephyr check_compliance.py not found at ${checker}." >&2
    echo "Set NCS_DIR to your nRF Connect SDK v2.9.0 workspace, or run standalone stages:" >&2
    echo "  ./tools/presubmit.sh --stage headers --stage host --stage analyzer" >&2
    exit 1
  fi
  if [[ "${COMMITS}" == "HEAD~1..HEAD" ]] && ! git -C "${ABISA_ROOT}" rev-parse --verify HEAD~1 >/dev/null 2>&1; then
    echo "Error: --stage compliance requires at least 2 commits for default range HEAD~1..HEAD" >&2
    echo "(shallow clone detected; fetch more history or pass --commits <a..b>)." >&2
    exit 1
  fi
  echo "=== [compliance] Running Zephyr check_compliance.py (${COMMITS}) ==="
  mkdir -p "${ABISA_ROOT}/build_compliance"
  (
    cd "${ABISA_ROOT}"
    PATH="${NCS_ROOT}/.venv/bin:${PATH}" ZEPHYR_BASE="${NCS_ROOT}/zephyr" "${VENV_PY}" \
      "${checker}" \
      -n -o "${ABISA_ROOT}/build_compliance/compliance.xml" \
      -c "${COMMITS}" \
      -m KconfigBasic \
      -m YAMLLint \
      -m Pylint \
      -m KeepSorted \
      -m GitDiffCheck \
      -m Nits \
      -m BinaryFiles \
      -m ImageSize \
      -m Gitlint
  )
}

run_host() {
  echo "=== [host] Building and running host CTest gate (-Werror, ASan, UBSan) ==="
  cmake -S "${ABISA_ROOT}/tests" -B "${ABISA_ROOT}/build_host" -G Ninja
  ninja -C "${ABISA_ROOT}/build_host"
  ctest --test-dir "${ABISA_ROOT}/build_host" \
    -LE open_finding \
    --output-on-failure -j 16

  echo "--- [host] Adversarial open-findings summary (informational) ---"
  ctest --test-dir "${ABISA_ROOT}/build_host" \
    -L open_finding -j 16 || true
}

run_analyzer() {
  echo "=== [analyzer] Running GCC -fanalyzer static analysis ==="
  local cc_bin="${CC:-cc}"
  if ! "${cc_bin}" --version 2>/dev/null | grep -qiE 'gcc|free software foundation'; then
    if command -v gcc >/dev/null 2>&1; then
      cc_bin="gcc"
    else
      echo "Error: --stage analyzer requires GCC (-fanalyzer is not supported by ${cc_bin})." >&2
      exit 1
    fi
  fi
  CC="${cc_bin}" cmake -S "${ABISA_ROOT}/tests" -B "${ABISA_ROOT}/build_analyzer" -G Ninja \
    -DABISA_SANITIZE=OFF \
    -DCMAKE_C_FLAGS="-O2 -fanalyzer"
  local targets=(
    abisa_core
    abisa_crypto_openssl
    abisa_tx
    abisa_gate
    abisa_bud
    abisa_rxlog
    abisa_audio
    abisa_pawatch
  )
  if ninja -C "${ABISA_ROOT}/build_analyzer" -t targets all | grep -q '^abisa_sim:'; then
    targets+=(abisa_sim)
  fi
  ninja -C "${ABISA_ROOT}/build_analyzer" "${targets[@]}"
}

run_native() {
  echo "=== [native] Running Zephyr native_sim Ztest suites (ASan + UBSan) ==="
  ncs_run west twister \
    -p native_sim \
    -T "${ABISA_ROOT}/tests/zephyr" \
    --enable-asan \
    --enable-ubsan \
    -O "${ABISA_ROOT}/build_twister_native" \
    --inline-logs \
    -c
}

run_coverage() {
  echo "=== [coverage] Running Host CTest coverage ==="
  cmake -S "${ABISA_ROOT}/tests" -B "${ABISA_ROOT}/build_host_cov" -G Ninja \
    -DABISA_SANITIZE=OFF \
    -DCMAKE_C_FLAGS="--coverage -O0 -g" \
    -DCMAKE_EXE_LINKER_FLAGS="--coverage"
  ninja -C "${ABISA_ROOT}/build_host_cov"
  ctest --test-dir "${ABISA_ROOT}/build_host_cov" \
    -LE open_finding \
    --output-on-failure -j 16
  ncs_run gcovr -r "${ABISA_ROOT}" "${ABISA_ROOT}/build_host_cov" \
    --merge-mode-functions=separate \
    --filter "${ABISA_ROOT}/(core|logic|apps|sim)/" \
    --json "${ABISA_ROOT}/build_host_cov/coverage.json"

  echo "=== [coverage] Generating gcovr coverage on Zephyr native_sim ==="
  ncs_run west twister \
    -p native_sim \
    -T "${ABISA_ROOT}/tests/zephyr" \
    --coverage \
    --coverage-tool gcovr \
    --coverage-basedir "${ABISA_ROOT}" \
    -O "${ABISA_ROOT}/build_twister_cov" \
    --inline-logs \
    -c
  ncs_run gcovr -r "${ABISA_ROOT}" "${ABISA_ROOT}/build_twister_cov" \
    --merge-mode-functions=separate \
    --filter "${ABISA_ROOT}/(core|logic|apps|sim)/" \
    --json "${ABISA_ROOT}/build_twister_cov/zephyr_cov.json"

  echo "=== [coverage] Merging Host + Zephyr coverage reports ==="
  mkdir -p "${ABISA_ROOT}/build_twister_cov/merged"
  ncs_run gcovr -r "${ABISA_ROOT}" \
    --merge-mode-functions=separate \
    --filter "${ABISA_ROOT}/(core|logic|apps|sim)/" \
    --add-tracefile "${ABISA_ROOT}/build_host_cov/coverage.json" \
    --add-tracefile "${ABISA_ROOT}/build_twister_cov/zephyr_cov.json" \
    --html-details "${ABISA_ROOT}/build_twister_cov/merged/index.html" \
    --txt
  echo "Merged Coverage HTML: ${ABISA_ROOT}/build_twister_cov/merged/index.html"
}

run_apps() {
  echo "=== [apps] Running Twister sysbuild Kconfig matrix on nrf5340dk/nrf5340/cpuapp ==="
  ncs_run west twister \
    --build-only \
    -p nrf5340dk/nrf5340/cpuapp \
    -T "${ABISA_ROOT}/apps" \
    --enable-size-report \
    -O "${ABISA_ROOT}/build_twister_apps" \
    --inline-logs \
    -c
}

run_hil() {
  echo "=== [hil] Running on-device Twister pytest smoke tests ==="
  local serial_args=()
  if [[ -n "${DEVICE_SERIAL}" ]]; then
    serial_args=(--device-serial "${DEVICE_SERIAL}")
  elif [[ -n "${SERIAL_PTY}" ]]; then
    serial_args=(--device-serial-pty "${SERIAL_PTY}")
  else
    echo "Error: --stage hil requires --device-serial or --serial-pty." >&2
    exit 2
  fi
  local flash_args=()
  if [[ -n "${WEST_FLASH_ARGS}" ]]; then
    flash_args=(--west-flash="${WEST_FLASH_ARGS}")
  fi
  ncs_run west twister \
    --device-testing \
    "${serial_args[@]}" \
    --west-runner nrfutil \
    "${flash_args[@]}" \
    -p nrf5340dk/nrf5340/cpuapp \
    -T "${ABISA_ROOT}/apps" \
    -t hil \
    -O "${ABISA_ROOT}/build_twister_hil" \
    --inline-logs \
    -c
}

for stage in "${STAGES[@]}"; do
  case "${stage}" in
    headers)    run_headers ;;
    compliance) run_compliance ;;
    host)       run_host ;;
    analyzer)   run_analyzer ;;
    native)     run_native ;;
    coverage)   run_coverage ;;
    apps)       run_apps ;;
    hil)        run_hil ;;
    *)
      echo "Unknown stage: ${stage}" >&2
      usage >&2
      exit 2
      ;;
  esac
done

echo "=== Presubmit stages (${STAGES[*]}) PASSED ==="
