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
# Host tests for tools/abisa_log.py, tools/compare.py, and tools/ota_run.py.

find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
  execute_process(
    COMMAND ${Python3_EXECUTABLE} -c "import cryptography"
    RESULT_VARIABLE ABISA_PY_CRYPTO_RC
    OUTPUT_QUIET ERROR_QUIET
  )
  if(ABISA_PY_CRYPTO_RC EQUAL 0)
    add_test(
      NAME test_xcheck
      COMMAND ${Python3_EXECUTABLE} ${ABISA_ROOT}/tools/xcheck.py selftest
    )
  else()
    message(STATUS
      "Python 'cryptography' package not found; skipping test_xcheck "
      "(install with: pip install cryptography)")
  endif()
endif()
if(Python3_Interpreter_FOUND)
  if(TARGET abisa_sim)
    add_test(
      NAME test_tools
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_LIST_DIR}/test_tools.py
              --abisa-root ${ABISA_ROOT}
              --abisa-sim $<TARGET_FILE:abisa_sim>
    )
  else()
    # Run the 7 non-simulator Python tool tests even when liblc3 / abisa_sim is absent.
    add_test(
      NAME test_tools
      COMMAND ${Python3_EXECUTABLE} -c
        "import importlib.util, pathlib, tempfile; root = pathlib.Path(r'${ABISA_ROOT}'); spec = importlib.util.spec_from_file_location('tt', root / 'tests' / 'test_tools.py'); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); td = root / 'tools'; d = tempfile.TemporaryDirectory(prefix='abisa_tools_test_'); tmp = pathlib.Path(d.name); m.test_unit_parsing(td); m.test_ota_runner(td, tmp); m.test_rtt_bridge(td, tmp); m.test_rtt_bridge_client_reset(td, tmp); m.test_rtt_bridge_data(td, tmp); m.test_abisa_grab(td, tmp); m.test_abisa_grab_concat(td, tmp); d.cleanup(); print('PASS test_tools (no sim)')"
    )
  endif()
endif()
