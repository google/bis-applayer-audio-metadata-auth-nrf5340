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
# Broadcaster engine and test signal (logic/), and a host build of liblc3 from
# the SDK. Included by CMakeLists.txt.

set(ABISA_LOGIC_DIR ${ABISA_ROOT}/logic)

add_library(abisa_tx STATIC
  ${ABISA_LOGIC_DIR}/src/abisa_tx.c
  ${ABISA_LOGIC_DIR}/src/abisa_tx_faults.c
  ${ABISA_LOGIC_DIR}/src/abisa_tx_pa.c
  ${ABISA_LOGIC_DIR}/src/abisa_signal.c
)
target_include_directories(abisa_tx PUBLIC ${ABISA_LOGIC_DIR}/include PRIVATE ${ABISA_LOGIC_DIR}/src)
target_link_libraries(abisa_tx PUBLIC abisa_core)

# liblc3 (Apache-2.0) from the SDK, compiled read-only for the host: the test
# signal check here and the simulator (sim.cmake links lc3_host too). It is
# third-party code, so it is built without our warnings and sanitizers.
if(NOT ABISA_LC3_DIR)
  if(DEFINED ENV{NCS_DIR})
    set(ABISA_LC3_DIR "$ENV{NCS_DIR}/modules/lib/liblc3")
  else()
    set(ABISA_LC3_DIR "${ABISA_ROOT}/../modules/lib/liblc3")
  endif()
endif()
if(EXISTS "${ABISA_LC3_DIR}/src/lc3.c")
  message(STATUS "Using liblc3 from ${ABISA_LC3_DIR}")
  add_library(lc3_host STATIC
    ${ABISA_LC3_DIR}/src/attdet.c
    ${ABISA_LC3_DIR}/src/bits.c
    ${ABISA_LC3_DIR}/src/bwdet.c
    ${ABISA_LC3_DIR}/src/energy.c
    ${ABISA_LC3_DIR}/src/lc3.c
    ${ABISA_LC3_DIR}/src/ltpf.c
    ${ABISA_LC3_DIR}/src/mdct.c
    ${ABISA_LC3_DIR}/src/plc.c
    ${ABISA_LC3_DIR}/src/sns.c
    ${ABISA_LC3_DIR}/src/spec.c
    ${ABISA_LC3_DIR}/src/tables.c
    ${ABISA_LC3_DIR}/src/tns.c
  )
  target_include_directories(lc3_host PUBLIC ${ABISA_LC3_DIR}/include)
  set_target_properties(lc3_host PROPERTIES C_STANDARD 11 C_EXTENSIONS OFF)
  target_compile_options(lc3_host PRIVATE -w -O2 -ffast-math -fno-sanitize=all)
  target_link_libraries(lc3_host PUBLIC m)
else()
  message(STATUS
    "liblc3 not found at ${ABISA_LC3_DIR}; skipping lc3_host, test_signal, "
    "test_audio, and abisa_sim (set NCS_DIR or -DABISA_LC3_DIR=<path> to enable)")
endif()

add_executable(test_tx test_tx.c)
target_include_directories(test_tx PRIVATE ${ABISA_LOGIC_DIR}/src)
target_link_libraries(test_tx abisa_harness abisa_tx abisa_crypto_openssl abisa_core)
add_test(NAME test_tx COMMAND test_tx)

if(TARGET lc3_host)
  add_executable(test_signal test_signal.c)
  target_link_libraries(test_signal abisa_harness abisa_tx lc3_host)
  add_test(NAME test_signal COMMAND test_signal)
  set_tests_properties(test_signal PROPERTIES TIMEOUT 600)
endif()
