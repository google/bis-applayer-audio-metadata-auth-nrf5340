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
# Receiver logic: the BASS earbud gate (logic/src/abisa_gate.c) and its test
# against a fake BASS server. Included by CMakeLists.txt.

set(ABISA_GATE_LOGIC_DIR ${ABISA_ROOT}/logic)

add_library(abisa_gate STATIC ${ABISA_GATE_LOGIC_DIR}/src/abisa_gate.c)
target_include_directories(abisa_gate PUBLIC ${ABISA_GATE_LOGIC_DIR}/include)

add_executable(test_gate ${CMAKE_CURRENT_LIST_DIR}/test_gate.c)
target_link_libraries(test_gate abisa_harness abisa_gate)
add_test(NAME test_gate COMMAND test_gate)

# The PA watch (logic/src/abisa_pawatch.c): octets of the periodic advertising
# that change when they shouldn't.
add_library(abisa_pawatch STATIC ${ABISA_GATE_LOGIC_DIR}/src/abisa_pawatch.c)
target_include_directories(abisa_pawatch PUBLIC ${ABISA_GATE_LOGIC_DIR}/include)
target_link_libraries(abisa_pawatch PUBLIC abisa_core)

add_executable(test_pawatch ${CMAKE_CURRENT_LIST_DIR}/test_pawatch.c)
target_link_libraries(test_pawatch abisa_harness abisa_pawatch)
add_test(NAME test_pawatch COMMAND test_pawatch)

add_library(abisa_rxlog STATIC ${ABISA_GATE_LOGIC_DIR}/src/abisa_rxlog.c)
target_include_directories(abisa_rxlog PUBLIC ${ABISA_GATE_LOGIC_DIR}/include)
target_link_libraries(abisa_rxlog PUBLIC abisa_core)

add_executable(test_rxlog ${CMAKE_CURRENT_LIST_DIR}/test_rxlog.c)
target_link_libraries(test_rxlog abisa_harness abisa_rxlog abisa_crypto_openssl abisa_core)
add_test(NAME test_rxlog COMMAND test_rxlog)

# The receiver's USB audio: codec configuration and SDU sequencing, the
# earbud model, and the PCM ring and reader (logic/src/abisa_audio_in.c,
# abisa_earbud.c, abisa_pcm.c), with liblc3 decoding through them.
add_library(abisa_audio STATIC
  ${ABISA_GATE_LOGIC_DIR}/src/abisa_audio_in.c
  ${ABISA_GATE_LOGIC_DIR}/src/abisa_earbud.c
  ${ABISA_GATE_LOGIC_DIR}/src/abisa_pcm.c
)
target_include_directories(abisa_audio PUBLIC ${ABISA_GATE_LOGIC_DIR}/include)
target_link_libraries(abisa_audio PUBLIC m)

if(TARGET lc3_host)
  add_executable(test_audio ${CMAKE_CURRENT_LIST_DIR}/test_audio.c)
  target_link_libraries(test_audio abisa_harness abisa_audio lc3_host)
  add_test(NAME test_audio COMMAND test_audio)
endif()
