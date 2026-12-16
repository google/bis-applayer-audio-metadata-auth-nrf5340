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
# abisa broadcaster: an LE Audio broadcast source whose periodic advertising
# carries ABISA payloads over its own LC3 frames, with fault injection.

cmake_minimum_required(VERSION 3.20.0)

include(${CMAKE_CURRENT_LIST_DIR}/../common/common.cmake)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(abisa_broadcaster)

target_sources(app PRIVATE
  src/main.c
  src/audio_tx.c
  src/pa_interval.c
  src/pa_writer.c
  src/radio.c
  src/shell_tx.c
  src/tx_power.c
  ${ABISA_ROOT}/logic/src/abisa_tx.c
  ${ABISA_ROOT}/logic/src/abisa_tx_faults.c
  ${ABISA_ROOT}/logic/src/abisa_tx_pa.c
  ${ABISA_ROOT}/logic/src/abisa_signal.c
)
target_include_directories(app PRIVATE src ${ABISA_ROOT}/logic/src)
abisa_common_add_sources(app)
if(CONFIG_ABISA_TX_RESUME)
  target_sources(app PRIVATE src/resume.c)
endif()

# liblc3 from the SDK (see common.cmake).
abisa_common_add_liblc3(app)
