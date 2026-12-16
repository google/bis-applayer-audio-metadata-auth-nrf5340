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

cmake_minimum_required(VERSION 3.20.0)

include(${CMAKE_CURRENT_LIST_DIR}/../common/common.cmake)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(abisa_assistant)

target_sources(app PRIVATE
  src/main.c
  src/sync.c
  src/asst_pipe.c
  src/gate.c
  src/shell_asst.c
  ${ABISA_ROOT}/logic/src/abisa_rxlog.c
  ${ABISA_ROOT}/logic/src/abisa_pawatch.c
)
if(CONFIG_ABISA_ASST_GATE)
  target_sources(app PRIVATE ${ABISA_ROOT}/logic/src/abisa_gate.c)
endif()
if(CONFIG_ABISA_ASST_USB_AUDIO)
  target_sources(app PRIVATE
    src/audio_out.c
    ${ABISA_ROOT}/logic/src/abisa_audio_in.c
    ${ABISA_ROOT}/logic/src/abisa_earbud.c
    ${ABISA_ROOT}/logic/src/abisa_pcm.c
  )
  abisa_common_add_liblc3(app)
endif()
target_include_directories(app PRIVATE src)
abisa_common_add_sources(app)
