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
# abisa earbud: an LE Audio Broadcast Sink with a BASS server (Scan Delegator)
# that a Broadcast Assistant, such as the abisa assistant's earbud gate, drives.
# It knows nothing about ABISA, so it doesn't use the ABISA core or crypto.

cmake_minimum_required(VERSION 3.20.0)

set(ABISA_ROOT ${CMAKE_CURRENT_LIST_DIR}/../..)
include(${CMAKE_CURRENT_LIST_DIR}/../common/liblc3.cmake)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(abisa_earbud)

target_sources(app PRIVATE
  src/main.c
  src/bud.c
  src/audio.c
  src/shell_eb.c
  ${ABISA_ROOT}/logic/src/abisa_bud.c
  ${ABISA_ROOT}/logic/src/abisa_audio_in.c
  ${ABISA_ROOT}/logic/src/abisa_pcm.c
)
target_include_directories(app PRIVATE src ${ABISA_ROOT}/logic/include)
abisa_common_add_liblc3(app)
