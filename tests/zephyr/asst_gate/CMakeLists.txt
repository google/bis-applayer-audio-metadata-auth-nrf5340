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

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(abisa_test_asst_gate)

get_filename_component(ABISA_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)

target_sources(app PRIVATE
  src/main.c
  src/stubs.c
  ${ABISA_ROOT}/apps/assistant/src/gate.c
  ${ABISA_ROOT}/logic/src/abisa_gate.c
)

target_compile_definitions(app PRIVATE
  CONFIG_BT_BAP_BASS_MAX_SUBGROUPS=1
  CONFIG_BT_SMP=1
)

target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_LIST_DIR}/src
  ${ABISA_ROOT}/apps/assistant/src
  ${ABISA_ROOT}/apps/common/include
  ${ABISA_ROOT}/core/crypto
  ${ABISA_ROOT}/core/include
  ${ABISA_ROOT}/logic/include
)
