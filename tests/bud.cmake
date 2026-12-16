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
# Earbud logic: the BASS-driven Broadcast Sink controller of apps/earbud
# (logic/src/abisa_bud.c), alone and end to end with the receiver's gate
# (logic/src/abisa_gate.c). Included by CMakeLists.txt.

set(ABISA_BUD_LOGIC_DIR ${ABISA_ROOT}/logic)

add_library(abisa_bud STATIC ${ABISA_BUD_LOGIC_DIR}/src/abisa_bud.c)
target_include_directories(abisa_bud PUBLIC ${ABISA_BUD_LOGIC_DIR}/include)

if(NOT TARGET abisa_gate)
  add_library(abisa_gate STATIC ${ABISA_BUD_LOGIC_DIR}/src/abisa_gate.c)
  target_include_directories(abisa_gate PUBLIC ${ABISA_BUD_LOGIC_DIR}/include)
endif()

add_executable(test_bud ${CMAKE_CURRENT_LIST_DIR}/test_bud.c)
target_link_libraries(test_bud abisa_harness abisa_bud abisa_gate)
add_test(NAME test_bud COMMAND test_bud)
