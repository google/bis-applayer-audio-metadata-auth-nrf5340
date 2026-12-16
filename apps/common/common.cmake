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
# Shared pieces of the ABISA apps. In an app's CMakeLists.txt:
#   include(${CMAKE_CURRENT_LIST_DIR}/../common/common.cmake)   # before find_package(Zephyr)
#   ...find_package(Zephyr)...
#   abisa_common_add_sources(app)

set(ABISA_APP_COMMON_DIR ${CMAKE_CURRENT_LIST_DIR})
set(ABISA_ROOT ${ABISA_APP_COMMON_DIR}/../..)
list(APPEND EXTRA_CONF_FILE ${ABISA_APP_COMMON_DIR}/abisa_common.conf)

function(abisa_common_add_sources target)
  include(${ABISA_ROOT}/core/core.cmake)
  target_sources(${target} PRIVATE
    ${ABISA_CORE_SOURCES}
    ${ABISA_CRYPTO_PSA_SOURCES}
    ${ABISA_APP_COMMON_DIR}/src/abisa_common.c
  )
  target_include_directories(${target} PRIVATE
    ${ABISA_CORE_INCLUDE_DIRS}
    ${ABISA_CRYPTO_INCLUDE_DIRS}
    ${ABISA_APP_COMMON_DIR}/include
    ${ABISA_ROOT}/logic/include
  )
endfunction()

# abisa_common_add_liblc3(target): liblc3 from the SDK (liblc3.cmake).
include(${ABISA_APP_COMMON_DIR}/liblc3.cmake)
