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
# Host tests of the ABISA core (from the repository root):
#   cmake -S tests -B build_host -G Ninja
#   ninja -C build_host
#   ctest --test-dir build_host -LE open_finding --output-on-failure

cmake_minimum_required(VERSION 3.20)
project(abisa_host_tests C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

find_package(OpenSSL 3 REQUIRED)

set(ABISA_ROOT ${CMAKE_CURRENT_LIST_DIR}/..)
include(${ABISA_ROOT}/core/core.cmake)

add_compile_options(-Wall -Wextra -Werror -Wshadow -Wpointer-arith -Wstrict-prototypes
                    -Wmissing-prototypes -Wvla)
option(ABISA_SANITIZE "Build with AddressSanitizer and UBSan" ON)
if(ABISA_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

set(ABISA_COMPANY_ID "" CACHE STRING
    "Override Bluetooth SIG Company ID in Manufacturer Specific Data (default 0xFFFF)")
if(ABISA_COMPANY_ID)
  add_compile_definitions(ABISA_COMPANY_ID=${ABISA_COMPANY_ID})
endif()

add_library(abisa_core STATIC ${ABISA_CORE_SOURCES})
target_include_directories(abisa_core PUBLIC ${ABISA_CORE_INCLUDE_DIRS})

add_library(abisa_crypto_openssl STATIC ${ABISA_CRYPTO_OPENSSL_SOURCES})
target_include_directories(abisa_crypto_openssl PUBLIC ${ABISA_CRYPTO_INCLUDE_DIRS})
target_link_libraries(abisa_crypto_openssl PUBLIC abisa_core OpenSSL::Crypto)

add_library(abisa_harness STATIC harness.c)

enable_testing()
foreach(t test_wire test_crypto test_builder test_verifier test_verifier2 test_vectors)
  add_executable(${t} ${t}.c)
  target_link_libraries(${t} abisa_harness abisa_crypto_openssl abisa_core)
  add_test(NAME ${t} COMMAND ${t})
endforeach()

# Further groups live in their own files, so that several people can add tests at
# once: tx.cmake (broadcaster engine, test signal, liblc3 for the host), rx.cmake
# (receiver logic, gate), bud.cmake (earbud logic), sim.cmake (simulator),
# review.cmake (adversarial tests). Each is optional.
foreach(part tx rx bud sim review tools)
  include(${CMAKE_CURRENT_LIST_DIR}/${part}.cmake OPTIONAL)
endforeach()
