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
# liblc3 (Apache-2.0) from the SDK, read-only, compiled into the app rather
# than through CONFIG_LIBLC3: that module puts liblc3/src on every target's
# include path, where its common.h shadows the one nrf_security's PSA driver
# wrappers include, and the crypto library fails to build. Included by
# common.cmake, and on its own by apps without the ABISA core (apps/earbud).
# Call abisa_common_add_liblc3(app) after find_package(Zephyr).

function(abisa_common_add_liblc3 target)
  set(lc3_dir ${ZEPHYR_LIBLC3_MODULE_DIR})
  set(lc3_sources
    ${lc3_dir}/src/attdet.c
    ${lc3_dir}/src/bits.c
    ${lc3_dir}/src/bwdet.c
    ${lc3_dir}/src/energy.c
    ${lc3_dir}/src/lc3.c
    ${lc3_dir}/src/ltpf.c
    ${lc3_dir}/src/mdct.c
    ${lc3_dir}/src/plc.c
    ${lc3_dir}/src/sns.c
    ${lc3_dir}/src/spec.c
    ${lc3_dir}/src/tables.c
    ${lc3_dir}/src/tns.c
  )
  target_sources(${target} PRIVATE ${lc3_sources})
  # The flags of Zephyr's own liblc3 module.
  set_source_files_properties(${lc3_sources} PROPERTIES
    COMPILE_OPTIONS "-O3;-std=c11;-ffast-math;-Wno-array-bounds")
  target_include_directories(${target} PRIVATE ${lc3_dir}/include)
endfunction()
