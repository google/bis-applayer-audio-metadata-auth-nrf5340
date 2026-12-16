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
# The end-to-end simulator (sim/, the abisa_sim CLI) and its scenario suite.
# Needs the targets from tx.cmake (abisa_tx, lc3_host) and rx.cmake (abisa_gate).
#   ctest --test-dir bis-applayer-audio-metadata-auth-nrf5340/build_host -R sim_     the default suite (about a minute)
#   cmake ... -DABISA_SIM_LONG=ON                     adds the 20-minute soaks and long fault runs

if(TARGET abisa_tx AND TARGET lc3_host AND TARGET abisa_gate)
  set(ABISA_SIM_DIR ${ABISA_ROOT}/sim)

  if(NOT TARGET abisa_rxlog)
    add_library(abisa_rxlog STATIC ${ABISA_ROOT}/logic/src/abisa_rxlog.c)
    target_include_directories(abisa_rxlog PUBLIC ${ABISA_ROOT}/logic/include)
    target_link_libraries(abisa_rxlog PUBLIC abisa_core)
  endif()

  add_executable(abisa_sim
    ${ABISA_SIM_DIR}/sim_main.c
    ${ABISA_SIM_DIR}/sim_world.c
    ${ABISA_SIM_DIR}/sim_score.c
    ${ABISA_SIM_DIR}/sim_audio.c
  )
  target_include_directories(abisa_sim PRIVATE ${ABISA_SIM_DIR})
  target_compile_definitions(abisa_sim PRIVATE SIM_HAVE_GATE=1)
  target_link_libraries(abisa_sim abisa_tx abisa_gate abisa_rxlog lc3_host abisa_crypto_openssl
                        abisa_core)

  # name, then abisa_sim arguments
  set(ABISA_SIM_SUITE
    "clean_varied_nrf|--scenario clean --minutes 3"
    "clean_pattern_pa110|--scenario clean --signal pattern --profile pa110 --minutes 2"
    "clean_tone_nrf|--scenario clean --signal tone --minutes 1"
    "soak_varied_nrf|--scenario soak --minutes 4"
    "soak_varied_pa110|--scenario soak --profile pa110 --minutes 3 --seed 2"
    "faults_varied_nrf|--scenario faults --minutes 4"
    "faults_varied_pa110|--scenario faults --profile pa110 --minutes 3 --seed 3"
    "faults_tone_nrf|--scenario faults --signal tone --minutes 2"
    "benign_varied_nrf|--scenario benign --minutes 3"
    "join_varied_nrf|--scenario join --minutes 3"
    "lossy_varied_nrf|--scenario lossy --minutes 2"
    "clean_sdc|--scenario clean --sdc --minutes 2"
    "benign_sdc|--scenario benign --sdc --minutes 2"
    "faults_sdc|--scenario faults --sdc --minutes 3"
  )
  option(ABISA_SIM_LONG "Add the long simulator runs to ctest" OFF)
  if(ABISA_SIM_LONG)
    foreach(sig varied tone silence pattern)
      foreach(prof nrf pa110)
        list(APPEND ABISA_SIM_SUITE
          "long_soak_${sig}_${prof}|--scenario soak --signal ${sig} --profile ${prof} --minutes 20"
          "long_clean_${sig}_${prof}|--scenario clean --signal ${sig} --profile ${prof} --minutes 20")
      endforeach()
    endforeach()
    list(APPEND ABISA_SIM_SUITE
      "long_faults_varied_nrf|--scenario faults --minutes 90 --seed 11"
      "long_faults_varied_pa110|--scenario faults --profile pa110 --minutes 90 --seed 12"
      "long_benign_varied_nrf|--scenario benign --minutes 30 --seed 13"
      "long_join_varied_pa110|--scenario join --profile pa110 --minutes 20 --seed 14")
  endif()

  foreach(entry ${ABISA_SIM_SUITE})
    string(REPLACE "|" ";" parts "${entry}")
    list(GET parts 0 name)
    list(GET parts 1 args)
    separate_arguments(args UNIX_COMMAND "${args}")
    add_test(NAME sim_${name} COMMAND abisa_sim ${args})
    set_tests_properties(sim_${name} PROPERTIES TIMEOUT 3600)
  endforeach()
endif()
