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
    ${ABISA_SIM_DIR}/sim_oracle.c
    ${ABISA_SIM_DIR}/sim_audio.c
  )
  target_include_directories(abisa_sim PRIVATE ${ABISA_SIM_DIR})
  target_compile_definitions(abisa_sim PRIVATE SIM_HAVE_GATE=1)
  target_link_libraries(abisa_sim abisa_tx abisa_gate abisa_rxlog lc3_host abisa_crypto_openssl
                        abisa_core)

  # name, then abisa_sim arguments. The scenario suite runs once per payload
  # version: version 1 (AES-CMAC, the names without a prefix) and version 2
  # (salted SHA-256 and the coverage credit, the v2_ names).
  set(ABISA_SIM_SCENARIOS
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
  set(ABISA_SIM_SUITE)
  foreach(entry ${ABISA_SIM_SCENARIOS})
    string(REPLACE "|" ";" parts "${entry}")
    list(GET parts 0 name)
    list(GET parts 1 args)
    list(APPEND ABISA_SIM_SUITE "${name}|--proto 1 ${args}" "v2_${name}|--proto 2 ${args}")
  endforeach()
  # Version 2 only:
  # - silence, where every window holds the same frames;
  # - the receiver that gets events without a frame as lost ones, as the
  #   SoftDevice Controller reports them (--null-lost);
  # - assistants told to take one version only (--accept);
  # - the coverage credit's scripted checks C1..C9 (credit);
  # - a bit error rate at PA intervals of 100ms (2 copies of each 200ms payload:
  #   the credit runs out now and then) and 50ms (4 copies: it never does).
  list(APPEND ABISA_SIM_SUITE
    "v2_clean_silence_nrf|--proto 2 --scenario clean --signal silence --minutes 2"
    "v2_soak_silence_nrf|--proto 2 --scenario soak --signal silence --minutes 3 --seed 4"
    "v2_soak_pattern_sdc|--proto 2 --scenario soak --signal pattern --sdc --minutes 3 --seed 5"
    "v2_clean_null_lost|--proto 2 --scenario clean --sdc --null-lost --minutes 2"
    "v2_benign_null_lost|--proto 2 --scenario benign --sdc --null-lost --minutes 3"
    "v2_soak_null_lost|--proto 2 --scenario soak --sdc --null-lost --minutes 3 --seed 6"
    "v2_faults_null_lost|--proto 2 --scenario faults --sdc --null-lost --minutes 3 --seed 7"
    "v2_clean_accept_v2_only|--proto 2 --accept 2 --scenario clean --minutes 2"
    "v2_lossy_accept_v1_only|--proto 2 --accept 1 --scenario lossy --minutes 1"
    "lossy_accept_v2_only|--proto 1 --accept 2 --scenario lossy --minutes 1"
    "v2_clean_pa50|--proto 2 --scenario clean --pa-ms 50 --minutes 2"
    "v2_faults_pa50|--proto 2 --scenario faults --pa-ms 50 --minutes 3 --seed 8"
    "v2_credit|--scenario credit --minutes 1.2"
    "v2_credit_sdc|--scenario credit --sdc --minutes 1.2 --seed 5"
    "v2_credit_pa50|--scenario credit --pa-ms 50 --minutes 1.2 --seed 9"
    "v2_ber_1e-4_pa100|--scenario ber --ber 1e-4 --pa-ms 100 --minutes 5 --credit-deauths 0,0"
    "v2_ber_5e-4_pa100|--scenario ber --ber 5e-4 --pa-ms 100 --minutes 5 --credit-deauths 1,1000"
    "v2_ber_5e-4_pa50|--scenario ber --ber 5e-4 --pa-ms 50 --minutes 5 --credit-deauths 0,0"
  )
  option(ABISA_SIM_LONG "Add the long simulator runs to ctest" OFF)
  if(ABISA_SIM_LONG)
    foreach(proto 1 2)
      if(proto EQUAL 1)
        set(pre "")
      else()
        set(pre "v2_")
      endif()
      foreach(sig varied tone silence pattern)
        foreach(prof nrf pa110)
          list(APPEND ABISA_SIM_SUITE
            "${pre}long_soak_${sig}_${prof}|--proto ${proto} --scenario soak --signal ${sig} --profile ${prof} --minutes 20"
            "${pre}long_clean_${sig}_${prof}|--proto ${proto} --scenario clean --signal ${sig} --profile ${prof} --minutes 20")
        endforeach()
      endforeach()
      list(APPEND ABISA_SIM_SUITE
        "${pre}long_faults_varied_nrf|--proto ${proto} --scenario faults --minutes 90 --seed 11"
        "${pre}long_faults_varied_pa110|--proto ${proto} --scenario faults --profile pa110 --minutes 90 --seed 12"
        "${pre}long_benign_varied_nrf|--proto ${proto} --scenario benign --minutes 30 --seed 13"
        "${pre}long_join_varied_pa110|--proto ${proto} --scenario join --profile pa110 --minutes 20 --seed 14")
    endforeach()
    list(APPEND ABISA_SIM_SUITE
      "v2_long_soak_null_lost|--proto 2 --scenario soak --sdc --null-lost --minutes 20 --seed 15"
      "v2_long_faults_null_lost|--proto 2 --scenario faults --sdc --null-lost --minutes 60 --seed 16"
      "v2_long_ber_3e-4_pa100|--scenario ber --ber 3e-4 --pa-ms 100 --minutes 30"
      "v2_long_ber_3e-4_pa50|--scenario ber --ber 3e-4 --pa-ms 50 --minutes 30 --credit-deauths 0,0")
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
