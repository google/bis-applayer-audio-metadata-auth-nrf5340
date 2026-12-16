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
# Adversarial review tests of the receiver's verifier (tests/test_adversarial.c).
# Each test is its own ctest entry, adv_<name>, so a failing entry names the
# finding:
#   adv_fa_*    benign streams that raise alerts (false alarms);
#   adv_miss_*  tampering that raises no alert;
#   adv_robust_* garbage inputs (UBSan halts on the first error);
#   adv_ok_*    probes that pass: the ground already covered;
#   adv_limit_* documented known limits (they pass while the limit holds as documented).
# Open findings carry the CTest label "open_finding" so the default passing gate
# (`ctest -LE open_finding`) includes adv_ok_*, adv_limit_*, and the passing
# adv_robust_* UBSan tests while tracking open findings under `ctest -L open_finding`.
# Exploration sweeps and a scenario CLI:
#   test_adversarial sweep_pairs | sweep_single | sweep_suspend | sweep_lag | sweep_tone |
#                    sweep_burst | sweep_attack | sweep_attack3 | sweep_attack4 |
#                    sweep_soft | sweep_tent | sweep_keep | sweep_gap |
#                    sweep_r6a | sweep_r6b | sweep_r6c | sweep_r6d
#   test_adversarial scen key=value ... fx=<kind>,<slot>,<arg> [-v]

add_executable(test_adversarial ${CMAKE_CURRENT_LIST_DIR}/test_adversarial.c)
target_link_libraries(test_adversarial abisa_harness abisa_crypto_openssl abisa_core)

set(ABISA_ADV_OPEN
  fa_two_late_slips_50ms
  fa_late_then_early_slip_50ms
  fa_early_then_late_slip_50ms
  fa_short_suspend
  fa_suspend_null_events_lost
  fa_late_slip_in_silence
  fa_join_in_silence
  fa_lag_overstated
  fa_lag_understated
  fa_restart_same_second
  fa_rejoin_same_payload
  fa_burst_early_slip_at_burst_end
  fa_burst_two_early_slips_300ms
  fa_burst_short_suspend_in_silence
  fa_frozen_with_overstated_lag
  miss_alter_next_to_lost_sdu
  miss_alter_after_lost_sdu_in_silence
  miss_extra_frames_behind_lost_sdu
  miss_alter_before_silence
  miss_skip3_next_to_silence
  miss_skip_during_pa_outage_in_burst
  miss_alter_after_segment_break_periodic
  miss_sustained_alteration
  miss_tamper_while_ambiguous
  miss_alter_in_tone
  miss_alter_in_silence_locked
  miss_muted_hashed_frames
  miss_alter_last_window_pa_gap
  miss_alterations_disguised_as_slips
  miss_extra_frames_in_tone
  fa_short_gap_then_slip
  fa_stuck_tentative_after_break
  fa_soft_lag_after_delay_change
  fa_late_pa_update_burst
  miss_three_in_a_row_confirms_copy
  miss_extra_frames_behind_jam
  miss_altered_first_frame_after_break
  miss_alter_while_ambiguous_lag_absent
  miss_alter_after_gap_and_break_lag_absent
  fa_period_late_lock_lag_absent
  robust_no_false_ok
)

set(ABISA_ADV_GATE
  limit_two_early_slips_no_window_between
  ok_single_slips_all_phases
  ok_slip_pairs_100ms
  ok_pa_110ms_losses
  ok_counter_and_seq_wrap
  ok_bis2_lost
  ok_bursts
  ok_high_pa_loss_and_delay
  ok_history_wrap_and_epoch
  ok_hash_off_near_slips
  ok_long_suspend_and_restart
  ok_slips_after_join_and_patterns
  ok_detections
  robust_garbage
  robust_clock_jumps
  robust_int64_clock_extremes
)

foreach(t ${ABISA_ADV_OPEN})
  add_test(NAME adv_${t} COMMAND test_adversarial ${t})
  set_tests_properties(adv_${t} PROPERTIES
    LABELS "open_finding"
    ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
endforeach()

foreach(t ${ABISA_ADV_GATE})
  add_test(NAME adv_${t} COMMAND test_adversarial ${t})
  set_tests_properties(adv_${t} PROPERTIES
    ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
endforeach()
