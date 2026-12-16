# Verifier design notes

How the assistant verifier core (`core/src/abisa_verifier.c`, `core/src/abisa_track.c`) separates
**tampering** from **can't verify**, tested by `tests/test_verifier.c`, `tests/test_adversarial.c`,
and `sim/` (`tests/sim.cmake`). Add a test for any rule change.

## Principle

A hash verdict is **tampering** only when no combination of benign events explains what arrived.
Everything else is **can't verify** with a reason. Benign events are:

- radio loss;

- slips of 1–2 frames (sometimes 2 close together);

- audio gaps (suspends) with the partial payload dropped;

- lost or unwritten payloads (counter jumps);

- hashing off;

- stale or repeated payloads and assistant resyncs;

- repetitive audio (silence, steady tones, short loops) where slips/shifts can hide.

## Data

- **Slots.** ISO SDUs index by unwrapped 16-bit sequence number checked against SDU timestamps; a
  jump starts a new epoch and segment break.

- **Slot status.** Each slot/BIS is `VALID`, `EMPTY` (0-length), `LOST`, or `UNKNOWN`; a slot is a
  "frame" if any BIS is `VALID`. SoftDevice Controller and Zephyr LL report pause/NULL events
  differently — `asst_pipe.c` normalizes pause/NULL events (`BT_ISO_FLAGS_LOST` or
  `BT_ISO_FLAGS_ERROR`) to `LOST`, while explicit 0-length valid SDUs (`BT_ISO_FLAGS_VALID`,
  `len == 0`) map to `ABISA_SDU_EMPTY`
  ([nRF_Zephyr_BIS_pause_behavior.md](nRF_Zephyr_BIS_pause_behavior.md)).

- **Window hashes.** `H[s]` is the ABISA hash of slots `s..s+4`, computed once all 5 are `VALID`
  (512-slot history).

- **Window positions.** Window `k` (`counter × N + window`) sits at `base + 5k + shift`.

- **Time.** `now_us` is monotonic; differences saturate and PA-miss / slot-advance steps are bounded
  so extreme clock jumps can't overflow.

## Payload intake (`abisa_rx_pa`)

1. **Parse.** Find, then parse. Rejected ADs suppress immediate duplicate alerts for the same
   repeated payload and rejection class; placeholder, missing ABISA AD, or `Version != 1` mark a
   segment break with no alert (placeholders match `82 + 4k` octets, `1 ≤ k ≤ 43`).

2. **Repeat.** A byte-identical copy of the newest payload only feeds the frozen-PA check.

3. **Signature, then Broadcast ID.** Signature checks run 1st (an unsigned `Broadcast_ID` proves
   nothing), then `B` vs BASE.

4. **Replay memory.** Tracks up to 4 Broadcast IDs (forgotten after 12 h idle) and the last 32
   signatures. The newest accepted payload is a repeat, never a replay. A superseded signature or
   older timestamp is a **replay**; an unseen signature with a non-advancing counter at `ts >= last`
   is a broadcaster restart (`counter_back`, new segment).

5. **Frozen PA.** Alerts if repeats continue past `1 payload period + 2 PA intervals + 200ms`
   (about `600ms`) from the newest covered frame. Uses a distinctive placement unless it sits > `2 PA
   intervals + 6` slots earlier than the lag bound, so periodic audio doesn't look frozen.

## Placement

- **Acquisition (unaligned or after a break):**

  - Searches `[t_rx − lag − (PA interval + 5) − widen, t_rx − lag + 8]` with lag, or
    `[t_rx − 6 PA intervals − widen, t_rx + 8]` without lag (`widen` covers up to 2 missed PA
    events). If the lag window's frames arrived but nothing matches, searches the wide window too
    (`lag_mismatch`).

  - Needs ≥ 1 match and 0 tamper verdicts; merges identical end-alignments keeping fewer slips;
    runs the trellis only at matching shifts (keeps `alter45` cheap on nRF5340).

  - **1 candidate with a distinctive match locks**; multiple candidates stay as hypotheses (a hash
    is `OK` only if every hypothesis agrees).

- **Tracking:** Runs the trellis from the last final window through the new payload.

  - **Re-anchoring requires a contradiction** (tamper, pending mismatch, `SLIP`, or `GAP`). Pure
    loss bursts keep the prediction.

  - From an anchored alignment, jumps classify as slip, gap, missing frames, or extra frames
    (preferring benign, then soft-lag, then distinctive, then smallest jump). A benign gap needs
    `< 5N` extra frames plus a matching run of empty/lost slots (or missing PA reports).

  - Missing/extra frames report only on a distinctive match. Repetitive matches re-acquire while
    remembering the old anchor for 10 s so removals during repetitive audio are caught once varied
    audio returns.

  - **Tentative placements** (wide-window fallback or outside soft lag): hold no anchor and close
    provisional `OK`s as `UNRESOLVED`. They confirm via a lag-window hit, a distinctive anchor
    (which re-judges unanchored payloads), or 3 consecutive full distinctive matches.

  - **Soft lag:** Learns delay across the last 8 confirmed placements and persists across gaps and
    segment breaks to prune lag-absent candidates.

  - **No dodging:** Refuses to jump onto a nearby repetitive-only candidate to hide a tamper
    verdict. Drops unanchored mismatching hypotheses once another zero-tamper hypothesis matches
    distinctively.

  - **Start over:** Re-acquires fresh if unanchored with no match or if the trellis exceeds 64
    windows.

  - **Sustained alteration:** While locked, a payload matching nowhere with ≥ 2 received mismatching
    windows flags `ALTERED` immediately.

  - **Unplaceable:** 2 unplaceable acquisitions in a row (with all covered frames received) raise
    `UNPLACEABLE`.

## Distinctiveness

Over the 13 trellis shifts (`−6..+6`), a match is **distinctive** when:

- it matches at exactly 1 shift;

- frames are present at all 13 shifts;

- ≥ 6 of the other 12 shifts mismatch (all 12 if adjacent windows hashed the same content).

Only distinctive matches confirm early slips, finalize path-dependent verdicts, and anchor a
hypothesis. Uniform payloads collapse to the lag-nearest unanchored candidate.

**Hidden slips:** After repetitive audio, the trellis may start up to `max_slip` earlier (or later
by observed non-frame slots), costing `ceil(|d| / max_slip)` slips, only where the shifted slot
hashes identically to the reference slot.

## The trellis

- **Transitions (shift change `d`):**

  - `d = 0`: free.

  - `−2 ≤ d ≤ −1`: early slip (may excuse the window before; `d = −2` also the window after, never
    in repetitive audio or on window 0 during acquisition).

  - `d ≥ 1`: late slip if ≥ `d` non-frame slots lie in `[window k−1, window k)` (costs 1 slip for
    `d ≤ 2`, 2 beyond).

  - Positive `d` at a payload boundary with ≥ 1 empty/lost slot and `d - gap_nonframe < 5N` → audio
    gap; with ≥ 2 missed PA reports → possible hash-off (requires distinctive confirmation like an
    early slip).

  - Anything else: positive `d` = extra frames, `d < −2` = missing frames (tamper).

- **Confirmation:** Early slips must be confirmed by a later distinctive match before another early
  slip (late slips and gaps need none). Unconfirmed excuses at run end cost like tamper verdicts.

- **Muted frames:** `> max_slip` empty slots inside a window whose neighbors match distinctively at
  the same shift → tamper.

- **Cost order:** Tamper verdicts → pending last-window mismatch → slips → distance from reference
  shift.

- **Finality:** `OK` and receive-only verdicts (`loss`, `gap`, `no frames`) finalize once a later
  window matches; path-dependent verdicts wait for a distinctive match (or committed tamper).
  Anything open at `next payload due + 400ms` closes as `UNRESOLVED` (keeping alerts already raised).

## Known limits

- **Repetitive audio hides frame faults:** Steady tones and silence stay `AMBIGUOUS` until varied
  audio returns; alterations catch only when 1 alignment is anchored.

- **2 early slips with no complete window between them** read like 3–4 missing frames (`tamper`,
  `adv_limit_two_early_slips_no_window_between`).

- **Losses next to a slip / tampering:** 2 slips within about `100ms` with a lost window between them
  look like missing frames; a tampered window next to a slip-shaped shift whose confirmation is
  lost is excused.

- **No long-term slip budget:** Slip-shaped alterations spread over time are excused (`slip_anomaly`
  warns at > 2 slips/s).

- **Boundary & pause edge cases:** An altered last window followed by ≥ `350ms` PA loss or ≥ `600ms`
  pause closes `UNRESOLVED` (`adv_miss_alter_before_silence`). Extra frames at a payload boundary
  next to an empty/lost slot read as a gap (`adv_miss_extra_frames_behind_lost_sdu`). Extra frames
  at join read as "can't verify". Skipping 3 frames next to silence is absorbed by hidden + early
  slip (`adv_miss_skip3_next_to_silence`).

- **Post-join / periodic breaks:** Full alteration right after a join in silence alerts after
  `0.85–1.65 s` (2 unplaceable payloads). After a segment break in periodic audio, 3+ altered
  payloads can confirm a period-early placement (`adv_miss_alter_after_segment_break_periodic`).
  Hidden-slip allowance has 1 false OK in steady tone (`adv_robust_no_false_ok` scenario 2 phase
  16).

- **Tracked adversarial probes (`tests/test_adversarial.c`):** 41 `open_finding` probes are tracked
  in `tests/review.cmake` (gated out of default CI with `ctest -LE open_finding`). Representative
  open false-alert cases are early slip at burst end (`adv_fa_burst_early_slip_at_burst_end`), short
  suspend in silence (`adv_fa_burst_short_suspend_in_silence`), and lag overstated by 54+ frames
  (`adv_fa_frozen_with_overstated_lag`). Representative open miss cases are a lost SDU excusing an
  adjacent alteration (`adv_miss_alter_next_to_lost_sdu`) and muted frames caught only in middle
  windows.

- **Memory:** `struct abisa_verifier` uses about 52 KB on Cortex-M33 (mostly trellis scratch).
