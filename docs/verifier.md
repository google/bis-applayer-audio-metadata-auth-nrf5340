# Verifier design notes

How the assistant verifier core (`core/src/abisa_verifier.c`, `core/src/abisa_track.c`,
`core/src/abisa_track2.c`) separates **tampering** from **can't verify**, tested by
`tests/test_verifier.c`, `tests/test_verifier2.c`, `tests/test_adversarial.c`, and `sim/`
(`tests/sim.cmake`). Add a test for any rule change.

Payload intake up to the signature and Broadcast ID checks is shared. From there the 2 payload
versions ([protocol.md](protocol.md)) run separate trackers: [Placement](#placement) through
[Known limits](#known-limits) describe version 1 (`abisa_track.c`), and
[Version 2](#version-2-abisa_track2c) describes version 2 with its coverage credit.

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
   repeated payload and rejection class; placeholder, missing ABISA AD, or a `Version` it doesn't
   take (neither 1 nor 2, or 1 of the 2 left out by `abisa_verifier_cfg.versions`) mark a segment
   break with no alert (placeholders match `82 + 4k` octets, `1 ≤ k ≤ 43`).

2. **Repeat.** A byte-identical copy of the newest payload only feeds the frozen-PA check.

3. **Signature, then Broadcast ID.** Signature checks run 1st (an unsigned `Broadcast_ID` proves
   nothing), then `B` vs BASE.

4. **Replay memory.** Tracks up to 4 Broadcast IDs per version (forgotten after 12 h idle).
   Version 1 keeps the last 32 signatures: the newest accepted payload is a repeat, never a replay;
   a superseded signature or older timestamp is a **replay**; an unseen signature with a
   non-advancing counter at `ts >= last` is a broadcaster restart (`counter_back`, new segment).
   Version 2 keeps the newest accepted (`Timestamp`, `Counter`) per signing key and follows the
   table in [protocol.md](protocol.md#51-replay-check).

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

## Version 2 (`abisa_track2.c`)

A version 2 hash covers 10 frames of 1 BIS and is salted with its payload's `Timestamp` and
`Counter`, the BIS, and the window index
([protocol.md](protocol.md#22-10-frame-window-hash-salted-sha-256)). 3 things follow:

- **No hash before its payload.** The verifier keeps the raw frames (128 slots, SDUs of up to 80
  octets) and hashes each window where it may sit once its payload arrives (results are remembered
  per payload, so no place is hashed twice).

- **A match is proof.** A hash that matches says which 10 frames the window holds, whatever else
  is uncertain. There is no "distinctive match" rule and no trellis.

- **Equal hashes say nothing about equal audio.** Silence and tones are recognized by comparing
  the raw frames.

### Intake

After the shared checks, the replay table decides: a replay alerts (`replay`), a duplicate air
copy only feeds the frozen-PA check, and a new payload waits for its frames. The 8-bit `Counter`
is extended to a running payload number; a lead of more than 1 logs `counter_jump`. When the stream
changes version (the broadcaster's `abisa proto`), the verifier logs `A INF kind=version`, breaks
the segment, and starts the other tracker.

A payload is judged once the frames it may cover have arrived, and at the latest `600ms` after it
came.

### Unanchored: after a join, a break, or a long outage

- **Where it looks:** Every place the payload's arrival time allows: the lag window when `Lag` is
  present, else (or when that window's frames arrived and nothing matched: `lag_mismatch`) the wide
  window of 6 PA intervals.

- **Silence-safe pruning:** A place is dropped only on a **definite mismatch**: 10 received frames
  whose hash differs. Lost frames never drop a place.

- **Whole payloads:** The `N` windows are placed as a chain. After a window that passed over lost
  slots, the next window is tried at each place it may then start.

- **Several fits:** The fit with the most matching hashes wins, then the one that continues the
  previous payload, then the one nearest to where the arrival time puts it.

- **Anchoring:** A payload that fits in exactly 1 place anchors the sequence (`locked`). One that
  fits in several (silence, a tone) is verified but leaves the alignment open (`ambiguous`), until
  a window is found that can sit nowhere else.

- **Fits nowhere, every frame received:** `stale` the 1st time (a payload from before the join),
  `UNPLACEABLE` (tamper) the 2nd time in a row.

### Anchored: Counter-locked slots

Window `g` (running payload number × `N` + window index) starts 10 frames after window `g − 1`
ends, so each payload has its 20-frame slot (`N = 2`).

- **What may move a window:** Only events that leave a trace on the receiver: an event without a
  frame (a late slip), or a pause, after which the broadcaster drops the payload it was building
  and starts a new one with the next frame. A lost slot may have been a frame or such an event, so
  every reading is tried (up to 16 readings and 24 places per window).

- **Verified:** The window's hash matches at 1 of its places on every BIS: `O`.

- **Altered:** Every place left for the window is a definite mismatch, and it is found nowhere
  else: `ALTERED` (tamper), raised at once.

- **Found elsewhere:** When a window mismatches where the anchor puts it, the payload is looked for
  around its place. Found with fewer frames in between than the windows in between hold: frames
  were taken out (`MISSING_FRAMES`). Found with more: frames were put in (`EXTRA_FRAMES`), unless a
  pause (with its dropped partial payload) or hashing switched off (missing PA reports) explains
  them (`gap`).

- **Elsewhere, exactly:** A window counts as moved only if no other place in range could hold the
  same frames. An unseen (lost) slot may stand for 1 of the window's frames only where the audio
  is seen to repeat within 16 slots, so a loss next to a window doesn't make it "possibly
  elsewhere", and repeating audio doesn't produce false `MISSING_FRAMES` or `EXTRA_FRAMES`.

- **Lost anchor:** After 3 payloads in a row that mismatch where the anchor puts them and aren't
  found elsewhere, the anchor is dropped (`unlocked`) and placement starts over.

Result letters: `O` verified, `X` tamper, `L` a frame of the window was lost or its place is
uncertain, `G` the window straddles a pause, `N` no frames, `P` unplaced.

### Coverage credit

The credit bounds how long audio may play without a verified hash
([protocol.md](protocol.md#52-coverage-credit)). The verifier accounts for every slot once, in the
order it plays, `10N + 2 PA intervals + 18` slots after it arrived (`580ms` at `N = 2` and a
`100ms` PA interval): by then the payload that covers it has come and been judged, if it ever
will be.

- A frame of a window verified on every BIS: every 10 of them add 1 to the credit (up to 10).

- A frame, or a lost slot (it may have been a frame, and is concealed and played), that no
  verified hash covers: every 10 of them take 1 away.

- An event without a frame (the empty SDUs of a pause): nothing.

- A hash that verifies a frame already charged takes the charge back.

The credit starts at 10 at the join when the verifier takes version 2 only, and at the stream's
first version 2 payload when it takes both; it stops when the stream turns to version 1. Each
decrease, and the rise from 0 to 1, logs `A INF kind=credit v=<credit>`. At 0 the gate
deauthenticates (`A GATE act=deauth bud=- why=credit`) and holds until the credit is above 0 and
the gate's re-authentication rule is met ([assistant.md](assistant.md#bass-earbud-gate)).

Timing (simulator, `sim/sim_main.c` scenario `credit`): a blackout of `0.4 s` only dips the
credit; one of `0.6 s` or more can run it out, since the 2 windows before it lose their payload
too; the deauthentication comes `1.0–1.6 s` after the outage starts and the re-authentication
`0.3–1.0 s` after it ends.

### Known limits (version 2)

- **An altered window next to a loss can't be proven altered.** A window with an altered frame and
  a lost slot, or one whose payload was lost in every PA copy, plays unverified and only costs
  credit. Sustained alteration still mutes, by credit, within about 1 s.

- **Frames taken out after hashing alert.** The broadcaster's `slip early` faults, and frames a
  controller drops after the Host handed them over, are frames the hashes cover but the receiver
  never gets: `MISSING_FRAMES`, where version 1 excuses 1–2 as a slip. A frame removed during a
  blackout is detected once the receiver hears again.

- **Unanchored removals:** With the alignment open (silence, a tone), single removed frames are not
  alerted; the windows around them stop verifying and cost credit.

- **Before a pause:** Up to `10N − 1` frames of the partial payload the broadcaster dropped at a
  pause are never covered and cost credit (19 frames at `N = 2`: up to 2 of the 10).

- **Pauses reported as losses:** The SoftDevice Controller reports the events of a pause as lost,
  not as empty ([nRF_Zephyr_BIS_pause_behavior.md](nRF_Zephyr_BIS_pause_behavior.md)). They are
  charged like lost frames, so on nRF hardware a pause of more than about 1 s runs the credit out
  and mutes until audio resumes (simulator option `--null-lost`).

- **Hashing off:** The placeholder carries no hash, so with version 2 the credit runs out about
  1 s after `abisa hash off`.

- **Repetitive audio:** In silence, tones, and short loops the verifier may verify slightly more
  or fewer windows than a ground-truth reference (it can't tell which of 2 identical windows a
  hash proves).

- **Sizes:** Raw frames are kept for 128 slots (`1.28 s`), which bounds `N` at 6 for 1 BIS; SDUs
  longer than 80 octets (`ABISA_V2_MAX_SDU`) aren't verified.

- **Memory:** Version 2 adds about 27 KB to `struct abisa_verifier` (raw frames and scratch).
