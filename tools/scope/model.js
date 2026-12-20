/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * Real-time Dual-Scope telemetry and audio timeline state model.
 *
 * Maintains synchronized TX/RX event histories, slot-calibrated RX verification
 * blocks (immune to PA/audio beat jitter), merged TX fault overlays, gate state
 * square-wave history, live board LEDs, and rolling stereo audio envelopes.
 *
 * Payload versions: every payload block carries its own version (1: 4 windows
 * of 50ms and 8-digit hashes; 2: 2 windows of 100ms and 16-digit hashes), since
 * a stream may switch while it runs. Counters are unwrapped per device and per
 * version (the version 2 Counter is 8 bits on air), the same payload is paired
 * between the 2 logs by version, Timestamp and Counter, and the version 2
 * coverage credit is tracked over time next to the gate.
 */

import {
  decodeEvent,
  hashHexLen,
  parseHashList,
  parseLogLine,
  parseStatusProse,
  payloadKey,
  payloadVersion,
  protoInfo,
  unwrapPayloadCounter,
} from './parser.js';

export const WINDOW_MS = 3200;
export const HISTORY_MS = 14000;
export const PAYLOAD_PERIOD_MS = 200;
// Frames per hash window in version 1; protoInfo(version).framesPerWindow has both.
export const FRAMES_PER_WINDOW = 5;
export const MUTED_LEFT_DB = -58;
export const ACTIVE_RIGHT_DB = -45;

const REPLAY_MERGE_GAP_MS = 320;
const CLOCK_REANCHOR_THRESHOLD_MS = 550;
const DURATION_TX_FAULTS = new Set(['alter45', 'freeze', 'suspend']);
// What a TX fault expects of the assistant (`exp=`), mildest first.
const EXPECT_RANK = Object.freeze({ ok: 1, cant_verify: 2, alert: 3 });

function worseExpect(a, b) {
  const ra = EXPECT_RANK[a] || 0;
  const rb = EXPECT_RANK[b] || 0;
  if (ra === 0 && rb === 0) {
    return null;
  }
  return ra >= rb ? a : b;
}

function formatWindowMs(ms) {
  return Number.isInteger(ms) ? String(ms) : ms.toFixed(1);
}

class BoardClock {
  constructor() {
    this.offsetMs = null;
    this.lastDevMs = null;
    this.lastLocalMs = null;
  }

  reset() {
    this.offsetMs = null;
    this.lastDevMs = null;
    this.lastLocalMs = null;
  }

  /**
   * Map a device uptime timestamp (ms) into the shared host timeline (ms).
   * Preserves exact inter-event device spacing across USB-CDC packet bursts
   * while gently tracking host wall time and re-anchoring on board reboot.
   */
  map(devMs, hostMs) {
    if (!Number.isFinite(devMs)) {
      return hostMs;
    }
    if (this.offsetMs === null || this.lastDevMs === null || devMs < this.lastDevMs - 200) {
      this.offsetMs = hostMs - devMs;
      this.lastDevMs = devMs;
      this.lastLocalMs = hostMs;
      return hostMs;
    }
    const rawOffset = hostMs - devMs;
    const err = rawOffset - this.offsetMs;
    if (Math.abs(err) > CLOCK_REANCHOR_THRESHOLD_MS) {
      this.offsetMs = rawOffset;
    } else if (err < 0) {
      // Never project events ahead of host arrival time.
      this.offsetMs = rawOffset;
    } else {
      // Gentle drift tracking (~5%) keeps USB burst smoothing intact.
      this.offsetMs += err * 0.05;
    }
    let mapped = devMs + this.offsetMs;
    if (mapped > hostMs) {
      mapped = hostMs;
    }
    if (this.lastLocalMs !== null && mapped < this.lastLocalMs) {
      mapped = this.lastLocalMs;
    }
    this.lastDevMs = devMs;
    this.lastLocalMs = mapped;
    return mapped;
  }
}

function normalizeFaultKind(kind) {
  if (!kind) {
    return 'FAULT';
  }
  const k = String(kind).toLowerCase();
  if (k === 'alter45') return 'alter45';
  if (k === 'alter') return 'alter';
  if (k === 'replay') return 'replay';
  if (k === 'freeze' || k === 'frozen') return 'freeze';
  if (k === 'badsig') return 'badsig';
  if (k === 'bcid') return 'bcid';
  if (k === 'malformed') return 'malformed';
  if (k === 'extra') return 'extra';
  if (k === 'skip' || k === 'skippay') return k;
  if (k === 'suspend') return 'suspend';
  if (k === 'slip_late' || k === 'slip_early' || k === 'slip_pair' || k === 'version') return k;
  return k;
}

export function faultLabel(kind) {
  const k = normalizeFaultKind(kind);
  switch (k) {
    case 'alter45': return 'FAULT: ALTER45';
    case 'alter': return 'FAULT: ALTER';
    case 'replay': return 'FAULT: REPLAY';
    case 'freeze': return 'FAULT: FREEZE';
    case 'badsig': return 'FAULT: BADSIG';
    case 'bcid': return 'FAULT: BAD BID';
    case 'malformed': return 'FAULT: MALFORMED';
    case 'extra': return 'FAULT: EXTRA FRM';
    case 'skip': return 'FAULT: SKIP FRM';
    case 'skippay': return 'FAULT: SKIP PAY';
    case 'slip_late': return 'FAULT: SLIP LATE';
    case 'slip_early': return 'FAULT: SLIP EARLY';
    case 'slip_pair': return 'FAULT: SLIP PAIR';
    case 'version': return 'FAULT: VERSION';
    case 'suspend': return 'SUSPEND';
    default: return `FAULT: ${k.toUpperCase()}`;
  }
}

export class ScopeModel {
  constructor() {
    this.mode = 'dual'; // 'dual' (DK <-> DK) | 'rx_only' (external TX)
    this.sourceLabel = 'IDLE · CONNECT DKs OR START DEMO';
    this.txClock = new BoardClock();
    this.rxClock = new BoardClock();
    this.ebClock = new BoardClock();
    this.pausedAtMs = null;
    this.resetData();
  }

  setPausedAt(pausedAtMs) {
    this.pausedAtMs = Number.isFinite(pausedAtMs) ? pausedAtMs : null;
  }

  getSduIntervalMs() {
    return this.rx.sduIntervalMs;
  }

  /**
   * Frames in 1 payload of the assistant's stream: frames per window of the
   * payload version (the one given, else the stream's) times the windows per BIS.
   */
  getFramesPerPayload(resLen = null, version = null) {
    const info = protoInfo(version !== null ? version : this.rx.version);
    const bis = Math.max(1, this.rx.numBis || 1);
    const n = resLen && resLen > 0 && resLen % bis === 0
      ? resLen / bis
      : Math.max(1, this.rx.hashesPerBis || this.tx.numHashes || info.defaultWindows);
    return Math.max(1, Math.round(info.framesPerWindow * n));
  }

  getPayloadPeriodMs(resLen = null, version = null) {
    return this.getFramesPerPayload(resLen, version) * this.getSduIntervalMs();
  }

  getTxPayloadPeriodMs() {
    const info = protoInfo(this.tx.version);
    const n = Math.max(1, this.tx.numHashes || info.defaultWindows);
    return info.framesPerWindow * n * this.getSduIntervalMs();
  }

  /**
   * Version tag of the broadcaster's ('tx') or the assistant's ('rx') stream for
   * the lane labels, e.g. { version: 2, text: 'v2 · SHA-256 · 2×100ms' }; null
   * until a line has told the version.
   */
  getVersionTag(side) {
    const isTx = side === 'tx';
    const version = isTx ? this.tx.version : this.rx.version;
    if (version !== 1 && version !== 2) {
      return null;
    }
    const info = protoInfo(version);
    const windows = Math.max(1, (isTx ? this.tx.numHashes : this.rx.hashesPerBis) || info.defaultWindows);
    const windowMs = info.framesPerWindow * this.getSduIntervalMs();
    return {
      version,
      windows,
      windowMs,
      text: `v${version} · ${info.hashName} · ${windows}×${formatWindowMs(windowMs)}ms`,
    };
  }

  /**
   * True while the assistant's stream is version 2 and its coverage credit is
   * known: only then is there a credit to show.
   */
  hasCredit() {
    return this.rx.version === 2 && this.rx.credit !== null;
  }

  resetData() {
    this.txClock.reset();
    this.rxClock.reset();
    this.ebClock.reset();

    this.tx = {
      connected: false,
      streaming: false,
      suspended: false,
      hashOn: true,
      bid: '------',
      name: 'abisa TX',
      paIntervalMs: 100,
      numBis: 1,
      numHashes: 4,
      numHashesKnown: false, // a status or INF line stated N (windows per BIS)
      version: null, // payload version being sent: 1 | 2 | null (no line has told yet)
      ucRef: null, // { uc, ts } of the last in-sequence payload: unwrap reference
      protoMarks: [], // { t, v }: the version switched while streaming
      signal: 'varied',
      lastCounter: null,
      lastVersion: null, // version of the payload behind lastCounter / lastHashes
      lastHashes: [],
      lastPayT: -1e9,
      lastPayIsReplay: false,
      lastPayFlt: '',
      activeFault: null, // { kind, startT, lastT, armedOnly }
      activeFreeze: null, // { startT, lastT }
      // { startT, endT, c (on air), uc (unwrapped), ts, v, n, numBis, key, hashes,
      //   flt, isReplay, isFault, paired }
      paBlocks: [],
      faultSpans: [], // { startT, endT, kind, active, expect }
      freezeSpans: [], // { startT, endT, active }
      rxAudioSpanStart: null,
    };

    this.rx = {
      connected: false,
      paSynced: false,
      bigSynced: false,
      locked: false,
      bid: '------',
      name: 'abisa TX',
      paIntervalMs: 100,
      sduIntervalMs: 10,
      numBis: 1,
      hashesPerBis: 4,
      version: null, // payload version of the stream: 1 | 2 | null (no line has told yet)
      versionMarks: [], // { t, v }: the stream switched version
      ucRef: null, // { uc, ts } of the last payload: unwrap reference
      lastFramesPerPay: null,
      okTotal: 0,
      tamTotal: 0,
      cvTotal: 0,
      lastOkT: -1e9,
      lastPayT: -1e9,
      lastAlertT: -1e9,
      lastAlertKind: '',
      lastAlertC: null,
      cryptoErrActive: false,
      lastCryptoErrT: -1e9,
      lastCryptoErrV: null,
      lastPayC: null,
      lastPayV: 1,
      lastPayRes: '',
      lastPaHashes: [],
      lastRxHashes: [],
      lastTxHashes: [], // signed hashes of the last payload from the TX log, when paired
      pendingPayh: new Map(), // "<hash hex digits>:<counter>" -> { pa, rx, t }
      gateState: 'AUTH', // 'AUTH' | 'DEAUTH'
      gateWhy: '', // while DEAUTH: 'alert' | 'tamper' | 'credit' | '' (not told)
      gateEnabled: true,
      gateHistory: [], // { t, state, label, why }
      creditDeauths: 0, // deauthentications because the coverage credit ran out
      // Version 2 coverage credit, 0..10: +1 per verified 100ms window, -1 per
      // 100ms played unverified; at 0 the gate deauthenticates.
      credit: null, // null: not known, or a version 1 stream
      creditTrack: [], // { t, v }: each change; v null ends the track (version 1)
      creditMin: null, // lowest value seen (A STAT crmin when logged)
      creditOutCount: 0, // times it reached 0 (A STAT crout when logged)
      earbudState: 'no_stream',
      // { slotStart, slotEnd, tr, c (on air), uc (unwrapped), ts, v, n, numBis, key,
      //   res, isAlert, alertKind, paHashes, rxHashes, credit, txBlock }
      verifyBlocks: [],
      // Slot calibration state for RX1
      s0SegmentId: 0,
      s0BaseOff: null,
      s0CConst: null,
      s0HighStreak: 0,
      s0MinHighOff: Infinity,
      lastS0: null,
      consecOkPayloads: 0,
      deauthPendingReauth: false,
    };

    // Optional 3rd DK: Earbud Emulator (apps/earbud, E-side telemetry)
    this.eb = {
      connected: false,
      seenTelemetry: false,
      name: 'abisa earbud',
      location: 0,
      maxBis: 1,
      advOn: true,
      assistants: 0,
      assistantConnected: false,
      paState: 'idle', // 'idle' | 'acquiring' | 'synced'
      paSynced: false,
      bisReq: 0,
      bisSynced: false,
      playing: false,
      bid: '------',
      lastEventT: -1e9,
      lastBigSyncT: -1e9,
      lastAudRmsDb: -90,
      lastAudPeak: 0,
      lastAudT: -1e9,
      audioUsbActive: false,
      audioDeviceName: '',
    };

    // Stereo audio envelope samples: { t, rPeak, lPeak, rDb, lDb, gatedMute }
    this.audio = {
      source: 'none', // 'usb' | 'meter' | 'demo' | 'eb_usb' | 'eb_serial' | 'none'
      ebSource: 'none', // 'eb_usb' | 'ba_left' | 'eb_serial' | 'meter' | 'demo' | 'none'
      deviceName: '',
      monoWarning: false,
      samples: [],
      lastRDb: -90,
      lastLDb: -90,
      gatedMuteSpans: [], // { startT, endT }
      activeMuteSpan: null,
    };
  }

  isRealEarbudActive() {
    return this.eb.connected || this.eb.seenTelemetry || this.eb.audioUsbActive;
  }

  setMode(mode) {
    this.mode = mode === 'rx_only' ? 'rx_only' : 'dual';
  }

  setTxConnected(connected) {
    this.tx.connected = connected;
    if (!connected) {
      this.txClock.reset();
    }
  }

  setRxConnected(connected) {
    this.rx.connected = connected;
    if (!connected) {
      this.rxClock.reset();
    }
  }

  setEbConnected(connected) {
    this.eb.connected = connected;
    if (!connected) {
      this.ebClock.reset();
      if (!this.eb.audioUsbActive) {
        this.eb.seenTelemetry = false;
      }
    }
  }

  _resetSlotCalibration() {
    this.rx.s0SegmentId += 1;
    this.rx.s0BaseOff = null;
    this.rx.s0CConst = null;
    this.rx.s0HighStreak = 0;
    this.rx.s0MinHighOff = Infinity;
    this.rx.lastS0 = null;
  }

  _shiftCurrentSegment(deltaMs) {
    if (!Number.isFinite(deltaMs) || Math.abs(deltaMs) < 0.01) return;
    const seg = this.rx.s0SegmentId;
    for (const blk of this.rx.verifyBlocks) {
      if (!blk.isAlert && blk.segmentId === seg) {
        blk.slotStart += deltaMs;
        blk.slotEnd += deltaMs;
      }
    }
  }

  /**
   * Ingest one raw line from TX, Assistant, or Earbud serial stream, demo sim, or log file.
   * `expectedSide` is 'T', 'A', 'R', 'E', or null (auto from line).
   */
  ingestLine(raw, hostMs, expectedSide = null) {
    const ev = parseLogLine(raw);
    if (!ev) {
      const prose = parseStatusProse(raw);
      if (prose) {
        this._applyStatusProse(prose, hostMs, expectedSide);
      }
      return prose;
    }
    if (ev.side === 'T') {
      const t = this.txClock.map(ev.ms, hostMs);
      this._ingestTxEvent(ev, t);
    } else if (ev.side === 'A' || ev.side === 'R') {
      const t = this.rxClock.map(ev.ms, hostMs);
      this._ingestRxEvent(ev, t);
    } else if (ev.side === 'E') {
      const t = this.ebClock.map(ev.ms, hostMs);
      this._ingestEbEvent(ev, t);
    } else if (ev.side === '#' && ev.tag === 'BOOT' && ev.fields.app === 'earbud') {
      this.eb.seenTelemetry = true;
      if (ev.fields.name) this.eb.name = ev.fields.name;
    } else if (ev.side === '#' && expectedSide === 'T') {
      this.tx.connected = true;
    } else if (ev.side === '#' && (expectedSide === 'A' || expectedSide === 'R')) {
      this.rx.connected = true;
    } else if (ev.side === '#' && expectedSide === 'E') {
      this.eb.connected = true;
    }
    this.prune(hostMs);
    return ev;
  }

  _applyStatusProse(prose, hostMs, expectedSide = null) {
    if (prose.kind === 'proto') {
      // `payload version <n> ...` of the broadcaster's shell. Its wording may change,
      // so it only fills in the version while no log line has told it yet.
      const fromTx = expectedSide === null || expectedSide === 'T';
      if (fromTx && this.tx.version === null && prose.version !== null) {
        this.tx.version = prose.version;
        if (prose.windows) {
          this.tx.numHashes = prose.windows;
          this.tx.numHashesKnown = true;
        } else if (!this.tx.numHashesKnown) {
          this.tx.numHashes = protoInfo(prose.version).defaultWindows;
        }
      }
      return;
    }
    if (prose.role === 'TX') {
      if (prose.kind === 'banner') {
        this.tx.name = prose.name || this.tx.name;
        this.tx.bid = prose.bid || this.tx.bid;
        if (prose.numBis) {
          this.tx.numBis = prose.numBis;
          this.rx.numBis = prose.numBis;
        }
        if (prose.numHashes) {
          this.tx.numHashes = prose.numHashes;
          this.tx.numHashesKnown = true;
          this.rx.hashesPerBis = prose.numHashes;
        }
        this.tx.streaming = prose.streamState === 'streaming';
        this.tx.suspended = prose.streamState === 'suspended';
        if (this.tx.streaming && this.tx.rxAudioSpanStart === null) {
          this.tx.rxAudioSpanStart = hostMs - WINDOW_MS;
        }
      } else if (prose.kind === 'config') {
        this.tx.hashOn = prose.hashOn;
        if (Number.isFinite(prose.paIntervalMs)) this.tx.paIntervalMs = prose.paIntervalMs;
        if (prose.signal) this.tx.signal = prose.signal;
      } else if (prose.kind === 'radio_off') {
        this.tx.streaming = false;
      }
    } else if (prose.role === 'RX') {
      if (prose.kind === 'sync') {
        if (prose.bid && prose.bid !== '000000') this.rx.bid = prose.bid;
        if (prose.name) this.rx.name = prose.name;
        if (prose.syncState === 'streaming') {
          this.rx.paSynced = true;
          this.rx.bigSynced = true;
        }
      } else if (prose.kind === 'gate') {
        this.rx.gateEnabled = prose.enabled;
        if (!prose.enabled) {
          this.rx.deauthPendingReauth = false;
          if (this.rx.gateState !== 'AUTH') {
            this._setGateState('AUTH', hostMs, 'GATE OFF');
          }
        } else if (!prose.authenticated && prose.haveSource && this.rx.gateState !== 'DEAUTH') {
          this.rx.deauthPendingReauth = true;
          this._setGateState('DEAUTH', hostMs, 'DEAUTH');
        }
      }
    } else if (prose.role === 'EB') {
      this.eb.seenTelemetry = true;
      if (prose.kind === 'banner') {
        if (prose.name) this.eb.name = prose.name;
        if (Number.isFinite(prose.location)) this.eb.location = prose.location;
        if (Number.isFinite(prose.maxBis)) this.eb.maxBis = prose.maxBis;
      } else if (prose.kind === 'state') {
        this.eb.advOn = prose.advOn;
        this.eb.assistants = prose.assistants;
        this.eb.assistantConnected = prose.assistants > 0;
        if (prose.paSync === 'synced') {
          this.eb.paSynced = true;
          this.eb.paState = 'synced';
        } else if (prose.paSync === 'creating') {
          this.eb.paSynced = false;
          this.eb.paState = 'acquiring';
        } else {
          this.eb.paSynced = false;
          this.eb.paState = 'idle';
        }
        this.eb.bisSynced = prose.bigSynced;
        this.eb.playing = prose.bigSynced;
        this.eb.bisReq = prose.bigSynced ? 1 : 0;
      } else if (prose.kind === 'audio') {
        this.eb.playing = prose.streaming;
        if (Number.isFinite(prose.rmsDb)) {
          this.eb.lastAudRmsDb = prose.rmsDb;
        }
      }
    }
  }

  _openOrExtendFaultSpan(kind, t, durationMs = PAYLOAD_PERIOD_MS, markActive = false, expect = null) {
    const norm = normalizeFaultKind(kind);
    const spans = this.tx.faultSpans;
    const last = spans.length > 0 ? spans[spans.length - 1] : null;

    // Merge consecutive spans of the same fault kind (especially consecutive 200ms replays).
    if (last && last.kind === norm && (last.active || t - last.endT <= REPLAY_MERGE_GAP_MS)) {
      if (markActive) {
        last.active = true;
      }
      last.endT = Math.max(last.endT, t);
      last.expect = worseExpect(last.expect, expect);
      return last;
    }

    const startT = markActive ? t : Math.max(0, t - durationMs);
    const span = {
      startT,
      endT: t,
      kind: norm,
      active: markActive,
      // What the fault expects of the assistant: 'alert' | 'cant_verify' | 'ok' |
      // null (not told). 'ok' is a version 2 event that still verifies.
      expect: worseExpect(expect, null),
    };
    spans.push(span);
    return span;
  }

  _closeFaultSpans(kind, t) {
    const norm = kind ? normalizeFaultKind(kind) : null;
    for (const s of this.tx.faultSpans) {
      if (s.active && (!norm || s.kind === norm)) {
        s.endT = Math.max(s.endT, t);
        s.active = false;
      }
    }
    if (!norm || norm === 'freeze') {
      for (const fz of this.tx.freezeSpans) {
        if (fz.active) {
          fz.endT = Math.max(fz.endT, t);
          fz.active = false;
        }
      }
      this.tx.activeFreeze = null;
    }
    if (!norm || (this.tx.activeFault && this.tx.activeFault.kind === norm)) {
      this.tx.activeFault = null;
    }
  }

  /**
   * Note the payload version the broadcaster is sending (`windows` = N of that
   * version, when the line states it). A change while streaming starts a new
   * counter sequence (the 2 versions count on air with different widths) and
   * leaves a mark on the PA lane.
   */
  _setTxVersion(version, t, windows = null) {
    const prev = this.tx.version;
    if (windows) {
      this.tx.numHashes = windows;
      this.tx.numHashesKnown = true;
    }
    if (prev === version) {
      return;
    }
    this.tx.version = version;
    if (!windows && (prev !== null || !this.tx.numHashesKnown)) {
      this.tx.numHashes = protoInfo(version).defaultWindows;
    }
    this.tx.ucRef = null;
    if (prev !== null) {
      this.tx.protoMarks.push({ t, v: version });
    }
  }

  /**
   * Pair a new broadcaster payload with the assistant's verdict for the same
   * payload, if that came first. Replayed payloads keep out: the assistant
   * answers them with an alert, not a verdict.
   */
  _pairTxBlock(txBlock) {
    if (!txBlock.key || txBlock.isReplay) {
      return;
    }
    const blocks = this.rx.verifyBlocks;
    for (let i = blocks.length - 1; i >= 0; i -= 1) {
      const blk = blocks[i];
      if (!blk.isAlert && blk.txBlock === null && blk.key === txBlock.key) {
        blk.txBlock = txBlock;
        txBlock.paired = true;
        if (i === blocks.length - 1 && this.rx.lastPayC === blk.c) {
          this.rx.lastTxHashes = txBlock.hashes;
        }
        return;
      }
    }
  }

  /**
   * Pair a new assistant verdict with the broadcaster's log of the same payload
   * (same version, Timestamp and on-air Counter).
   */
  _pairRxBlock(rxBlock) {
    if (!rxBlock.key) {
      return;
    }
    const blocks = this.tx.paBlocks;
    for (let i = blocks.length - 1; i >= 0; i -= 1) {
      const blk = blocks[i];
      if (!blk.isReplay && blk.key === rxBlock.key) {
        rxBlock.txBlock = blk;
        blk.paired = true;
        return;
      }
    }
  }

  _ingestTxEvent(ev, t) {
    const f = ev.fields;
    if (this.tx.rxAudioSpanStart === null) {
      this.tx.rxAudioSpanStart = t - WINDOW_MS;
    }

    if (ev.tag === 'PAY') {
      this.tx.streaming = true;
      this.tx.suspended = false;
      const c = Number.parseInt(f.c, 10);
      const ts = Number.parseInt(f.ts, 10);
      const hashes = parseHashList(f.h);
      const flt = f.flt ? normalizeFaultKind(f.flt) : '';
      const isReplay = flt === 'replay' || f.h === '-' || f.f === '-';
      const version = payloadVersion(f);
      if (f.bid) {
        this.tx.bid = f.bid.toLowerCase();
      }
      // A replayed payload is an old one, possibly of the other version: it does
      // not tell which version is being sent now.
      if (!isReplay) {
        this._setTxVersion(version, t);
      }
      const info = protoInfo(version);
      if (this.tx.numBis === 1 && hashes.length > 0 &&
          (hashes.length < info.payLineHashes || this.tx.numHashes < info.payLineHashes)) {
        this.tx.numHashes = hashes.length;
      }

      // Unwrap the on-air counter next to the last in-sequence payload. A replayed
      // payload is placed but does not move that reference.
      const uc = Number.isFinite(c) && version === this.tx.version
        ? unwrapPayloadCounter(c, ts, this.tx.ucRef, version)
        : null;
      if (uc !== null && !isReplay) {
        this.tx.ucRef = { uc, ts };
      }

      const txPeriodMs = this.getTxPayloadPeriodMs();
      const endT = t;
      const startT = endT - txPeriodMs;

      // Close or trim freeze span flush against the start of the resumed genuine payload.
      if (!isReplay && this.tx.activeFreeze) {
        this._closeFaultSpans('freeze', Math.max(this.tx.activeFreeze.startT, startT));
      } else if (!isReplay && this.tx.freezeSpans.length > 0) {
        const lastFz = this.tx.freezeSpans[this.tx.freezeSpans.length - 1];
        if (!lastFz.active && lastFz.endT > startT && lastFz.endT - startT <= txPeriodMs) {
          lastFz.endT = Math.max(lastFz.startT, startT);
        }
      }

      const isPaFault = flt === 'badsig' || flt === 'bcid' || flt === 'malformed';
      const txBlock = {
        startT,
        endT,
        c: Number.isFinite(c) ? c : 0,
        uc,
        ts: Number.isFinite(ts) ? ts : null,
        v: version,
        n: Math.max(1, this.tx.numHashes || info.defaultWindows),
        numBis: Math.max(1, this.tx.numBis || 1),
        key: payloadKey(version, ts, c),
        hashes,
        flt,
        isReplay,
        isFault: isPaFault,
        paired: false,
      };
      this.tx.paBlocks.push(txBlock);
      this._pairTxBlock(txBlock);

      this.tx.lastCounter = Number.isFinite(c) ? c : this.tx.lastCounter;
      this.tx.lastVersion = version;
      this.tx.lastPayT = t;
      this.tx.lastPayIsReplay = isReplay;
      this.tx.lastPayFlt = flt;
      if (hashes.length > 0) {
        this.tx.lastHashes = hashes;
      }

      if (isReplay) {
        this._openOrExtendFaultSpan('replay', t, txPeriodMs, false);
        this.tx.activeFault = { kind: 'replay', startT: t - txPeriodMs, lastT: t, armedOnly: false };
      } else if (flt) {
        this._openOrExtendFaultSpan(flt, t, txPeriodMs, false);
        this.tx.activeFault = { kind: flt, startT: t - txPeriodMs, lastT: t, armedOnly: false };
      } else if (this.tx.activeFault && !DURATION_TX_FAULTS.has(this.tx.activeFault.kind) && t - this.tx.activeFault.lastT > 450) {
        this.tx.activeFault = null;
      }
      return;
    }

    if (ev.tag === 'PAYH') {
      // More hashes of the payload just logged (B x N over the limit of a PAY line).
      const d = decodeEvent(ev);
      const blocks = this.tx.paBlocks;
      for (let i = blocks.length - 1; i >= 0 && i >= blocks.length - 3; i -= 1) {
        const blk = blocks[i];
        if (blk.c === d.counter && !blk.isReplay && t - blk.endT < 500 &&
            protoInfo(blk.v).hashHexLen === d.hashHexLen) {
          while (blk.hashes.length < d.index) {
            blk.hashes.push('-'.repeat(d.hashHexLen));
          }
          for (let k = 0; k < d.hashes.length; k += 1) {
            blk.hashes[d.index + k] = d.hashes[k];
          }
          break;
        }
      }
      return;
    }

    if (ev.tag === 'FLT') {
      const kind = normalizeFaultKind(f.kind);
      const phase = (f.ev || '').toLowerCase();
      const fault = decodeEvent(ev);
      const expect = fault.expect ? fault.expect.outcome : null;
      if (kind === 'clear' || phase === 'end') {
        this._closeFaultSpans(kind === 'clear' ? null : kind, t);
        if (kind === 'suspend') {
          this.tx.suspended = false;
        }
        return;
      }
      if (phase === 'arm') {
        this.tx.activeFault = { kind, startT: t, lastT: t, armedOnly: true };
        return;
      }
      if (phase === 'apply') {
        const txPeriodMs = this.getTxPayloadPeriodMs();
        this.tx.activeFault = { kind, startT: t, lastT: t, armedOnly: false };
        if (kind === 'freeze') {
          this._openOrExtendFaultSpan('freeze', t, txPeriodMs, true, expect);
          const fz = { startT: t, endT: t, active: true };
          this.tx.freezeSpans.push(fz);
          this.tx.activeFreeze = fz;
        } else if (kind === 'suspend') {
          this.tx.suspended = true;
          this._openOrExtendFaultSpan('suspend', t, txPeriodMs, true, expect);
        } else if (DURATION_TX_FAULTS.has(kind)) {
          this._openOrExtendFaultSpan(kind, t, txPeriodMs, true, expect);
        } else {
          // Replay and all 1-shot/counted TX faults emit ev=apply without a closing ev=end.
          this._openOrExtendFaultSpan(kind, t, txPeriodMs, false, expect);
        }
      }
      return;
    }

    if (ev.tag === 'NOWR') {
      if (f.why === 'frozen') {
        const txPeriodMs = this.getTxPayloadPeriodMs();
        this.tx.streaming = true;
        this.tx.activeFault = { kind: 'freeze', startT: t, lastT: t, armedOnly: false };
        this._openOrExtendFaultSpan('freeze', t, txPeriodMs, true);
        if (!this.tx.activeFreeze) {
          const fz = { startT: t - txPeriodMs, endT: t, active: true };
          this.tx.freezeSpans.push(fz);
          this.tx.activeFreeze = fz;
        } else {
          this.tx.activeFreeze.endT = t;
        }
      }
      return;
    }

    if (ev.tag === 'INF') {
      const kind = f.kind || '';
      if (kind === 'broadcast_id') {
        if (f.bid) this.tx.bid = f.bid.toLowerCase();
        if (f.name) this.tx.name = f.name;
      } else if (kind === 'streaming' || kind === 'start') {
        this.tx.streaming = true;
        this.tx.suspended = false;
        if (kind === 'start') {
          // A (re)started broadcaster: a new counter sequence, with its B, N and version.
          const d = decodeEvent(ev);
          this.tx.ucRef = null;
          if (d.numBis) {
            this.tx.numBis = d.numBis;
          }
          if (d.version !== null) {
            this._setTxVersion(d.version, t, d.windows);
          }
        }
      } else if (kind === 'proto') {
        // `abisa proto 1|2`: payloads from here on are the new version.
        const d = decodeEvent(ev);
        if (d.version !== null) {
          this._setTxVersion(d.version, t, d.windows);
        }
      } else if (kind === 'hash_off') {
        this.tx.hashOn = false;
      } else if (kind === 'hash_on' || kind === 'resume_hash_on') {
        this.tx.hashOn = true;
      } else if (kind === 'pa_interval' && f.ms) {
        const v = Number.parseFloat(f.ms);
        if (Number.isFinite(v)) this.tx.paIntervalMs = v;
      } else if (kind === 'signal' && f.mode) {
        this.tx.signal = f.hz && f.hz !== '0' ? `${f.mode} ${f.hz}Hz` : f.mode;
      }
    }
  }

  _setGateState(state, t, label = '', why = '') {
    const prev = this.rx.gateState;
    const prevWhy = this.rx.gateWhy;
    if (this.rx.gateHistory.length === 0) {
      this.rx.gateHistory.push({ t: t - WINDOW_MS, state: prev, label: '', why: prevWhy });
    }
    this.rx.gateState = state;
    // Why the gate is low: told by the deauthentication, and kept while it stays low.
    this.rx.gateWhy = state === 'DEAUTH' ? (why || (prev === 'DEAUTH' ? prevWhy : '')) : '';
    if (prev !== state || label) {
      this.rx.gateHistory.push({ t, state, label, why: this.rx.gateWhy });
    }
  }

  /**
   * Note the payload version of the assistant's stream. A change while streaming
   * starts a new counter sequence (the slot time base carries on) and leaves a
   * mark on the verify lane; leaving version 2 ends the coverage credit track.
   */
  _setRxVersion(version, t) {
    const prev = this.rx.version;
    if (prev === version) {
      return;
    }
    this.rx.version = version;
    if (prev !== null || version === 2) {
      this.rx.hashesPerBis = protoInfo(version).defaultWindows;
    }
    if (prev !== null) {
      this.rx.ucRef = null;
      this.rx.s0CConst = null;
      this.rx.versionMarks.push({ t, v: version });
      // The hash readout must not show the old version's hashes next to a payload
      // of the new one.
      this.rx.lastPaHashes = [];
      this.rx.lastRxHashes = [];
    }
    if (version !== 2 && this.rx.credit !== null) {
      this.rx.creditTrack.push({ t, v: null });
      this.rx.credit = null;
    }
  }

  /**
   * Record the version 2 coverage credit (0..10) at time t.
   */
  _noteCredit(value, t) {
    const prev = this.rx.credit;
    this.rx.credit = value;
    const track = this.rx.creditTrack;
    if (track.length === 0 || track[track.length - 1].v !== value) {
      track.push({ t, v: value });
    }
    if (this.rx.creditMin === null || value < this.rx.creditMin) {
      this.rx.creditMin = value;
    }
    if (value === 0 && prev !== 0) {
      this.rx.creditOutCount += 1;
    }
  }

  _ingestRxEvent(ev, t) {
    const f = ev.fields;

    if (ev.tag === 'SYNC') {
      if (f.bid) this.rx.bid = f.bid.toLowerCase();
      if (f.name) this.rx.name = f.name;
      if (f.interval_ms) {
        const iv = Number.parseFloat(f.interval_ms);
        if (Number.isFinite(iv)) this.rx.paIntervalMs = iv;
      }
      if (f.pa === 'synced') {
        this.rx.paSynced = true;
      } else if (f.pa === 'lost') {
        this.rx.paSynced = false;
        this.rx.bigSynced = false;
        this.rx.locked = false;
        this._resetSlotCalibration();
      }
      if (f.big === 'synced') {
        this.rx.bigSynced = true;
        if (f.bis !== undefined) {
          const bis = Number.parseInt(f.bis, 10);
          if (Number.isFinite(bis) && bis >= 1 && bis <= 8) {
            this.rx.numBis = bis;
          }
        }
        if (this.rx.earbudState === 'no_stream') {
          this.rx.earbudState = this.rx.gateState === 'AUTH' ? 'listening' : 'pa_only';
        }
      } else if (f.big === 'lost') {
        this.rx.bigSynced = false;
        this.rx.locked = false;
        this._resetSlotCalibration();
      }
      return;
    }

    if (ev.tag === 'AUD') {
      if (f.dt !== undefined) {
        const dtUs = Number.parseInt(f.dt, 10);
        if (dtUs === 7500 || dtUs === 10000) {
          const newSduMs = dtUs / 1000;
          if (this.rx.sduIntervalMs !== newSduMs) {
            this.rx.sduIntervalMs = newSduMs;
            this._resetSlotCalibration();
          }
        }
      }
      if (f.bis !== undefined) {
        const bis = Number.parseInt(f.bis, 10);
        if (Number.isFinite(bis) && bis >= 1 && bis <= 8) {
          this.rx.numBis = bis;
        }
      }
      return;
    }

    if (ev.tag === 'INF') {
      const kind = f.kind || '';
      if (kind === 'locked') {
        this.rx.locked = true;
        this.rx.paSynced = true;
        this.rx.bigSynced = true;
        this._setGateState(this.rx.gateState, t, 'LOCKED');
      } else if (kind === 'crypto_err') {
        this.rx.cryptoErrActive = true;
        this.rx.lastCryptoErrT = t;
        this.rx.lastCryptoErrV = f.v !== undefined ? f.v : '-2';
      } else if (kind === 'unlocked' || kind === 'reset') {
        this.rx.locked = false;
        this._resetSlotCalibration();
        if (kind === 'reset') {
          this.rx.okTotal = 0;
          this.rx.tamTotal = 0;
          this.rx.cvTotal = 0;
          this.rx.cryptoErrActive = false;
        }
      } else if (kind === 'credit') {
        // The coverage credit after a decrease, or as it rises from 0 to 1. Only a
        // version 2 stream logs it.
        const d = decodeEvent(ev);
        if (d.credit !== null) {
          if (this.rx.version === null) {
            this._setRxVersion(2, t);
          }
          if (this.rx.version === 2) {
            this._noteCredit(d.credit, t);
          }
        }
      } else if (kind === 'version') {
        // The stream switched payload version.
        const d = decodeEvent(ev);
        if (d.version !== null) {
          this._setRxVersion(d.version, t);
        }
      }
      return;
    }

    if (ev.tag === 'STAT') {
      // Every 10 s. A version 1 stream reports cr=10 crmin=10 crout=0, so the
      // credit fields count only while the stream is version 2.
      const d = decodeEvent(ev);
      if (this.rx.version === 2 && d.credit !== null) {
        this._noteCredit(d.credit, t);
        if (d.creditMin !== null) {
          this.rx.creditMin = d.creditMin;
        }
        if (d.creditOut !== null) {
          this.rx.creditOutCount = d.creditOut;
        }
      }
      return;
    }

    if (ev.tag === 'PAYH') {
      const c = Number.parseInt(f.c, 10);
      if (Number.isFinite(c)) {
        const paChunk = parseHashList(f.pa);
        const rxChunk = parseHashList(f.rx);
        const rawOff = f.i !== undefined ? Number.parseInt(f.i, 10) : 0;
        const offset = Number.isFinite(rawOff) && rawOff >= 0 ? rawOff : 0;
        // Hashes have 8 hex digits in version 1 and 16 in version 2. The line has no
        // `v=`, so that length ties it to a payload of its own version: hashes of
        // the 2 versions are never merged or compared.
        const hexLen = hashHexLen(paChunk) || hashHexLen(rxChunk) || protoInfo(1).hashHexLen;
        const missing = '-'.repeat(hexLen);
        const pendKey = `${hexLen}:${c}`;

        const mergeAt = (baseArr, chunk) => {
          const out = offset === 0 ? [] : baseArr.slice();
          while (out.length < offset) {
            out.push(missing);
          }
          for (let k = 0; k < chunk.length; k += 1) {
            out[offset + k] = chunk[k];
          }
          return out;
        };

        const prevPending = this.rx.pendingPayh.get(pendKey);
        let targetBlk = null;
        for (let i = this.rx.verifyBlocks.length - 1; i >= 0; i -= 1) {
          const blk = this.rx.verifyBlocks[i];
          if (!blk.isAlert && blk.c === c && t - blk.tr < 500 && protoInfo(blk.v).hashHexLen === hexLen) {
            targetBlk = blk;
            break;
          }
        }

        const basePa = prevPending ? prevPending.pa : (targetBlk ? targetBlk.paHashes : []);
        const baseRx = prevPending ? prevPending.rx : (targetBlk ? targetBlk.rxHashes : []);
        const pa = mergeAt(basePa, paChunk);
        const rx = mergeAt(baseRx, rxChunk);

        this.rx.pendingPayh.set(pendKey, { pa, rx, t });
        if (targetBlk) {
          targetBlk.paHashes = pa;
          targetBlk.rxHashes = rx;
        }
        if (this.rx.lastPayC === c && protoInfo(this.rx.lastPayV).hashHexLen === hexLen) {
          this.rx.lastPaHashes = pa;
          this.rx.lastRxHashes = rx;
        }
      }
      return;
    }

    if (ev.tag === 'PAY') {
      this.rx.paSynced = true;
      this.rx.bigSynced = true;
      this.rx.cryptoErrActive = false;
      const c = Number.parseInt(f.c, 10);
      const ts = Number.parseInt(f.ts, 10);
      const pay = decodeEvent(ev);
      const version = pay.version;
      this._setRxVersion(version, t);
      const res = f.res || (version === 2 ? 'OO' : 'OOOO');
      if (res.length > 0 && this.rx.numBis > 0 && res.length % this.rx.numBis === 0) {
        this.rx.hashesPerBis = res.length / this.rx.numBis;
      }
      const sduMs = this.getSduIntervalMs();
      const framesPerPay = this.getFramesPerPayload(res.length, version);
      const payPeriodMs = framesPerPay * sduMs;
      if (this.rx.lastFramesPerPay !== null && this.rx.lastFramesPerPay !== framesPerPay) {
        this._resetSlotCalibration();
      }
      this.rx.lastFramesPerPay = framesPerPay;

      if (f.ok !== undefined) {
        const v = Number.parseInt(f.ok, 10);
        if (Number.isFinite(v)) this.rx.okTotal = v;
      }
      if (f.tam !== undefined) {
        const v = Number.parseInt(f.tam, 10);
        if (Number.isFinite(v)) this.rx.tamTotal = v;
      }
      if (f.cv !== undefined) {
        const v = Number.parseInt(f.cv, 10);
        if (Number.isFinite(v)) this.rx.cvTotal = v;
      }

      // Unwrap the on-air counter next to the previous payload (8 bits in version 2).
      const unwrappedC = Number.isFinite(c)
        ? unwrapPayloadCounter(c, ts, this.rx.ucRef, version)
        : null;
      if (unwrappedC !== null) {
        this.rx.ucRef = { uc: unwrappedC, ts };
      }

      // Slot-calibrated placement (immune to non-100ms PA/audio beat jitter).
      let slotEnd = t;
      let slotStart = t - payPeriodMs;
      const hasS0 = f.s0 !== undefined && f.s0 !== '-' && /^-?\d+$/.test(f.s0);

      if (hasS0) {
        const s0 = Number.parseInt(f.s0, 10);
        const jumpLo = Math.max(60, framesPerPay * 3);
        const jumpHi = Math.max(800, framesPerPay * 40);
        if (this.rx.lastS0 !== null && (s0 < this.rx.lastS0 - jumpLo || s0 - this.rx.lastS0 > jumpHi)) {
          this._resetSlotCalibration();
        }
        const sampleOff = t - s0 * sduMs;
        if (this.rx.s0BaseOff === null) {
          this.rx.s0BaseOff = sampleOff;
          this.rx.s0HighStreak = 0;
          this.rx.s0MinHighOff = Infinity;
        } else if (sampleOff < this.rx.s0BaseOff) {
          // Tighten lower envelope and shift prior blocks in this segment together so
          // all consecutive payloads stay flush with 0ms overlap/gap.
          const delta = sampleOff - this.rx.s0BaseOff;
          this.rx.s0BaseOff = sampleOff;
          this.rx.s0HighStreak = 0;
          this.rx.s0MinHighOff = Infinity;
          this._shiftCurrentSegment(delta);
        } else if (sampleOff - this.rx.s0BaseOff > 2000) {
          // Only re-anchor on extreme multi-second discontinuities (not slow trellis
          // search spikes of 200-800ms, which stay anchored to the exact BIS slot).
          this._resetSlotCalibration();
          this.rx.s0BaseOff = sampleOff;
        } else {
          // Track genuine long-term upward clock drift only if every sample over a full
          // PA beat cycle (~16 payloads) stays well above s0BaseOff; isolated PA beat
          // jitter or slow trellis search spikes never disturb s0BaseOff.
          if (sampleOff > this.rx.s0BaseOff + 15) {
            this.rx.s0HighStreak += 1;
            if (sampleOff < this.rx.s0MinHighOff) {
              this.rx.s0MinHighOff = sampleOff;
            }
            if (this.rx.s0HighStreak >= 16) {
              const delta = (this.rx.s0MinHighOff - this.rx.s0BaseOff) * 0.5;
              this.rx.s0BaseOff += delta;
              this._shiftCurrentSegment(delta);
              this.rx.s0HighStreak = 0;
              this.rx.s0MinHighOff = Infinity;
            }
          } else {
            this.rx.s0HighStreak = 0;
            this.rx.s0MinHighOff = Infinity;
          }
        }
        if (unwrappedC !== null) {
          this.rx.s0CConst = s0 - unwrappedC * framesPerPay;
        }
        this.rx.lastS0 = s0;
        slotEnd = s0 * sduMs + this.rx.s0BaseOff;
        slotStart = slotEnd - payPeriodMs;
      } else if (unwrappedC !== null && this.rx.s0CConst !== null && this.rx.s0BaseOff !== null) {
        const predictedS0 = unwrappedC * framesPerPay + this.rx.s0CConst;
        const predEnd = predictedS0 * sduMs + this.rx.s0BaseOff;
        // Allow up to 1500ms late arrival (e.g. slow trellis search on altered payloads)
        // while keeping XXXX aligned to its exact BIS audio slot.
        if (predEnd <= t + 50 && t - predEnd <= 1500) {
          slotEnd = predEnd;
          slotStart = slotEnd - payPeriodMs;
        }
      }

      // Clamp so the block is never drawn to the right of real arrival time.
      if (slotEnd > t) {
        const shift = slotEnd - t;
        slotEnd -= shift;
        slotStart -= shift;
      }

      const pendKey = `${protoInfo(version).hashHexLen}:${c}`;
      const payh = Number.isFinite(c) ? this.rx.pendingPayh.get(pendKey) : null;
      if (payh) {
        this.rx.pendingPayh.delete(pendKey);
      }

      const rows = res.length > 0 && this.rx.numBis > 0 && res.length % this.rx.numBis === 0
        ? this.rx.numBis
        : 1;
      const block = {
        segmentId: this.rx.s0SegmentId,
        slotStart,
        slotEnd,
        tr: t,
        c: Number.isFinite(c) ? c : 0,
        uc: unwrappedC,
        ts: Number.isFinite(ts) ? ts : null,
        v: version,
        n: Math.max(1, Math.round(res.length / rows)),
        numBis: rows,
        key: payloadKey(version, ts, c),
        res,
        isAlert: false,
        alertKind: '',
        paHashes: payh ? payh.pa : [],
        rxHashes: payh ? payh.rx : [],
        credit: pay.credit,
        txBlock: null,
      };
      this.rx.verifyBlocks.push(block);
      this._pairRxBlock(block);
      if (pay.credit !== null) {
        this._noteCredit(pay.credit, t);
      }

      this.rx.lastPayT = t;
      this.rx.lastPayC = block.c;
      this.rx.lastPayV = version;
      this.rx.lastPayRes = res;
      this.rx.lastTxHashes = block.txBlock ? block.txBlock.hashes : [];
      if (payh) {
        this.rx.lastPaHashes = payh.pa;
        this.rx.lastRxHashes = payh.rx;
      }
      if (res.includes('O')) {
        this.rx.lastOkT = t;
        this.rx.locked = true;
      }
      if (/^O+$/.test(res)) {
        this.rx.consecOkPayloads += 1;
        if (this.rx.earbudState === 'no_stream' && this.rx.gateState === 'AUTH') {
          this.rx.earbudState = 'listening';
        }
      } else {
        this.rx.consecOkPayloads = 0;
      }
      return;
    }

    if (ev.tag === 'ALR') {
      const kind = (f.kind || 'tamper').toLowerCase();
      const c = Number.parseInt(f.c, 10);
      this.rx.lastAlertT = t;
      this.rx.lastAlertKind = kind;
      this.rx.lastAlertC = Number.isFinite(c) ? c : this.rx.lastPayC;
      this.rx.consecOkPayloads = 0;
      if (kind === 'signature') {
        this.rx.cryptoErrActive = false;
      }

      // Payload-level alerts do not emit an A PAY block, so plot dedicated E / F blocks
      // anchored directly to real A ALR arrival time (E = payload alert, F = frozen PA).
      if (kind === 'replay' || kind === 'frozen_pa' || kind === 'signature' || kind === 'broadcast_id' || kind === 'malformed') {
        const ch = kind === 'frozen_pa' ? 'F' : 'E';
        // The alert's payload version sizes its block: `v=2` when the assistant knew
        // it, version 1 without it, and the stream's version for `malformed` (which
        // never has one). An alert never changes the stream's version: a replayed
        // payload may be of the other one.
        const alert = decodeEvent(ev);
        const streamV = this.rx.version === 2 ? 2 : 1;
        const alertV = alert.versionKnown ? alert.version : streamV;
        const rows = Math.max(1, this.rx.numBis || 1);
        const windows = alertV === streamV
          ? (this.rx.hashesPerBis || protoInfo(alertV).defaultWindows)
          : protoInfo(alertV).defaultWindows;
        const nCells = Math.max(1, Math.min(8, Math.round(windows * rows)));
        const res = ch.repeat(nCells);
        const payPeriodMs = alertV === streamV
          ? this.getPayloadPeriodMs(null, alertV)
          : protoInfo(alertV).framesPerWindow * windows * this.getSduIntervalMs();
        // Avoid duplicating an identical alert block within 90ms.
        const prev = this.rx.verifyBlocks.length > 0 ? this.rx.verifyBlocks[this.rx.verifyBlocks.length - 1] : null;
        if (!prev || !prev.isAlert || prev.alertKind !== kind || t - prev.tr >= 90) {
          this.rx.verifyBlocks.push({
            slotStart: t - payPeriodMs,
            slotEnd: t,
            tr: t,
            c: Number.isFinite(c) ? c : (this.rx.lastPayC ?? 0),
            uc: null,
            ts: null,
            v: alertV,
            n: nCells % rows === 0 ? nCells / rows : nCells,
            numBis: nCells % rows === 0 ? rows : 1,
            key: null,
            res,
            isAlert: true,
            alertKind: kind,
            paHashes: [],
            rxHashes: [],
            credit: null,
            txBlock: null,
          });
        }
      }
      return;
    }

    if (ev.tag === 'GATE') {
      const act = (f.act || '').toLowerCase();
      const bud = f.bud || '-';
      if (f.en !== undefined) {
        this.rx.gateEnabled = f.en !== '0';
      }
      if (act === 'disable') {
        this.rx.gateEnabled = false;
        this.rx.deauthPendingReauth = false;
        if (this.rx.gateState !== 'AUTH') {
          this._setGateState('AUTH', t, 'GATE OFF');
        }
      } else if (act === 'enable') {
        this.rx.gateEnabled = true;
        if (f.auth === '0' && this.rx.gateState !== 'DEAUTH') {
          this.rx.deauthPendingReauth = true;
          this._setGateState('DEAUTH', t, 'DEAUTH');
        }
      } else if (act === 'deauth' && (bud === '-' || this.rx.gateState !== 'DEAUTH')) {
        if (this.rx.gateEnabled) {
          this.rx.deauthPendingReauth = true;
          // The gate-level line tells why: `why=alert|tamper`, or `why=credit` when the
          // version 2 coverage credit ran out (1 s of audio played unverified).
          const why = bud === '-' ? (f.why || '').toLowerCase() : '';
          if (why === 'credit') {
            this.rx.creditDeauths += 1;
            this._setGateState('DEAUTH', t, 'DEAUTH · CREDIT', why);
          } else {
            this._setGateState('DEAUTH', t, 'DEAUTH', why);
          }
        }
      } else if (act === 'reauth' && (bud === '-' || this.rx.gateState !== 'AUTH')) {
        const why = (f.why || '').toLowerCase();
        const label = why === 'source'
          ? 'NEW SOURCE'
          : (this.rx.deauthPendingReauth ? 'RE-AUTH (3/3)' : 'AUTH');
        this.rx.deauthPendingReauth = false;
        this._setGateState('AUTH', t, label);
      }
      return;
    }

    if (ev.tag === 'EAR') {
      if (f.st) {
        this.rx.earbudState = f.st;
      }
      return;
    }

    if (ev.tag === 'LVL') {
      if (f.ear) {
        this.rx.earbudState = f.ear;
      }
      // Fallback envelope when native USB audio is not connected.
      if (this.audio.source !== 'usb' && this.audio.source !== 'demo' && !this.eb.audioUsbActive) {
        const rDb = Number.parseFloat(f.r);
        const lDb = Number.parseFloat(f.l);
        if (Number.isFinite(rDb) && Number.isFinite(lDb)) {
          this.audio.source = 'meter';
          this.audio.ebSource = 'meter';
          const rPeak = Math.min(1, Math.pow(10, rDb / 20) * 1.6);
          const lPeak = Math.min(1, Math.pow(10, lDb / 20) * 1.6);
          this.pushAudioSample(t, rPeak, lPeak, rDb, lDb);
        }
      }
    }
  }

  _ingestEbEvent(ev, t) {
    const f = ev.fields;
    this.eb.seenTelemetry = true;
    this.eb.lastEventT = t;
    if (f.bid) {
      this.eb.bid = f.bid.toLowerCase();
    }

    if (ev.tag === 'ADV') {
      if (f.act === 'on') this.eb.advOn = true;
      else if (f.act === 'off') this.eb.advOn = false;
      return;
    }

    if (ev.tag === 'CONN') {
      const act = (f.act || '').toLowerCase();
      if (act === 'connected' || act === 'security') {
        this.eb.assistantConnected = true;
        this.eb.assistants = Math.max(1, this.eb.assistants);
      } else if (act === 'disconnected') {
        this.eb.assistants = Math.max(0, this.eb.assistants - 1);
        this.eb.assistantConnected = this.eb.assistants > 0;
      }
      return;
    }

    if (ev.tag === 'BASS') {
      const act = (f.act || '').toLowerCase();
      if (act === 'pa_req') {
        if (!this.eb.paSynced) this.eb.paState = 'acquiring';
      } else if (act === 'pa_term' || act === 'removed') {
        this.eb.paSynced = false;
        this.eb.paState = 'idle';
        this.eb.bisSynced = false;
        this.eb.playing = false;
        this.eb.bisReq = 0;
      } else if (act === 'bis_req') {
        const bis = Number.parseInt(f.bis, 16);
        this.eb.bisReq = Number.isFinite(bis) ? bis : 0;
        if (this.eb.bisReq === 0) {
          this.eb.playing = false;
          this.eb.bisSynced = false;
        }
      }
      return;
    }

    if (ev.tag === 'PA') {
      const act = (f.act || '').toLowerCase();
      if (act === 'synced' || act === 'moved') {
        this.eb.paSynced = true;
        this.eb.paState = 'synced';
      } else if (act === 'lost' || act === 'delete') {
        this.eb.paSynced = false;
        this.eb.paState = 'idle';
        this.eb.bisSynced = false;
        this.eb.playing = false;
      }
      return;
    }

    if (ev.tag === 'BUD') {
      const act = (f.act || '').toLowerCase();
      if (act === 'pa_req' || act === 'scan' || act === 'past' || act === 'no_past' || act === 'pa_retry') {
        if (!this.eb.paSynced) this.eb.paState = 'acquiring';
      } else if (act === 'pa_synced') {
        this.eb.paSynced = true;
        this.eb.paState = 'synced';
      } else if (act === 'pa_lost' || act === 'pa_fail' || act === 'pa_off' || act === 'removed') {
        this.eb.paSynced = false;
        this.eb.paState = 'idle';
        this.eb.bisSynced = false;
        this.eb.playing = false;
      } else if (act === 'bis_req') {
        const bis = Number.parseInt(f.bis, 16);
        if (Number.isFinite(bis)) this.eb.bisReq = bis;
      } else if (act === 'big_sync') {
        const bis = Number.parseInt(f.bis, 16);
        this.eb.bisReq = Number.isFinite(bis) && bis > 0 ? bis : 1;
      } else if (act === 'big_synced') {
        this.eb.paSynced = true;
        this.eb.paState = 'synced';
        this.eb.bisSynced = true;
        this.eb.playing = true;
        const bis = Number.parseInt(f.bis, 16);
        this.eb.bisReq = Number.isFinite(bis) && bis > 0 ? bis : 1;
        this.eb.lastBigSyncT = t;
      } else if (act === 'big_stop' || act === 'big_lost' || act === 'big_fail') {
        this.eb.bisSynced = false;
        this.eb.playing = false;
        if (f.why === 'bis0') {
          this.eb.bisReq = 0;
        }
      }
      return;
    }

    if (ev.tag === 'BIG') {
      const act = (f.act || '').toLowerCase();
      if (act === 'lost' || act === 'stop') {
        this.eb.bisSynced = false;
        this.eb.playing = false;
      }
      return;
    }

    if (ev.tag === 'AUD') {
      const act = (f.act || '').toLowerCase();
      if (f.dt !== undefined) {
        const dtUs = Number.parseInt(f.dt, 10);
        if (dtUs === 7500 || dtUs === 10000) {
          const newSduMs = dtUs / 1000;
          if (this.rx.sduIntervalMs !== newSduMs) {
            this.rx.sduIntervalMs = newSduMs;
            this._resetSlotCalibration();
          }
        }
      }
      if (act === 'start') {
        if (!f.cfg || f.cfg === 'ok') {
          this.eb.playing = true;
          this.eb.bisSynced = true;
        }
      } else if (act === 'stop') {
        this.eb.playing = false;
      } else if (act === 'stat') {
        this.eb.playing = true;
        this.eb.bisSynced = true;
      }
      if (f.rms !== undefined) {
        const rms = Number.parseFloat(f.rms);
        if (Number.isFinite(rms)) {
          this.eb.lastAudRmsDb = rms;
          this.eb.lastAudT = t;
        }
      }
      if (f.peak !== undefined) {
        const pk = Number.parseFloat(f.peak);
        if (Number.isFinite(pk)) {
          this.eb.lastAudPeak = Math.min(1, pk > 1 ? pk / 32768 : pk);
          this.eb.lastAudT = t;
        }
      }
    }
  }

  /**
   * Push one stereo audio envelope sample (`rPeak`, `lPeak` in 0..1; dBFS values).
   */
  pushAudioSample(t, rPeak, lPeak, rDb, lDb, forceGatedMute = false) {
    const clampedR = Math.max(0, Math.min(1, rPeak));
    const clampedL = Math.max(0, Math.min(1, lPeak));
    const ebUnpaired = this.isRealEarbudActive() && this.eb.seenTelemetry && !this.eb.paSynced;
    const gatedMute = forceGatedMute || (!ebUnpaired && lDb < MUTED_LEFT_DB && rDb > ACTIVE_RIGHT_DB);

    this.audio.lastRDb = rDb;
    this.audio.lastLDb = lDb;
    this.audio.samples.push({
      t,
      rPeak: clampedR,
      lPeak: clampedL,
      rDb,
      lDb,
      gatedMute,
    });

    if (gatedMute) {
      if (!this.audio.activeMuteSpan) {
        const sp = { startT: t, endT: t };
        this.audio.gatedMuteSpans.push(sp);
        this.audio.activeMuteSpan = sp;
      } else {
        this.audio.activeMuteSpan.endT = t;
      }
    } else if (this.audio.activeMuteSpan) {
      this.audio.activeMuteSpan.endT = t;
      this.audio.activeMuteSpan = null;
    }
  }

  /**
   * Compute live LED states for both nRF5340 DKs matching firmware behavior.
   */
  getLedStates(nowMs) {
    const txActiveFault = Boolean(this.tx.activeFault) &&
      (this.tx.activeFault.armedOnly ||
        nowMs - this.tx.activeFault.lastT < 900 ||
        this.tx.faultSpans.some((s) => s.active));

    const txLeds = {
      l1: this.tx.streaming && !this.tx.suspended && (nowMs - this.tx.lastPayT < 3500 || Boolean(this.tx.activeFreeze)),
      l2: nowMs - this.tx.lastPayT < 95,
      l3: !this.tx.hashOn,
      l4: txActiveFault || Boolean(this.tx.activeFreeze),
    };

    const rxGap = this.rx.bigSynced && this.rx.lastOkT > -1e8 && (nowMs - this.rx.lastOkT > 1000);
    const rxDeauthBlink = this.rx.gateState === 'DEAUTH' && ((Math.floor(nowMs / 250) & 1) === 0);
    const rxAlertOn = (nowMs - this.rx.lastAlertT < 3000) || rxDeauthBlink;

    const rxLeds = {
      l1: this.rx.bigSynced,
      l2: nowMs - this.rx.lastOkT < 110,
      l3: rxGap,
      l4: rxAlertOn,
    };

    // Earbud Emulator LEDs matching apps/earbud/README.md:
    // L1: solid ON when assistant connected, 100ms/2s flash when advertising
    // L2: ~5 Hz pulse when BIG synced & decoding
    // L3: solid ON when PA synced, 2 Hz blink when acquiring PA
    // L4: 2 Hz blink when gated off (PA synced & bis=0)
    const blink2Hz = (Math.floor(nowMs / 250) & 1) === 0;
    const ebLeds = {
      l1: this.eb.assistantConnected || ((this.eb.advOn || this.eb.connected) && (nowMs % 2000) < 120),
      l2: this.eb.bisSynced && this.eb.playing && (nowMs % 200) < 70,
      l3: this.eb.paSynced || (this.eb.paState === 'acquiring' && blink2Hz),
      l4: this.eb.paSynced && !this.eb.bisSynced && this.eb.bisReq === 0 && blink2Hz,
    };

    return { tx: txLeds, rx: rxLeds, eb: ebLeds };
  }

  /**
   * Remove samples older than HISTORY_MS to bound memory indefinitely.
   * While paused, preserve the frozen [pausedAtMs - HISTORY_MS, pausedAtMs] view
   * and trim only the middle gap between pausedAtMs and the live tail so memory
   * remains bounded even across long pauses.
   */
  prune(nowMs) {
    const paused = this.pausedAtMs !== null;
    const refOld = paused ? Math.min(nowMs, this.pausedAtMs) : nowMs;
    const oldCutoff = refOld - HISTORY_MS;
    const liveCutoff = nowMs - HISTORY_MS;
    const pauseKeepEnd = paused ? this.pausedAtMs + 500 : -Infinity;

    const pruneArray = (arr, key, maxPausedLen) => {
      let i = 0;
      while (i < arr.length && arr[i][key] < oldCutoff) {
        i += 1;
      }
      if (i > 0) {
        arr.splice(0, i);
      }
      if (paused && arr.length > maxPausedLen && liveCutoff > pauseKeepEnd) {
        let gapStart = -1;
        let gapEnd = -1;
        for (let j = 0; j < arr.length; j += 1) {
          const tv = arr[j][key];
          if (tv > pauseKeepEnd && tv < liveCutoff) {
            if (gapStart === -1) gapStart = j;
            gapEnd = j + 1;
          }
        }
        if (gapStart !== -1 && gapEnd > gapStart) {
          arr.splice(gapStart, gapEnd - gapStart);
        }
      }
    };

    pruneArray(this.tx.paBlocks, 'endT', 400);
    pruneArray(this.tx.faultSpans, 'endT', 400);
    pruneArray(this.tx.freezeSpans, 'endT', 400);
    pruneArray(this.tx.protoMarks, 't', 400);
    pruneArray(this.rx.verifyBlocks, 'tr', 400);
    pruneArray(this.rx.versionMarks, 't', 400);
    pruneArray(this.audio.samples, 't', 3200);
    pruneArray(this.audio.gatedMuteSpans, 'endT', 400);

    // Coverage credit steps: keep the last one before the window start as its anchor.
    const credit = this.rx.creditTrack;
    while (credit.length > 1 && credit[1].t < oldCutoff) {
      credit.shift();
    }
    if (paused && credit.length > 400 && liveCutoff > pauseKeepEnd) {
      let gapStart = -1;
      let gapEnd = -1;
      for (let j = 1; j < credit.length; j += 1) {
        const tv = credit[j].t;
        if (tv > pauseKeepEnd && tv < liveCutoff) {
          if (gapStart === -1) gapStart = j;
          gapEnd = j + 1;
        }
      }
      if (gapStart !== -1 && gapEnd - gapStart > 1) {
        credit.splice(gapStart, gapEnd - gapStart - 1);
      }
    }

    // Keep at least one gate history anchor before the window start.
    while (this.rx.gateHistory.length > 2 && this.rx.gateHistory[1].t < oldCutoff) {
      this.rx.gateHistory.shift();
    }
    if (paused && this.rx.gateHistory.length > 400 && liveCutoff > pauseKeepEnd) {
      let gapStart = -1;
      let gapEnd = -1;
      for (let j = 1; j < this.rx.gateHistory.length; j += 1) {
        const tv = this.rx.gateHistory[j].t;
        if (tv > pauseKeepEnd && tv < liveCutoff) {
          if (gapStart === -1) gapStart = j;
          gapEnd = j + 1;
        }
      }
      // Leave the last transition in the gap as the anchor for resuming live view.
      if (gapStart !== -1 && gapEnd - gapStart > 1) {
        this.rx.gateHistory.splice(gapStart, gapEnd - gapStart - 1);
      }
    }

    for (const [c, entry] of this.rx.pendingPayh.entries()) {
      if (nowMs - entry.t > 4000) {
        this.rx.pendingPayh.delete(c);
      }
    }
  }
}
