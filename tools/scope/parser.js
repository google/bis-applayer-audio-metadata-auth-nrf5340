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
 * Structured log and shell-status parser for ABISA broadcaster (T),
 * broadcast assistant (A; legacy R accepted), and earbud emulator (E)
 * telemetry matching docs/log_format.md.
 *
 * A stream carries payload version 1 or 2 and may switch while it runs, so the
 * version is decided per line: `v=2` marks a version 2 payload, and a line
 * without `v=` (every line of older firmware) is version 1.
 */

const ANSI_RE = /\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07/g;
const LINE_RE = /^\s*(?:\[[^\]]+\]\s*)?(-?\d+)\s+([TAER#])\s+([A-Z0-9_]{2,6})(?:\s+(.*))?$/;
const KV_RE = /([A-Za-z0-9_]+)=("[^"]*"|\S+)/g;
const HEX_RE = /^[0-9a-f]+$/i;
const DASH_RE = /^-+$/;

/** The coverage credit of a version 2 stream runs from 0 to this (1 s of audio). */
export const CREDIT_MAX = 10;

/**
 * What differs between the 2 payload versions, as far as the logs show it:
 *  - version 1: AES-CMAC hashes of 4 octets (8 hex digits) over windows of 5
 *    frames (50ms), N = 4 windows per BIS, 16-bit Counter;
 *  - version 2: salted SHA-256 hashes of 8 octets (16 hex digits) over windows
 *    of 10 frames (100ms), N = 2 windows per BIS, 8-bit Counter (wraps 255 -> 0).
 * `payLineHashes`, `payhLineHashes` and `rxPayhLineHashes` are the most hashes
 * on one `T PAY`, `T PAYH` and `A PAYH` line.
 */
export const PROTO = Object.freeze({
  1: Object.freeze({
    version: 1,
    hashName: 'CMAC',
    hashHexLen: 8,
    framesPerWindow: 5,
    defaultWindows: 4,
    counterBits: 16,
    payLineHashes: 8,
    payhLineHashes: 14,
    rxPayhLineHashes: 6,
  }),
  2: Object.freeze({
    version: 2,
    hashName: 'SHA-256',
    hashHexLen: 16,
    framesPerWindow: 10,
    defaultWindows: 2,
    counterBits: 8,
    payLineHashes: 4,
    payhLineHashes: 7,
    rxPayhLineHashes: 4,
  }),
});

/**
 * Constants of a payload version (anything but 2 is treated as version 1).
 */
export function protoInfo(version) {
  return PROTO[version === 2 ? 2 : 1];
}

export const RESULT_LABELS = Object.freeze({
  O: 'ok',
  X: 'tamper',
  L: 'loss',
  S: 'slip',
  G: 'gap',
  N: 'noframes',
  A: 'ambiguous',
  U: 'unresolved',
  P: 'unplaced',
  B: 'unsupported_bis',
});

/**
 * Strip ANSI terminal escape sequences and control characters (except tab).
 */
export function stripAnsi(text) {
  return String(text)
    .replace(ANSI_RE, '')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
}

/**
 * Parse a single structured ABISA log line.
 * Returns null if the line is shell output, prompt text, or non-structured.
 */
export function parseLogLine(raw) {
  const clean = stripAnsi(raw).replace(/\r?\n$/, '').trim();
  if (!clean) {
    return null;
  }
  const match = LINE_RE.exec(clean);
  if (!match) {
    return null;
  }
  const ms = Number.parseInt(match[1], 10);
  if (!Number.isFinite(ms)) {
    return null;
  }
  const side = match[2];
  const tag = match[3];
  const rest = match[4] || '';
  const fields = {};
  KV_RE.lastIndex = 0;
  let kv;
  while ((kv = KV_RE.exec(rest)) !== null) {
    let val = kv[2];
    if (val.length >= 2 && val.startsWith('"') && val.endsWith('"')) {
      val = val.slice(1, -1);
    }
    fields[kv[1]] = val;
  }
  return { ms, side, tag, fields, raw: clean };
}

/**
 * Parse comma-separated hex hash lists (e.g. "a1b2c3d4,11223344").
 */
export function parseHashList(str) {
  if (!str || str === '-') {
    return [];
  }
  return str
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/**
 * True for a hash that was not computed or not logged (a run of dashes).
 */
export function isMissingHash(hash) {
  return typeof hash === 'string' && DASH_RE.test(hash);
}

/**
 * True for a logged hash value (hex digits only).
 */
export function isHexHash(hash) {
  return typeof hash === 'string' && HEX_RE.test(hash);
}

/**
 * Hex digits per hash in a list: 8 in version 1, 16 in version 2. Dashes stand
 * in for a missing hash with the same length, so any entry will do; 0 for an
 * empty list.
 */
export function hashHexLen(list) {
  if (!list || list.length === 0) {
    return 0;
  }
  for (const h of list) {
    if (isHexHash(h)) {
      return h.length;
    }
  }
  return list[0].length;
}

/**
 * The payload version that logs hashes of this many hex digits, or null.
 */
export function versionOfHashLen(hexLen) {
  if (hexLen === PROTO[2].hashHexLen) return 2;
  if (hexLen === PROTO[1].hashHexLen) return 1;
  return null;
}

/**
 * Compare a signed PA hash with a locally computed one, as hex strings of equal
 * length. Returns 'match', 'differ', 'missing' (one of them is not a hash), or
 * 'incomparable' (the lengths differ: a version 1 hash is never compared with
 * a version 2 hash).
 */
export function compareHashes(a, b) {
  if (!isHexHash(a) || !isHexHash(b)) {
    return 'missing';
  }
  if (a.length !== b.length) {
    return 'incomparable';
  }
  return a.toLowerCase() === b.toLowerCase() ? 'match' : 'differ';
}

function toInt(val) {
  if (val === undefined || val === null || !/^-?\d+$/.test(String(val))) {
    return null;
  }
  const n = Number.parseInt(val, 10);
  return Number.isFinite(n) ? n : null;
}

/**
 * Payload version of a `T PAY`, `A PAY` or `A ALR` line: `v=2` marks version 2,
 * and a line without `v=` is version 1.
 */
export function payloadVersion(fields) {
  return toInt(fields && fields.v) === 2 ? 2 : 1;
}

/**
 * Coverage credit field (`cr=`, or `v=` of `A INF kind=credit`): 0..10, or null.
 */
export function parseCredit(val) {
  const n = toInt(val);
  return n !== null && n >= 0 && n <= CREDIT_MAX ? n : null;
}

/**
 * Counter or counter range of a `T FLT` line (`c=79`, `c=4507-4519`). A version
 * 2 range may wrap (`c=254-1` is 254, 255, 0, 1). Returns { from, to } or null.
 */
export function parseCounterRange(str) {
  const m = /^(\d+)(?:-(\d+))?$/.exec(String(str === undefined || str === null ? '' : str));
  if (!m) {
    return null;
  }
  const from = Number.parseInt(m[1], 10);
  return { from, to: m[2] !== undefined ? Number.parseInt(m[2], 10) : from };
}

/**
 * Payloads in a counter range, counting across the wrap of a `bits`-bit counter.
 */
export function counterRangeLength(range, bits = 16) {
  if (!range) {
    return 0;
  }
  const mod = 2 ** bits;
  return ((((range.to - range.from) % mod) + mod) % mod) + 1;
}

/**
 * What a `T FLT` line expects of the assistant (`exp=`): `alr:<alert kind>` (an
 * alert), `cv:<reason>` (can't verify, no alert) or, in version 2, `ok` (the
 * payload verifies normally). Returns { outcome, detail } with outcome 'alert',
 * 'cant_verify', 'ok' or 'unknown'; null without `exp=`.
 */
export function parseExpectation(str) {
  if (!str) {
    return null;
  }
  if (str === 'ok') {
    return { outcome: 'ok', detail: '' };
  }
  const m = /^(alr|cv):(.+)$/.exec(str);
  if (!m) {
    return { outcome: 'unknown', detail: str };
  }
  return { outcome: m[1] === 'alr' ? 'alert' : 'cant_verify', detail: m[2] };
}

function decodeTx(tag, f) {
  if (tag === 'PAY') {
    const hashes = parseHashList(f.h);
    return {
      type: 'tx_pay',
      version: payloadVersion(f),
      counter: toInt(f.c),
      timestamp: toInt(f.ts),
      firstFrame: toInt(f.f),
      hashes,
      hashHexLen: hashHexLen(hashes),
      bid: f.bid ? f.bid.toLowerCase() : '',
      fault: f.flt || '',
      replayed: f.flt === 'replay' || f.h === '-' || f.f === '-',
    };
  }
  if (tag === 'PAYH') {
    const hashes = parseHashList(f.h);
    const index = toInt(f.i);
    return {
      type: 'tx_payh',
      counter: toInt(f.c),
      index: index !== null && index >= 0 ? index : 0,
      hashes,
      hashHexLen: hashHexLen(hashes),
    };
  }
  if (tag === 'INF') {
    const kind = f.kind || '';
    if (kind === 'start' || kind === 'proto') {
      // `v=` is the payload version here; `n=` is the windows per BIS of that version.
      const v = toInt(f.v);
      const n = toInt(f.n);
      const b = toInt(f.b);
      return {
        type: kind === 'start' ? 'tx_start' : 'tx_proto',
        kind,
        // `T INF kind=start` of older firmware has no `v=`: version 1.
        version: v === 1 || v === 2 ? v : (kind === 'start' && f.v === undefined ? 1 : null),
        windows: n !== null && n >= 1 && n <= 8 ? n : null,
        numBis: b !== null && b >= 1 && b <= 8 ? b : null,
        // First counter of the new version (`kind=proto`).
        counter: toInt(f.c),
      };
    }
    return { type: 'tx_info', kind };
  }
  if (tag === 'FLT') {
    return {
      type: 'tx_fault',
      kind: f.kind || '',
      phase: (f.ev || '').toLowerCase(),
      expect: parseExpectation(f.exp),
      counters: parseCounterRange(f.c),
    };
  }
  if (tag === 'NOWR') {
    return { type: 'tx_nowr', counter: toInt(f.c), why: f.why || '' };
  }
  return null;
}

function decodeRx(tag, f) {
  if (tag === 'PAY') {
    const version = payloadVersion(f);
    return {
      type: 'rx_pay',
      version,
      counter: toInt(f.c),
      timestamp: toInt(f.ts),
      startSlot: toInt(f.s0),
      res: f.res || '',
      ok: toInt(f.ok),
      tam: toInt(f.tam),
      cv: toInt(f.cv),
      // Coverage credit when the line was written (version 2 only).
      credit: version === 2 ? parseCredit(f.cr) : null,
    };
  }
  if (tag === 'PAYH') {
    const pa = parseHashList(f.pa);
    const rx = parseHashList(f.rx);
    const index = toInt(f.i);
    return {
      type: 'rx_payh',
      counter: toInt(f.c),
      index: index !== null && index >= 0 ? index : 0,
      pa,
      rx,
      hashHexLen: hashHexLen(pa) || hashHexLen(rx),
    };
  }
  if (tag === 'ALR') {
    return {
      type: 'rx_alert',
      kind: (f.kind || 'tamper').toLowerCase(),
      counter: toInt(f.c),
      window: toInt(f.w),
      frames: toInt(f.n),
      version: payloadVersion(f),
      // `malformed` has no `v=` in either version: its payload version is not known.
      versionKnown: f.v !== undefined || (f.kind || '').toLowerCase() !== 'malformed',
    };
  }
  if (tag === 'INF') {
    // `A INF` carries a generic `v=<value>`; it is a credit or a payload version
    // only for these 2 kinds.
    const kind = f.kind || '';
    if (kind === 'credit') {
      return { type: 'rx_credit', kind, credit: parseCredit(f.v) };
    }
    if (kind === 'version') {
      const v = toInt(f.v);
      return { type: 'rx_version', kind, version: v === 1 || v === 2 ? v : null };
    }
    return { type: 'rx_info', kind, value: toInt(f.v) };
  }
  if (tag === 'GATE') {
    return {
      type: 'rx_gate',
      act: (f.act || '').toLowerCase(),
      bud: f.bud || '-',
      // Gate-level deauthentication: `why=alert|tamper|credit`.
      why: (f.why || '').toLowerCase(),
    };
  }
  if (tag === 'STAT') {
    return {
      type: 'rx_stat',
      ok: toInt(f.ok),
      tam: toInt(f.tam),
      cv: toInt(f.cv),
      // Coverage credit now, its lowest value since the stream started, and the
      // times it reached 0. A version 1 stream reports 10, 10 and 0.
      credit: parseCredit(f.cr),
      creditMin: parseCredit(f.crmin),
      creditOut: toInt(f.crout),
    };
  }
  return null;
}

/**
 * Decode the fields of a parsed line that the scope's version handling needs:
 * payload version, hashes, counters, coverage credit, gate reason and fault
 * expectation. Returns a typed record (`type` is `tx_pay`, `tx_payh`,
 * `tx_start`, `tx_proto`, `tx_info`, `tx_fault`, `tx_nowr`, `rx_pay`,
 * `rx_payh`, `rx_alert`, `rx_credit`, `rx_version`, `rx_info`, `rx_gate` or
 * `rx_stat`), or null for a line with nothing version-specific.
 */
export function decodeEvent(ev) {
  if (!ev || !ev.fields) {
    return null;
  }
  if (ev.side === 'T') {
    return decodeTx(ev.tag, ev.fields);
  }
  if (ev.side === 'A' || ev.side === 'R') {
    return decodeRx(ev.tag, ev.fields);
  }
  return null;
}

/**
 * Inspect non-structured shell output lines (for example `abisa status`) to
 * identify board role (TX, BA/'RX', or EB) and extract initial configuration metadata.
 */
export function parseStatusProse(raw) {
  const clean = stripAnsi(raw).trim();
  if (!clean) {
    return null;
  }
  // Earbud Emulator status banner: `abisa earbud; name "abisa earbud", location 1, max BIS 1`
  const ebBanner = /^abisa earbud;\s*name\s+"([^"]*)",\s*location\s+([0-9a-fA-F]+),\s*max BIS\s+(\d+)/i.exec(clean);
  if (ebBanner) {
    return {
      role: 'EB',
      kind: 'banner',
      name: ebBanner[1],
      location: Number.parseInt(ebBanner[2], 16),
      maxBis: Number.parseInt(ebBanner[3], 10),
    };
  }
  if (/^abisa earbud\b/i.test(clean)) {
    return { role: 'EB', kind: 'banner' };
  }
  // Earbud state line: `adv on, assistants 1, pa_sync synced, big yes, past from assistant, evdrop 0`
  const ebState = /^adv\s+(on|off),\s*assistants\s+(\d+),\s*pa_sync\s+(\w+),\s*big\s+(\w+)/.exec(clean);
  if (ebState) {
    return {
      role: 'EB',
      kind: 'state',
      advOn: ebState[1] === 'on',
      assistants: Number.parseInt(ebState[2], 10),
      paSync: ebState[3],
      bigSynced: ebState[4] === 'yes',
    };
  }
  // Earbud audio line: `audio: streaming, sr 16000 ..., last rms -18.4 dBFS`
  const ebAudio = /^audio:\s*(streaming|stopped),.*last rms\s+(-?[0-9.]+|-inf)\s*dBFS/i.exec(clean);
  if (ebAudio) {
    const rmsVal = ebAudio[2].toLowerCase() === '-inf' ? -90 : Number.parseFloat(ebAudio[2]);
    return {
      role: 'EB',
      kind: 'audio',
      streaming: ebAudio[1] === 'streaming',
      rmsDb: Number.isFinite(rmsVal) ? rmsVal : -90,
    };
  }
  // Assistant status banner: `abisa assistant; company 0xffff, test key TRUSTED` (or legacy `abisa receiver;`)
  if (/^abisa (?:assistant|receiver)\b/i.test(clean)) {
    return { role: 'RX', kind: 'banner' };
  }
  // Assistant sync line: `sync: streaming, bid a9d2d2, name "abisa TX", BASE BISes 1, synced 1 (mask 1)`
  const rxSync = /^sync:\s*([^,]+),\s*bid\s+([0-9a-fA-F]+),\s*name\s+"([^"]*)"/.exec(clean);
  if (rxSync) {
    return {
      role: 'RX',
      kind: 'sync',
      syncState: rxSync[1].trim(),
      bid: rxSync[2].toLowerCase(),
      name: rxSync[3],
    };
  }
  // Assistant gate status line: `gate: on, source yes, authenticated, streak 0, ...`
  const rxGate = /^gate:\s*(on|off),\s*source\s+(yes|no),\s*(authenticated|DEAUTHENTICATED)\b/.exec(clean);
  if (rxGate) {
    return {
      role: 'RX',
      kind: 'gate',
      enabled: rxGate[1] === 'on',
      haveSource: rxGate[2] === 'yes',
      authenticated: rxGate[3] !== 'DEAUTHENTICATED',
    };
  }
  // TX status banner: `name "abisa TX", Broadcast ID a9d2d2, B=1, N=4, streaming`
  const txBanner = /^name\s+"([^"]*)",\s*Broadcast ID\s+([0-9a-fA-F]+),\s*B=(\d+),\s*N=(\d+),\s*(.+)$/.exec(clean);
  if (txBanner) {
    return {
      role: 'TX',
      kind: 'banner',
      name: txBanner[1],
      bid: txBanner[2].toLowerCase(),
      numBis: Number.parseInt(txBanner[3], 10),
      numHashes: Number.parseInt(txBanner[4], 10),
      // The state is the first item of the tail, whatever a later firmware appends.
      streamState: txBanner[5].split(/[,;(]/)[0].trim(),
    };
  }
  // Payload version line of `abisa status` and `abisa proto` on the broadcaster:
  // `payload version 2 (salted SHA-256, 2 x 100ms windows per BIS, 200ms payloads)`.
  // The wording is not fixed, so only the number after "payload version" (and, if
  // present, the window count) is read, and the line names no board role: the
  // `v=` of the log lines stays the authority.
  const protoLine = /^payload version\s+(\d+)\b(.*)$/i.exec(clean);
  if (protoLine) {
    const version = Number.parseInt(protoLine[1], 10);
    const win = /(\d+)\s*x\s*[0-9.]+\s*ms\s+windows/i.exec(protoLine[2]);
    const windows = win ? Number.parseInt(win[1], 10) : null;
    return {
      role: null,
      kind: 'proto',
      version: version === 1 || version === 2 ? version : null,
      windows: windows !== null && windows >= 1 && windows <= 8 ? windows : null,
    };
  }
  // TX radio off: `radio off: not broadcasting, ...`
  if (/^radio off:/i.test(clean)) {
    return { role: 'TX', kind: 'radio_off' };
  }
  // TX settings line: `hash on, lag on, spacing 100ms, PA interval 100ms..., signal varied...`
  const txCfg = /^hash\s+(on|off),\s*lag\s+(on|off),\s*spacing\s+(\d+)\s*ms,\s*PA interval\s+([0-9.]+)\s*ms(?:[^,]*),\s*signal\s+([^,]+)/.exec(clean);
  if (txCfg) {
    return {
      role: 'TX',
      kind: 'config',
      hashOn: txCfg[1] === 'on',
      lagOn: txCfg[2] === 'on',
      spacingMs: Number.parseInt(txCfg[3], 10),
      paIntervalMs: Number.parseFloat(txCfg[4]),
      signal: txCfg[5].trim(),
    };
  }
  // Shell prompt confirmation (`uart:~$` or `rtt:~$`)
  if (/(?:uart|rtt):~\$/.test(clean)) {
    return { role: null, kind: 'prompt' };
  }
  return null;
}

/**
 * Unwrap a counter of `bits` bits given the previous unwrapped value: the
 * nearest value to it that is the counter modulo 2^bits. 16 bits for version 1,
 * 8 bits for version 2 (the Counter on air wraps 255 -> 0).
 */
export function unwrapCounter(rawCounter, prevUnwrapped, bits = 16) {
  const mod = 2 ** bits;
  const half = mod / 2;
  const raw = ((rawCounter % mod) + mod) % mod;
  if (prevUnwrapped === null || prevUnwrapped === undefined) {
    return raw;
  }
  const prev = ((prevUnwrapped % mod) + mod) % mod;
  let diff = raw - prev;
  if (diff < -half) {
    diff += mod;
  } else if (diff > half) {
    diff -= mod;
  }
  return prevUnwrapped + diff;
}

/**
 * Unwrap a 16-bit counter given the previous unwrapped value.
 */
export function unwrapCounter16(rawCounter, prevUnwrapped) {
  return unwrapCounter(rawCounter, prevUnwrapped, 16);
}

/**
 * Unwrap the on-air Counter of a payload next to the previous payload seen from
 * the same device (`prev` is { uc, ts } or null), so that payloads order across
 * the wrap. The version 2 Counter is 8 bits, so after a long gap the nearest
 * value can be a whole turn off; the Timestamp then breaks the tie, since it
 * advances by at least 1 before the Counter wraps: a payload with a later
 * Timestamp lies ahead of the previous one, and one with an earlier Timestamp (a
 * replayed payload) lies behind it. Version 1's 16-bit Counter needs no such help.
 */
export function unwrapPayloadCounter(rawCounter, timestamp, prev, version) {
  const bits = protoInfo(version).counterBits;
  const havePrev = Boolean(prev) && Number.isFinite(prev.uc);
  let uc = unwrapCounter(rawCounter, havePrev ? prev.uc : null, bits);
  if (havePrev && bits < 16 && Number.isFinite(timestamp) && Number.isFinite(prev.ts)) {
    const mod = 2 ** bits;
    if (timestamp > prev.ts && uc <= prev.uc) {
      uc += mod;
    } else if (timestamp < prev.ts && uc >= prev.uc) {
      uc -= mod;
    }
  }
  return uc;
}

/**
 * Key that names 1 payload in both the broadcaster's and the assistant's log:
 * version, Timestamp and on-air Counter. The (Timestamp, Counter) pair is unique
 * for hours even with the 8-bit Counter of version 2, and the version keeps a
 * version 1 payload from ever pairing with a version 2 one. Null if either
 * number is missing.
 */
export function payloadKey(version, timestamp, counter) {
  if (!Number.isFinite(timestamp) || !Number.isFinite(counter)) {
    return null;
  }
  return `${version === 2 ? 2 : 1}:${timestamp}:${counter}`;
}
