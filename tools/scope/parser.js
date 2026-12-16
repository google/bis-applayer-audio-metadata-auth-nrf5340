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
 */

const ANSI_RE = /\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07/g;
const LINE_RE = /^\s*(?:\[[^\]]+\]\s*)?(-?\d+)\s+([TAER#])\s+([A-Z0-9_]{2,6})(?:\s+(.*))?$/;
const KV_RE = /([A-Za-z0-9_]+)=("[^"]*"|\S+)/g;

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
      streamState: txBanner[5].trim(),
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
 * Unwrap a 16-bit counter given the previous unwrapped value.
 */
export function unwrapCounter16(rawCounter, prevUnwrapped) {
  const c16 = rawCounter & 0xffff;
  if (prevUnwrapped === null || prevUnwrapped === undefined) {
    return c16;
  }
  const prev16 = ((prevUnwrapped % 65536) + 65536) % 65536;
  let diff = c16 - prev16;
  if (diff < -32768) {
    diff += 65536;
  } else if (diff > 32768) {
    diff -= 65536;
  }
  return prevUnwrapped + diff;
}
