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
 * Built-in real-time ABISA Demo Simulator & Offline Log Replayer.
 *
 * Generates genuine docs/log_format.md TX, Assistant, and Earbud telemetry lines
 * plus stereo audio envelopes so users can verify the scope immediately without
 * hardware, trigger live faults interactively, or replay saved TX/BA/EB logs.
 */

import { parseLogLine } from './parser.js';

function fakeHashHex(seed) {
  let x = (seed >>> 0) ^ 0x9e3779b9;
  x = Math.imul(x ^ (x >>> 16), 0x85ebca6b) >>> 0;
  x = Math.imul(x ^ (x >>> 13), 0xc2b2ae35) >>> 0;
  x = (x ^ (x >>> 16)) >>> 0;
  return x.toString(16).padStart(8, '0');
}

function makePayloadHashes(counter, salt = 0) {
  return [0, 1, 2, 3].map((w) => fakeHashHex(counter * 17 + w * 4099 + salt));
}

export class DemoSimulator {
  constructor(callbacks) {
    this.cb = callbacks; // { onTxLine, onRxLine, onEbLine, onAudioSample }
    this.running = false;
    this.autoShowcase = false;
    this.withEarbud = false;
    this._tickTimer = null;
    this._audioTimer = null;
    this._startWallMs = 0;
    this._counter = 100;
    this._s0 = 0;
    this._okTotal = 0;
    this._tamTotal = 0;
    this._gateEnabled = true;
    this._gateState = 'AUTH';
    this._earbudState = 'listening';
    this._reauthStreak = 0;
    this._hashOn = true;
    this._signal = 'varied';
    this._paIntervalMs = 100;
    this._ebAdvOn = true;
    this._ebConnected = true;
    this._history = []; // past payloads for replay

    // Active fault state
    this._faultKind = null; // 'alter45' | 'replay' | 'freeze' | null
    this._faultRemaining = 0; // payloads remaining
    this._faultElapsed = 0; // payloads elapsed in current fault
    this._replayAge = 10;
    this._showcaseTick = 0;
  }

  start({ autoShowcase = false, withEarbud = false } = {}) {
    this.stop();
    this.running = true;
    this.autoShowcase = autoShowcase;
    this.withEarbud = withEarbud;
    this._startWallMs = performance.now();
    this._counter = 10420;
    this._s0 = 200;
    this._okTotal = 0;
    this._tamTotal = 0;
    this._gateEnabled = true;
    this._gateState = 'AUTH';
    this._earbudState = 'listening';
    this._reauthStreak = 0;
    this._hashOn = true;
    this._signal = 'varied';
    this._paIntervalMs = 100;
    this._ebAdvOn = true;
    this._ebConnected = true;
    this._history = [];
    this._faultKind = null;
    this._faultRemaining = 0;
    this._showcaseTick = 0;

    const now = performance.now();
    const u = this._uptime(now);
    this.cb.onTxLine(`${u} T INF kind=broadcast_id bid=a9d2d2 name="abisa TX" fixed=1`, now);
    this.cb.onTxLine(`${u} T INF kind=streaming`, now);
    this.cb.onRxLine(`${u} A SYNC pa=synced bid=a9d2d2 name="abisa TX" interval_ms=100.00`, now);
    this.cb.onRxLine(`${u} A SYNC big=synced bis=1 after_pa_ms=180`, now);
    this.cb.onRxLine(`${u} A INF kind=locked v=0`, now);
    this.cb.onRxLine(`${u} A EAR st=listening from=joining why=joined d=60`, now);
    if (this.withEarbud && this.cb.onEbLine) {
      this.cb.onEbLine(`${u} E CONN act=connected addr=d1:e2:f3:04:05:06`, now);
      this.cb.onEbLine(`${u} E BASS act=pa_req src=0 bid=a9d2d2 sid=0 past=1`, now);
      this.cb.onEbLine(`${u} E BUD act=pa_synced src=0 via=past`, now);
      this.cb.onEbLine(`${u} E BASS act=bis_req src=0 bis=1`, now);
      this.cb.onEbLine(`${u} E BUD act=big_synced src=0 bis=1 ms=60`, now);
      this.cb.onEbLine(`${u} E AUD act=start cfg=ok codec=06 sr=16000 dt=10000 octets=40 ch=1`, now);
    }

    // Pre-seed a brief clean tail so the scope isn't empty on frame 0.
    this._tickPayload();
    this._tickTimer = setInterval(() => this._tickPayload(), 200);
    this._audioTimer = setInterval(() => this._tickAudio(), 16);
  }

  stop() {
    this.running = false;
    if (this._tickTimer) {
      clearInterval(this._tickTimer);
      this._tickTimer = null;
    }
    if (this._audioTimer) {
      clearInterval(this._audioTimer);
      this._audioTimer = null;
    }
  }

  setAutoShowcase(enabled) {
    this.autoShowcase = Boolean(enabled);
    if (this.autoShowcase) {
      this._showcaseTick = 0;
    }
  }

  _uptime(now) {
    return Math.max(1000, Math.round(now - this._startWallMs + 12000));
  }

  /**
   * Handle TX, Assistant ('RX'), and optional Earbud ('EB') shell commands while
   * Demo Simulator is active.
   */
  handleCommand(slot, rawCmd) {
    if (!this.running) return false;
    const cmd = rawCmd.trim().toLowerCase();
    const now = performance.now();
    const u = this._uptime(now);

    if (slot === 'TX') {
      if (cmd.startsWith('abisa fault alter45')) {
        const parts = cmd.split(/\s+/);
        const sec = Math.max(1, Number.parseFloat(parts[3]) || 3);
        this._armFault('alter45', Math.max(2, Math.round(sec * 5)), now);
        return true;
      }
      if (cmd.startsWith('abisa fault replay')) {
        const parts = cmd.split(/\s+/);
        this._replayAge = Math.max(2, Number.parseInt(parts[3], 10) || 10);
        const count = Math.max(1, Number.parseInt(parts[4], 10) || 5);
        this._armFault('replay', count, now);
        return true;
      }
      if (cmd.startsWith('abisa fault freeze')) {
        const parts = cmd.split(/\s+/);
        const sec = Math.max(1, Number.parseFloat(parts[3]) || 4);
        this._armFault('freeze', Math.max(5, Math.round(sec * 5)), now);
        return true;
      }
      if (cmd.startsWith('abisa fault clear')) {
        if (this._faultKind) {
          this.cb.onTxLine(`${u} T FLT kind=${this._faultKind} ev=end`, now);
          this._faultKind = null;
          this._faultRemaining = 0;
        }
        return true;
      }
      if (cmd.startsWith('abisa hash off')) {
        this._hashOn = false;
        this.cb.onTxLine(`${u} T INF kind=hash_off`, now);
        return true;
      }
      if (cmd.startsWith('abisa hash on')) {
        this._hashOn = true;
        this.cb.onTxLine(`${u} T INF kind=hash_on`, now);
        return true;
      }
      if (cmd.startsWith('abisa signal ')) {
        const parts = cmd.split(/\s+/);
        this._signal = parts[2] || 'varied';
        this.cb.onTxLine(`${u} T INF kind=signal mode=${this._signal} hz=${parts[3] || 0}`, now);
        return true;
      }
      if (cmd.startsWith('abisa pa ')) {
        const ms = Number.parseFloat(cmd.split(/\s+/)[2]);
        if (Number.isFinite(ms) && ms >= 10 && ms <= 1000) {
          this._paIntervalMs = ms;
          this.cb.onTxLine(`${u} T INF kind=pa_interval ms=${ms} src=cmd`, now);
          this.cb.onRxLine(`${u} A SYNC pa=synced bid=a9d2d2 name="abisa TX" interval_ms=${ms.toFixed(2)}`, now);
        }
        return true;
      }
    }

    if (slot === 'RX') {
      if (cmd.startsWith('abisa gate off')) {
        const wasDeauth = this._gateState === 'DEAUTH';
        this._gateEnabled = false;
        this._gateState = 'AUTH';
        this._earbudState = 'listening';
        this._reauthStreak = 0;
        this.cb.onRxLine(`${u} A GATE act=disable bud=- auth=1`, now);
        if (wasDeauth) {
          this.cb.onRxLine(`${u} A EAR st=listening from=pa_only why=bis_on d=45`, now);
          if (this.withEarbud && this._ebConnected && this.cb.onEbLine) {
            this.cb.onEbLine(`${u} E BASS act=bis_req src=0 bis=1`, now);
            this.cb.onEbLine(`${u} E BUD act=big_sync src=0 bis=1`, now);
            this.cb.onEbLine(`${u} E BUD act=big_synced src=0 bis=1 ms=60`, now);
            this.cb.onEbLine(`${u} E AUD act=start cfg=ok codec=06 sr=16000 dt=10000 octets=40 ch=1`, now);
          }
        }
        return true;
      }
      if (cmd.startsWith('abisa gate on')) {
        this._gateEnabled = true;
        this.cb.onRxLine(`${u} A GATE act=enable bud=- auth=${this._gateState === 'DEAUTH' ? 0 : 1}`, now);
        return true;
      }
      if (cmd.startsWith('abisa reset')) {
        this._okTotal = 0;
        this._tamTotal = 0;
        this.cb.onRxLine(`${u} A INF kind=reset v=0`, now);
        return true;
      }
    }

    if (slot === 'EB' && this.withEarbud && this.cb.onEbLine) {
      if (cmd.startsWith('abisa adv on')) {
        this._ebAdvOn = true;
        this.cb.onEbLine(`${u} E ADV act=on`, now);
        this.cb.onEbLine('advertising on', now);
        return true;
      }
      if (cmd.startsWith('abisa adv off')) {
        this._ebAdvOn = false;
        this.cb.onEbLine(`${u} E ADV act=off`, now);
        this.cb.onEbLine('advertising off', now);
        return true;
      }
      if (cmd.startsWith('abisa status')) {
        const playing = this._ebConnected && this._gateState === 'AUTH';
        const paSync = this._ebConnected ? 'synced' : 'none';
        this.cb.onEbLine('abisa earbud; name "abisa earbud", location 1, max BIS 1', now);
        this.cb.onEbLine(
          `adv ${this._ebAdvOn ? 'on' : 'off'}, assistants ${this._ebConnected ? 1 : 0}, pa_sync ${paSync}, big ${playing ? 'yes' : 'none'}, past from assistant, evdrop 0`,
          now,
        );
        this.cb.onEbLine(
          `audio: ${playing ? 'streaming' : 'stopped'}, sr 16000, last rms ${playing ? '-18.0' : '-inf'} dBFS`,
          now,
        );
        return true;
      }
      if (cmd.startsWith('abisa unpair')) {
        this._ebConnected = false;
        this._ebAdvOn = true;
        this.cb.onEbLine(`${u} E CONN act=disconnected reason=16`, now);
        this.cb.onEbLine(`${u} E BASS act=removed src=0`, now);
        this.cb.onEbLine(`${u} E BUD act=big_stop src=0 bis=1 why=removed`, now);
        this.cb.onEbLine(`${u} E AUD act=stop ms=0 rms=-90.0 peak=0`, now);
        this.cb.onEbLine(`${u} E ADV act=on`, now);
        this.cb.onEbLine('bonds deleted, assistants disconnected (err 0)', now);
        return true;
      }
    }
    return false;
  }

  _armFault(kind, payloads, now) {
    const u = this._uptime(now);
    if (this._faultKind) {
      this.cb.onTxLine(`${u} T FLT kind=${this._faultKind} ev=end`, now);
    }
    this._faultKind = kind;
    this._faultRemaining = payloads;
    this._faultElapsed = 0;
    this.cb.onTxLine(`${u} T FLT kind=${kind} ev=arm`, now);
    this.cb.onTxLine(`${u} T FLT kind=${kind} ev=apply`, now);
  }

  _triggerDeauth(now, reason) {
    if (!this._gateEnabled || this._gateState === 'DEAUTH') return;
    const u = this._uptime(now);
    this._gateState = 'DEAUTH';
    this._reauthStreak = 0;
    this.cb.onRxLine(`${u} A GATE act=deauth bud=- why=${reason} n=1 en=1`, now);
    this._earbudState = 'pa_only';
    this.cb.onRxLine(`${u} A EAR st=pa_only from=listening why=bis_off d=42`, now);
    if (this.withEarbud && this._ebConnected && this.cb.onEbLine) {
      this.cb.onEbLine(`${u} E BASS act=bis_req src=0 bis=0`, now);
      this.cb.onEbLine(`${u} E BUD act=big_stop src=0 bis=1 why=bis0`, now);
      this.cb.onEbLine(`${u} E AUD act=stop ms=2000 rms=-16.4 peak=14200`, now);
    }
  }

  _maybeReauth(now) {
    if (this._gateState !== 'DEAUTH') return;
    this._reauthStreak += 1;
    if (this._reauthStreak >= 3) {
      const u = this._uptime(now);
      this._gateState = 'AUTH';
      this._reauthStreak = 0;
      this.cb.onRxLine(`${u} A GATE act=reauth bud=- why=verified n=1 en=1`, now);
      this._earbudState = 'listening';
      this.cb.onRxLine(`${u} A EAR st=listening from=pa_only why=bis_on d=58`, now);
      if (this.withEarbud && this._ebConnected && this.cb.onEbLine) {
        this.cb.onEbLine(`${u} E BASS act=bis_req src=0 bis=1`, now);
        this.cb.onEbLine(`${u} E BUD act=big_sync src=0 bis=1`, now);
        this.cb.onEbLine(`${u} E BUD act=big_synced src=0 bis=1 ms=64`, now);
        this.cb.onEbLine(`${u} E AUD act=start cfg=ok codec=06 sr=16000 dt=10000 octets=40 ch=1`, now);
      }
    }
  }

  _tickPayload() {
    if (!this.running) return;
    const now = performance.now();
    const u = this._uptime(now);

    // Optional Auto-Showcase sequence: Clean -> Alter45 -> Clean -> Replay -> Clean -> Freeze -> repeat.
    if (this.autoShowcase) {
      this._showcaseTick += 1;
      const phase = this._showcaseTick % 90;
      if (phase === 14) this._armFault('alter45', 8, now);
      else if (phase === 40) this._armFault('replay', 5, now);
      else if (phase === 64) this._armFault('freeze', 12, now);
    }

    this._counter += 1;
    this._s0 += 20;
    const c = this._counter;
    const s0 = this._s0;
    const hashes = makePayloadHashes(c);
    this._history.push({ c, hashes });
    if (this._history.length > 40) this._history.shift();

    if (!this._hashOn) {
      this.cb.onTxLine(`${u} T NOWR c=${c} f=${s0}-${s0 + 19} why=hash_off`, now);
      return;
    }

    if (this._faultKind === 'freeze') {
      this._faultElapsed += 1;
      this.cb.onTxLine(`${u} T NOWR c=${c} f=${s0}-${s0 + 19} why=frozen`, now);
      // Frozen PA alert triggers after ~600ms (repeated stale PA payloads across 3 payload periods).
      if (this._faultElapsed >= 3) {
        const lastC = this._history[Math.max(0, this._history.length - 1 - this._faultElapsed)]?.c ?? (c - this._faultElapsed);
        this.cb.onRxLine(`${u} A ALR kind=frozen_pa c=${lastC} w=0 n=0`, now);
        this._triggerDeauth(now, 'alert');
      }
      this._faultRemaining -= 1;
      if (this._faultRemaining <= 0) {
        this.cb.onTxLine(`${u} T FLT kind=freeze ev=end`, now);
        this._faultKind = null;
      }
      return;
    }

    if (this._faultKind === 'replay') {
      const idx = Math.max(0, this._history.length - 1 - this._replayAge);
      const old = this._history[idx] || { c: c - 10 };
      this.cb.onTxLine(`${u} T PAY c=${old.c} ts=1073742100 lag=8000 f=- h=- bid=a9d2d2 flt=replay`, now);
      this.cb.onRxLine(`${u} A ALR kind=replay c=${old.c} w=0 n=0`, now);
      this._triggerDeauth(now, 'alert');
      this._faultRemaining -= 1;
      if (this._faultRemaining <= 0) {
        this.cb.onTxLine(`${u} T FLT kind=replay ev=end`, now);
        this._faultKind = null;
      }
      return;
    }

    if (this._faultKind === 'alter45') {
      this.cb.onTxLine(`${u} T PAY c=${c} ts=1073742100 lag=8000 f=${s0} h=${hashes.join(',')} bid=a9d2d2 flt=alter45`, now);
      this._tamTotal += 4;
      this.cb.onRxLine(`${u} A PAYH c=${c} pa=${hashes.join(',')} rx=--------,--------,--------,--------`, now);
      this.cb.onRxLine(`${u} A PAY c=${c} ts=1073742100 lag=8000 s0=- d=0 res=XXXX ok=${this._okTotal} tam=${this._tamTotal} cv=0`, now);
      this.cb.onRxLine(`${u} A ALR kind=altered c=${c} w=0 n=4`, now);
      this._triggerDeauth(now, 'tamper');
      this._faultRemaining -= 1;
      if (this._faultRemaining <= 0) {
        this.cb.onTxLine(`${u} T FLT kind=alter45 ev=end`, now);
        this._faultKind = null;
      }
      return;
    }

    // Normal verified payload
    this.cb.onTxLine(`${u} T PAY c=${c} ts=1073742100 lag=8000 f=${s0} h=${hashes.join(',')} bid=a9d2d2`, now);
    this._okTotal += 4;
    this.cb.onRxLine(`${u} A PAYH c=${c} pa=${hashes.join(',')} rx=${hashes.join(',')}`, now);
    this.cb.onRxLine(`${u} A PAY c=${c} ts=1073742100 lag=8000 s0=${s0} d=0 res=OOOO ok=${this._okTotal} tam=${this._tamTotal} cv=0`, now);
    this._maybeReauth(now);
  }

  _tickAudio() {
    if (!this.running) return;
    const now = performance.now();
    const sec = now / 1000;

    let rPeak;
    if (this._signal === 'silence') {
      rPeak = 0.0002;
    } else if (this._signal === 'tone') {
      rPeak = 0.42 + 0.04 * Math.sin(sec * 18);
    } else {
      // Realistic modulated LC3 varied test signal envelope
      const mod = 0.46 + 0.28 * Math.sin(sec * 5.2) + 0.16 * Math.sin(sec * 13.7 + 1.1) + 0.09 * Math.cos(sec * 27.3);
      rPeak = Math.max(0.08, Math.min(0.88, mod));
    }

    const rDb = rPeak <= 0.0005 ? -86 : Math.max(-85, 20 * Math.log10(rPeak * 0.72));
    const ebUnpaired = this.withEarbud && !this._ebConnected;
    const muted = ebUnpaired || this._earbudState === 'pa_only' || this._gateState === 'DEAUTH';
    const lPeak = muted ? 0.0001 : rPeak;
    const lDb = muted ? -86 : rDb;

    this.cb.onAudioSample(now, rPeak, lPeak, rDb, lDb);
  }
}

function minEventMs(events) {
  let min = Infinity;
  for (let i = 0; i < events.length; i += 1) {
    if (events[i].ms < min) {
      min = events[i].ms;
    }
  }
  return min;
}

/**
 * Offline real-time log replayer for saved TX, assistant, and/or earbud .log files.
 */
export class LogFileReplayer {
  constructor(callbacks) {
    this.cb = callbacks; // { onLine, onDone }
    this.events = [];
    this.running = false;
    this._idx = 0;
    this._raf = null;
    this._baseDevMs = 0;
    this._baseWallMs = 0;
    this.speed = 1.0;
  }

  loadTexts(txText, rxText, ebText = '') {
    const txEvents = [];
    const rxEvents = [];
    const ebEvents = [];
    const collect = (text, sides, dest) => {
      if (!text) return;
      for (const raw of text.split(/\r?\n/)) {
        const ev = parseLogLine(raw);
        if (!ev || !sides.includes(ev.side)) continue;
        dest.push({ ms: ev.ms, side: ev.side, tag: ev.tag, fields: ev.fields, raw });
      }
    };
    collect(txText, ['T'], txEvents);
    collect(rxText, ['A', 'R'], rxEvents);
    collect(ebText, ['E'], ebEvents);

    // Align independent TX and assistant board uptime clocks using shared (c, ts) on PAY lines,
    // falling back to zero-basing each side's first event so separate captures stay aligned.
    if (txEvents.length > 0 && rxEvents.length > 0) {
      const txPayMs = new Map();
      for (const item of txEvents) {
        if (item.tag === 'PAY' && item.fields.c !== undefined && item.fields.ts !== undefined) {
          const key = `${item.fields.c}:${item.fields.ts}`;
          if (!txPayMs.has(key)) txPayMs.set(key, item.ms);
        }
      }
      const diffs = [];
      for (const item of rxEvents) {
        if (item.tag === 'PAY' && item.fields.c !== undefined && item.fields.ts !== undefined) {
          const key = `${item.fields.c}:${item.fields.ts}`;
          const tMs = txPayMs.get(key);
          if (tMs !== undefined) {
            diffs.push(tMs - item.ms);
          }
        }
      }
      let rxShift = 0;
      if (diffs.length > 0) {
        diffs.sort((a, b) => a - b);
        const medianDiff = diffs[Math.floor(diffs.length / 2)];
        // Shift assistant onto TX clock (preserving ~120ms typical TX->assistant propagation) when clocks differ.
        if (Math.abs(medianDiff) > 2000) {
          rxShift = medianDiff + 120;
        }
      } else {
        const txMin = minEventMs(txEvents);
        const rxMin = minEventMs(rxEvents);
        if (Math.abs(txMin - rxMin) > 2000) {
          rxShift = txMin - rxMin;
        }
      }
      if (rxShift !== 0) {
        for (const item of rxEvents) {
          item.ms += rxShift;
        }
      }
    }

    // Align independent Earbud uptime clock to Assistant (or TX) via shared deauth/bis=0 or first event.
    if (ebEvents.length > 0 && (rxEvents.length > 0 || txEvents.length > 0)) {
      const refEvents = rxEvents.length > 0 ? rxEvents : txEvents;
      const rxDeauth = rxEvents.find((e) => e.tag === 'GATE' && e.fields.act === 'deauth');
      const ebBisOff = ebEvents.find((e) => e.tag === 'BASS' && e.fields.act === 'bis_req' && e.fields.bis === '0');
      let ebShift = 0;
      if (rxDeauth && ebBisOff) {
        const diff = rxDeauth.ms - ebBisOff.ms;
        if (Math.abs(diff) > 2000) {
          ebShift = diff + 35;
        }
      } else {
        const refMin = minEventMs(refEvents);
        const ebMin = minEventMs(ebEvents);
        if (Math.abs(refMin - ebMin) > 2000) {
          ebShift = refMin - ebMin;
        }
      }
      if (ebShift !== 0) {
        for (const item of ebEvents) {
          item.ms += ebShift;
        }
      }
    }

    const out = txEvents.concat(rxEvents, ebEvents);
    out.sort((a, b) => a.ms - b.ms);
    this.events = out;
    return out.length;
  }

  start() {
    this.stop();
    if (this.events.length === 0) return;
    this.running = true;
    this._idx = 0;
    this._baseDevMs = this.events[0].ms;
    this._baseWallMs = performance.now();

    const step = () => {
      if (!this.running) return;
      const now = performance.now();
      const targetDevMs = this._baseDevMs + (now - this._baseWallMs) * this.speed;
      while (this._idx < this.events.length && this.events[this._idx].ms <= targetDevMs) {
        const item = this.events[this._idx];
        const slot = item.side === 'T' ? 'TX' : (item.side === 'E' ? 'EB' : 'RX');
        this.cb.onLine(slot, item.raw, now);
        this._idx += 1;
      }
      if (this._idx >= this.events.length) {
        this.running = false;
        if (this.cb.onDone) this.cb.onDone();
        return;
      }
      this._raf = requestAnimationFrame(step);
    };
    this._raf = requestAnimationFrame(step);
  }

  stop() {
    this.running = false;
    if (this._raf !== null) {
      cancelAnimationFrame(this._raf);
      this._raf = null;
    }
  }
}
