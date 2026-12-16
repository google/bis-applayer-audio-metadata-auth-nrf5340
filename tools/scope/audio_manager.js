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
 * Web Audio USB capture and optional headphone monitor for:
 *  - Primary: Broadcast Assistant DK ("abisa assistant audio", legacy
 *    "abisa RX audio"): Right = Raw Audio (A2), Left = BA-Emulated Earbud (A4).
 *  - Optional 2nd USB audio device: Earbud Emulator DK ("abisa earbud audio",
 *    16 kHz stereo, PID 0x0101): drives Earbud Audio (A4) and Left headphone
 *    monitor/recording directly when plugged in.
 */

const MIN_DB = -90;

function rmsToDb(rms) {
  if (!Number.isFinite(rms) || rms <= 1e-5) {
    return MIN_DB;
  }
  return Math.max(MIN_DB, 20 * Math.log10(rms));
}

function measureBuffer(buf) {
  let peak = 0;
  let sumSq = 0;
  const len = buf.length;
  for (let i = 0; i < len; i += 1) {
    const v = buf[i];
    const a = Math.abs(v);
    if (a > peak) peak = a;
    sumSq += v * v;
  }
  const rms = Math.sqrt(sumSq / len);
  return { peak, db: rmsToDb(rms) };
}

export class StereoAudioManager {
  constructor(callbacks) {
    this.cb = callbacks; // { onStateChange, onEbStateChange, onNotice }
    this.ctx = null;

    // Primary Assistant stereo USB stream
    this.stream = null;
    this.sourceNode = null;
    this.splitter = null;
    this.analyserL = null;
    this.analyserR = null;
    this.bufL = null;
    this.bufR = null;
    this.active = false;
    this.deviceName = '';
    this.channelCount = 0;
    this.monoWarning = false;
    this._identicalFrames = 0;

    // Optional 2nd USB audio stream: Earbud Emulator ("abisa earbud audio")
    this.ebStream = null;
    this.ebSourceNode = null;
    this.ebSplitter = null;
    this.ebAnalyser = null;
    this.ebBuf = null;
    this.ebActive = false;
    this.ebDeviceName = '';

    // Shared headphone monitor + WebM recording mix graph
    this.monitorGainL = null;
    this.monitorGainR = null;
    this.monitorMerger = null;
    this.monitorMaster = null;
    this.recordDest = null;
    this.recMerger = null;
    this.monitorMode = 'mute'; // 'mute' | 'stereo' | 'left' | 'right'
    this.monitorVolume = 0.7;
  }

  static isSupported() {
    return typeof navigator !== 'undefined' &&
      Boolean(navigator.mediaDevices) &&
      typeof navigator.mediaDevices.getUserMedia === 'function';
  }

  async listInputDevices() {
    if (!StereoAudioManager.isSupported()) return [];
    try {
      const devices = await navigator.mediaDevices.enumerateDevices();
      const inputs = devices.filter((d) => d.kind === 'audioinput');
      // Sort "abisa assistant audio" (or legacy "abisa RX audio") first, then earbud, then others.
      const rank = (d) => {
        const lbl = d.label || '';
        if (/abisa.*(?:assistant|\brx\b)/i.test(lbl)) return 0;
        if (/abisa.*earbud/i.test(lbl)) return 1;
        if (/abisa/i.test(lbl)) return 2;
        return 3;
      };
      inputs.sort((a, b) => rank(a) - rank(b));
      return inputs;
    } catch (_) {
      return [];
    }
  }

  async _ensureContext() {
    if (this.ctx) {
      if (this.ctx.state === 'suspended') {
        await this.ctx.resume();
      }
      return this.ctx;
    }
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    const ctx = new AudioCtx();
    if (ctx.state === 'suspended') {
      await ctx.resume();
    }

    this.monitorGainL = ctx.createGain();
    this.monitorGainR = ctx.createGain();
    this.monitorMerger = ctx.createChannelMerger(2);
    this.monitorMaster = ctx.createGain();
    this.monitorGainL.connect(this.monitorMerger, 0, 0);
    this.monitorGainR.connect(this.monitorMerger, 0, 1);
    this.monitorMerger.connect(this.monitorMaster);
    this.monitorMaster.connect(ctx.destination);

    this.recordDest = ctx.createMediaStreamDestination();
    this.recMerger = ctx.createChannelMerger(2);
    this.recMerger.connect(this.recordDest);

    this.ctx = ctx;
    return ctx;
  }

  async _maybeCloseContext() {
    if (this.active || this.ebActive || !this.ctx) return;
    try {
      await this.ctx.close();
    } catch (_) {
      // Ignore close errors.
    }
    this.ctx = null;
    this.monitorGainL = null;
    this.monitorGainR = null;
    this.monitorMerger = null;
    this.monitorMaster = null;
    this.recordDest = null;
    this.recMerger = null;
  }

  _rewireAudioGraph() {
    if (!this.ctx) return;
    const disconnectSafe = (node) => {
      if (!node) return;
      try {
        node.disconnect();
      } catch (_) {
        // Ignore disconnect errors.
      }
    };

    // Reconnect primary Assistant analyser taps
    if (this.active && this.splitter && this.analyserL && this.analyserR) {
      disconnectSafe(this.splitter);
      this.splitter.connect(this.analyserL, 0);
      this.splitter.connect(this.analyserR, 1);
      // Right channel (Raw Audio) always feeds monitor R + recording R.
      this.splitter.connect(this.monitorGainR, 1);
      this.splitter.connect(this.recMerger, 1, 1);
      // Left channel (BA-Emulated Earbud) feeds monitor L + recording L only when 2nd EB USB audio isn't active.
      if (!this.ebActive) {
        this.splitter.connect(this.monitorGainL, 0);
        this.splitter.connect(this.recMerger, 0, 0);
      }
    }

    // Reconnect optional 2nd Earbud Emulator USB audio taps
    if (this.ebActive && this.ebSplitter && this.ebAnalyser) {
      disconnectSafe(this.ebSplitter);
      this.ebSplitter.connect(this.ebAnalyser, 0);
      this.ebSplitter.connect(this.monitorGainL, 0);
      this.ebSplitter.connect(this.recMerger, 0, 0);
    }

    this._applyMonitorRouting();
  }

  async connect(deviceId = '') {
    if (!StereoAudioManager.isSupported()) {
      this.cb.onNotice(
        'error',
        'Web Audio / microphone capture requires Chrome or Edge over http://localhost or https://.',
      );
      return false;
    }

    await this.disconnect();

    const audioConstraints = {
      channelCount: { ideal: 2 },
      echoCancellation: false,
      noiseSuppression: false,
      autoGainControl: false,
    };
    if (deviceId) {
      audioConstraints.deviceId = { exact: deviceId };
    }

    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        audio: audioConstraints,
        video: false,
      });
    } catch (err) {
      this.cb.onNotice('error', `Could not open Assistant USB audio input: ${err.message || err}`);
      return false;
    }

    const track = stream.getAudioTracks()[0];
    const settings = track && typeof track.getSettings === 'function' ? track.getSettings() : {};
    this.stream = stream;
    this.deviceName = (track && track.label) || 'Assistant USB Audio';
    this.channelCount = settings.channelCount || 2;
    this.monoWarning = !this.ebActive && this.channelCount < 2;
    this._identicalFrames = 0;

    const ctx = await this._ensureContext();
    const src = ctx.createMediaStreamSource(stream);
    const splitter = ctx.createChannelSplitter(2);
    const analyserL = ctx.createAnalyser();
    const analyserR = ctx.createAnalyser();
    analyserL.fftSize = 1024;
    analyserR.fftSize = 1024;
    analyserL.smoothingTimeConstant = 0;
    analyserR.smoothingTimeConstant = 0;
    src.connect(splitter);

    this.sourceNode = src;
    this.splitter = splitter;
    this.analyserL = analyserL;
    this.analyserR = analyserR;
    this.bufL = new Float32Array(analyserL.fftSize);
    this.bufR = new Float32Array(analyserR.fftSize);
    this.active = true;

    this._rewireAudioGraph();

    if (this.monoWarning) {
      this.cb.onNotice(
        'warning',
        `Audio device "${this.deviceName}" opened as 1-channel mono. On Windows, open Sound Settings -> Input -> "${this.deviceName}" -> Format -> select "2 channel, 16 bit" and disable Audio Enhancements so Left (Earbud) and Right (Raw Audio) stay separate.`,
      );
    }

    this.cb.onStateChange(true, this.deviceName, this.monoWarning);
    return true;
  }

  /**
   * Connect optional 2nd USB audio device ("abisa earbud audio", PID 0x0101)
   * from the 3rd Earbud Emulator DK to drive Lane A4 and Left monitor/recording.
   */
  async connectEarbud(deviceId = '') {
    if (!StereoAudioManager.isSupported()) {
      this.cb.onNotice(
        'error',
        'Web Audio / microphone capture requires Chrome or Edge over http://localhost or https://.',
      );
      return false;
    }

    await this.disconnectEarbud();

    let targetId = deviceId;
    if (!targetId) {
      const devices = await this.listInputDevices();
      const ebDev = devices.find((d) => /abisa.*earbud/i.test(d.label || ''));
      if (ebDev) {
        targetId = ebDev.deviceId;
      }
    }

    const audioConstraints = {
      channelCount: { ideal: 2 },
      echoCancellation: false,
      noiseSuppression: false,
      autoGainControl: false,
    };
    if (targetId) {
      audioConstraints.deviceId = { exact: targetId };
    }

    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        audio: audioConstraints,
        video: false,
      });
    } catch (err) {
      this.cb.onNotice('error', `Could not open Earbud USB audio input: ${err.message || err}`);
      return false;
    }

    const track = stream.getAudioTracks()[0];
    this.ebStream = stream;
    this.ebDeviceName = (track && track.label) || 'abisa earbud audio';

    const ctx = await this._ensureContext();
    const src = ctx.createMediaStreamSource(stream);
    const splitter = ctx.createChannelSplitter(2);
    const analyser = ctx.createAnalyser();
    analyser.fftSize = 1024;
    analyser.smoothingTimeConstant = 0;
    src.connect(splitter);

    this.ebSourceNode = src;
    this.ebSplitter = splitter;
    this.ebAnalyser = analyser;
    this.ebBuf = new Float32Array(analyser.fftSize);
    this.ebActive = true;
    // Clear Assistant mono warning since Earbud audio now comes from its dedicated USB stream.
    this.monoWarning = false;

    this._rewireAudioGraph();

    if (this.cb.onEbStateChange) {
      this.cb.onEbStateChange(true, this.ebDeviceName);
    }
    return true;
  }

  setMonitorMode(mode) {
    this.monitorMode = mode;
    this._applyMonitorRouting();
  }

  setMonitorVolume(vol) {
    this.monitorVolume = Math.max(0, Math.min(1, vol));
    this._applyMonitorRouting();
  }

  _applyMonitorRouting() {
    if ((!this.active && !this.ebActive) || !this.ctx || !this.monitorMaster) return;
    const now = this.ctx.currentTime;
    const mode = this.monitorMode;
    const vol = this.monitorVolume;

    if (mode === 'mute') {
      this.monitorGainL.gain.setTargetAtTime(0, now, 0.015);
      this.monitorGainR.gain.setTargetAtTime(0, now, 0.015);
      this.monitorMaster.gain.setTargetAtTime(0, now, 0.015);
      return;
    }

    try {
      this.monitorGainL.disconnect();
      this.monitorGainR.disconnect();
    } catch (_) {
      // Ignore disconnect errors.
    }

    if (mode === 'stereo') {
      this.monitorGainL.connect(this.monitorMerger, 0, 0);
      this.monitorGainR.connect(this.monitorMerger, 0, 1);
      this.monitorGainL.gain.setTargetAtTime(1, now, 0.015);
      this.monitorGainR.gain.setTargetAtTime(1, now, 0.015);
    } else if (mode === 'left') {
      // Route Earbud Audio (real EB USB if connected, else BA Left) to both ears.
      this.monitorGainL.connect(this.monitorMerger, 0, 0);
      this.monitorGainL.connect(this.monitorMerger, 0, 1);
      this.monitorGainL.gain.setTargetAtTime(1, now, 0.015);
      this.monitorGainR.gain.setTargetAtTime(0, now, 0.015);
    } else if (mode === 'right') {
      // Route Raw Audio (BA Right) to both ears.
      this.monitorGainR.connect(this.monitorMerger, 0, 0);
      this.monitorGainR.connect(this.monitorMerger, 0, 1);
      this.monitorGainL.gain.setTargetAtTime(0, now, 0.015);
      this.monitorGainR.gain.setTargetAtTime(1, now, 0.015);
    }
    this.monitorMaster.gain.setTargetAtTime(vol, now, 0.015);
  }

  /**
   * Sample current Assistant Left & Right waveform peaks and RMS dBFS.
   */
  sample(isGateDeauth = false) {
    if (!this.active || !this.analyserL || !this.analyserR) return null;

    this.analyserL.getFloatTimeDomainData(this.bufL);
    this.analyserR.getFloatTimeDomainData(this.bufR);

    let peakL = 0;
    let sumSqL = 0;
    let peakR = 0;
    let sumSqR = 0;
    let maxDiff = 0;
    const len = this.bufL.length;

    for (let i = 0; i < len; i += 1) {
      const vl = this.bufL[i];
      const vr = this.bufR[i];
      const al = Math.abs(vl);
      const ar = Math.abs(vr);
      if (al > peakL) peakL = al;
      if (ar > peakR) peakR = ar;
      sumSqL += vl * vl;
      sumSqR += vr * vr;
      const diff = Math.abs(vl - vr);
      if (diff > maxDiff) maxDiff = diff;
    }

    const rmsL = Math.sqrt(sumSqL / len);
    const rmsR = Math.sqrt(sumSqR / len);
    const lDb = rmsToDb(rmsL);
    const rDb = rmsToDb(rmsR);

    // Detect OS-level mono summing only when using Assistant Left for Earbud audio.
    if (!this.ebActive && isGateDeauth && rDb > -45 && maxDiff < 1e-4) {
      this._identicalFrames += 1;
      if (this._identicalFrames === 30 && !this.monoWarning) {
        this.monoWarning = true;
        this.cb.onStateChange(true, this.deviceName, true);
        this.cb.onNotice(
          'warning',
          'Left and Right USB channels look identical during DEAUTH (OS mono mix). Set the USB microphone format to 2-channel stereo in OS sound settings.',
        );
      }
    } else if (maxDiff > 1e-3) {
      this._identicalFrames = 0;
    }

    return {
      lPeak: peakL,
      rPeak: peakR,
      lDb,
      rDb,
    };
  }

  /**
   * Sample current 3rd-DK Earbud Emulator USB audio peak and RMS dBFS.
   */
  sampleEarbud() {
    if (!this.ebActive || !this.ebAnalyser || !this.ebBuf) return null;
    this.ebAnalyser.getFloatTimeDomainData(this.ebBuf);
    return measureBuffer(this.ebBuf);
  }

  getRecordingStream() {
    if ((!this.active && !this.ebActive) || !this.recordDest) return null;
    return this.recordDest.stream;
  }

  async disconnect() {
    this.active = false;
    if (this.sourceNode) {
      try {
        this.sourceNode.disconnect();
      } catch (_) {
        // Ignore disconnect errors.
      }
      this.sourceNode = null;
    }
    if (this.splitter) {
      try {
        this.splitter.disconnect();
      } catch (_) {
        // Ignore disconnect errors.
      }
      this.splitter = null;
    }
    if (this.stream) {
      for (const track of this.stream.getTracks()) {
        try {
          track.stop();
        } catch (_) {
          // Ignore stop errors.
        }
      }
      this.stream = null;
    }
    this.analyserL = null;
    this.analyserR = null;
    this.deviceName = '';
    this.monoWarning = false;
    this.cb.onStateChange(false, '', false);
    this._rewireAudioGraph();
    await this._maybeCloseContext();
  }

  async disconnectEarbud() {
    this.ebActive = false;
    if (this.ebSourceNode) {
      try {
        this.ebSourceNode.disconnect();
      } catch (_) {
        // Ignore disconnect errors.
      }
      this.ebSourceNode = null;
    }
    if (this.ebSplitter) {
      try {
        this.ebSplitter.disconnect();
      } catch (_) {
        // Ignore disconnect errors.
      }
      this.ebSplitter = null;
    }
    if (this.ebStream) {
      for (const track of this.ebStream.getTracks()) {
        try {
          track.stop();
        } catch (_) {
          // Ignore stop errors.
        }
      }
      this.ebStream = null;
    }
    this.ebAnalyser = null;
    this.ebBuf = null;
    this.ebDeviceName = '';
    if (this.cb.onEbStateChange) {
      this.cb.onEbStateChange(false, '');
    }
    this._rewireAudioGraph();
    await this._maybeCloseContext();
  }
}
