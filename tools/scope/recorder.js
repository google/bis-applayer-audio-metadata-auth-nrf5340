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
 * In-browser WebM video recorder capturing the 1920x1080 Dual-Scope canvas
 * along with the optional live stereo USB audio track.
 */

export class ScopeRecorder {
  constructor(canvas, callbacks) {
    this.canvas = canvas;
    this.cb = callbacks;
    this.recorder = null;
    this.chunks = [];
    this.recording = false;
    this.startTimeMs = 0;
  }

  static isSupported() {
    return typeof MediaRecorder !== 'undefined' &&
      typeof HTMLCanvasElement !== 'undefined' &&
      typeof HTMLCanvasElement.prototype.captureStream === 'function';
  }

  _pickMimeType(hasAudio) {
    const candidates = hasAudio
      ? [
          'video/webm;codecs=vp9,opus',
          'video/webm;codecs=vp8,opus',
          'video/webm',
        ]
      : [
          'video/webm;codecs=vp9',
          'video/webm;codecs=vp8',
          'video/webm',
        ];
    for (const mime of candidates) {
      if (MediaRecorder.isTypeSupported(mime)) {
        return mime;
      }
    }
    return '';
  }

  start(audioStream = null, fps = 30) {
    if (!ScopeRecorder.isSupported()) {
      this.cb.onNotice('error', 'Canvas MediaRecorder is not supported in this browser.');
      return false;
    }
    if (this.recording) return true;

    const canvasStream = this.canvas.captureStream(fps);
    const tracks = [...canvasStream.getVideoTracks()];
    let hasAudio = false;
    if (audioStream) {
      for (const at of audioStream.getAudioTracks()) {
        tracks.push(at);
        hasAudio = true;
      }
    }

    const combined = new MediaStream(tracks);
    const mimeType = this._pickMimeType(hasAudio);
    const options = {
      videoBitsPerSecond: 6_000_000,
    };
    if (mimeType) options.mimeType = mimeType;
    if (hasAudio) options.audioBitsPerSecond = 128_000;

    this.chunks = [];
    const rec = new MediaRecorder(combined, options);
    rec.ondataavailable = (ev) => {
      if (ev.data && ev.data.size > 0) {
        this.chunks.push(ev.data);
      }
    };
    rec.onstop = () => {
      const blob = new Blob(this.chunks, { type: mimeType || 'video/webm' });
      this.chunks = [];
      const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      const filename = `abisa_dual_scope_${ts}.webm`;
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      this.cb.onNotice('info', `Saved recording ${filename} (${(blob.size / (1024 * 1024)).toFixed(2)} MB).`);
    };

    rec.start(500);
    this.recorder = rec;
    this.recording = true;
    this.startTimeMs = performance.now();
    this.cb.onStateChange(true);
    return true;
  }

  stop() {
    if (!this.recording || !this.recorder) return;
    this.recording = false;
    try {
      this.recorder.stop();
    } catch (_) {
      // Ignore stop errors.
    }
    this.recorder = null;
    this.cb.onStateChange(false);
  }

  getElapsedString() {
    if (!this.recording) return '00:00';
    const sec = Math.max(0, Math.floor((performance.now() - this.startTimeMs) / 1000));
    const mm = String(Math.floor(sec / 60)).padStart(2, '0');
    const ss = String(sec % 60).padStart(2, '0');
    return `${mm}:${ss}`;
  }
}
