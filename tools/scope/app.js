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
 * Main controller wiring the ABISA Dual-Scope UI, Web Serial ports
 * (TX, Broadcast Assistant, optional 3rd-DK Earbud Emulator), dual Web Audio
 * USB capture, Demo Simulator, Offline Log Replayer, WebM Recorder, and
 * 60 fps HTML5 Canvas rendering loop.
 */

import { StereoAudioManager } from './audio_manager.js';
import { DemoSimulator, LogFileReplayer } from './demo_sim.js';
import { ScopeModel } from './model.js';
import { ScopeRecorder } from './recorder.js';
import { ScopeRenderer } from './renderer.js';
import { SerialPortManager } from './serial_manager.js';

const MAX_CONSOLE_LINES = 350;

class ScopeApp {
  constructor() {
    this.el = {
      shell: document.getElementById('appShell'),
      canvas: document.getElementById('scopeCanvas'),
      btnModeDual: document.getElementById('btnModeDual'),
      btnModeRxOnly: document.getElementById('btnModeRxOnly'),
      btnConnectTx: document.getElementById('btnConnectTx'),
      btnConnectRx: document.getElementById('btnConnectRx'),
      btnConnectEb: document.getElementById('btnConnectEb'),
      lblConnectTx: document.getElementById('lblConnectTx'),
      lblConnectRx: document.getElementById('lblConnectRx'),
      lblConnectEb: document.getElementById('lblConnectEb'),
      dotTx: document.getElementById('dotTx'),
      dotRx: document.getElementById('dotRx'),
      dotEb: document.getElementById('dotEb'),
      btnSwapPorts: document.getElementById('btnSwapPorts'),
      btnReconnect: document.getElementById('btnReconnect'),
      selAudioDevice: document.getElementById('selAudioDevice'),
      btnConnectAudio: document.getElementById('btnConnectAudio'),
      lblConnectAudio: document.getElementById('lblConnectAudio'),
      dotAudio: document.getElementById('dotAudio'),
      btnConnectEbAudio: document.getElementById('btnConnectEbAudio'),
      lblConnectEbAudio: document.getElementById('lblConnectEbAudio'),
      dotEbAudio: document.getElementById('dotEbAudio'),
      selEbAudioDevice: document.getElementById('selEbAudioDevice'),
      btnDemo: document.getElementById('btnDemo'),
      wrapAutoShowcase: document.getElementById('wrapAutoShowcase'),
      chkAutoShowcase: document.getElementById('chkAutoShowcase'),
      inputLogFiles: document.getElementById('inputLogFiles'),
      selMonitor: document.getElementById('selMonitor'),
      rngVolume: document.getElementById('rngVolume'),
      btnPause: document.getElementById('btnPause'),
      btnRecord: document.getElementById('btnRecord'),
      btnDrawer: document.getElementById('btnDrawer'),
      btnPresent: document.getElementById('btnPresent'),
      noticeBanner: document.getElementById('noticeBanner'),
      noticeText: document.getElementById('noticeText'),
      btnCloseNotice: document.getElementById('btnCloseNotice'),
      txControlGroup: document.getElementById('txControlGroup'),
      btnFaultAlter45: document.getElementById('btnFaultAlter45'),
      btnFaultReplay: document.getElementById('btnFaultReplay'),
      btnFaultFreeze: document.getElementById('btnFaultFreeze'),
      btnFaultClear: document.getElementById('btnFaultClear'),
      selProto: document.getElementById('selProto'),
      selSignal: document.getElementById('selSignal'),
      selPaInterval: document.getElementById('selPaInterval'),
      btnTxHashToggle: document.getElementById('btnTxHashToggle'),
      btnRxGateToggle: document.getElementById('btnRxGateToggle'),
      btnRxHashesOn: document.getElementById('btnRxHashesOn'),
      btnRxMeterOn: document.getElementById('btnRxMeterOn'),
      btnRxReset: document.getElementById('btnRxReset'),
      formTarget: document.getElementById('formTarget'),
      inputTarget: document.getElementById('inputTarget'),
      ebControlGroup: document.getElementById('ebControlGroup'),
      btnEbAdvToggle: document.getElementById('btnEbAdvToggle'),
      btnEbStatus: document.getElementById('btnEbStatus'),
      btnEbUnpair: document.getElementById('btnEbUnpair'),
      consoleDrawer: document.getElementById('consoleDrawer'),
      drawerPanes: document.getElementById('drawerPanes'),
      ebLogPane: document.getElementById('ebLogPane'),
      chkAllPorts: document.getElementById('chkAllPorts'),
      btnDownloadLogs: document.getElementById('btnDownloadLogs'),
      btnClearConsole: document.getElementById('btnClearConsole'),
      btnCloseDrawer: document.getElementById('btnCloseDrawer'),
      txLogView: document.getElementById('txLogView'),
      rxLogView: document.getElementById('rxLogView'),
      ebLogView: document.getElementById('ebLogView'),
      formTxCmd: document.getElementById('formTxCmd'),
      inputTxCmd: document.getElementById('inputTxCmd'),
      formRxCmd: document.getElementById('formRxCmd'),
      inputRxCmd: document.getElementById('inputRxCmd'),
      formEbCmd: document.getElementById('formEbCmd'),
      inputEbCmd: document.getElementById('inputEbCmd'),
    };

    this.model = new ScopeModel();
    this.renderer = new ScopeRenderer(this.el.canvas);

    this.paused = false;
    this.pausedAtMs = 0;
    this.presentationMode = false;
    this.txHashOn = true;
    this.rxGateOn = true;
    this.ebAdvOn = true;
    this.hasDetectedEbAudio = false;
    this.lastMeterCmdAtMs = 0;
    this._lastEbSynthMs = 0;
    this.txLogBuffer = [];
    this.rxLogBuffer = [];
    this.ebLogBuffer = [];
    this.fullTxLog = [];
    this.fullRxLog = [];
    this.fullEbLog = [];

    this.serial = new SerialPortManager({
      onLine: (slot, raw, now) => this._onSerialLine(slot, raw, now),
      onStateChange: (slot, connected, msg) => this._onSerialState(slot, connected, msg),
      onNotice: (level, text) => this.showNotice(level, text),
    });

    this.audio = new StereoAudioManager({
      onStateChange: (active, name, monoWarn) => this._onAudioState(active, name, monoWarn),
      onEbStateChange: (active, name) => this._onEbAudioState(active, name),
      onNotice: (level, text) => this.showNotice(level, text),
    });

    this.demo = new DemoSimulator({
      onTxLine: (line, now) => this._onSerialLine('TX', line, now),
      onRxLine: (line, now) => this._onSerialLine('RX', line, now),
      onEbLine: (line, now) => this._onSerialLine('EB', line, now),
      onAudioSample: (now, rPeak, lPeak, rDb, lDb) => {
        if (!this.audio.active && !this.audio.ebActive) {
          this.model.audio.source = 'demo';
          this.model.audio.ebSource = 'demo';
          this.model.pushAudioSample(now, rPeak, lPeak, rDb, lDb);
        }
      },
    });

    this.replayer = new LogFileReplayer({
      onLine: (slot, raw, now) => this._onSerialLine(slot, raw, now),
      onDone: () => this.showNotice('info', 'Finished replaying loaded log files.'),
    });

    this.recorder = new ScopeRecorder(this.el.canvas, {
      onStateChange: (rec) => this._onRecordState(rec),
      onNotice: (level, text) => this.showNotice(level, text),
    });

    this._bindEvents();
    this._refreshAudioDevices();
    this._updateControlsState();
    this._startRenderLoop();

    // Support ?demo=1, ?demo=showcase, ?demo=3dk, ?proto=1|2, and ?mode=rx_only URL parameters.
    const params = new URLSearchParams(window.location.search);
    if (params.get('mode') === 'rx_only' || params.get('mode') === 'ba_only') {
      this.setMode('rx_only');
    }
    const protoParam = params.get('proto');
    const demoProto = protoParam === '1' ? 1 : 2;
    if (protoParam === '1' || protoParam === '2') {
      this.el.selProto.value = String(demoProto);
    }
    const demoParam = params.get('demo');
    if (demoParam === '1' || demoParam === 'showcase' || demoParam === '3dk') {
      this.startDemo(demoParam === 'showcase', demoParam === '3dk', demoProto);
    }
  }

  _bindEvents() {
    this.el.btnModeDual.addEventListener('click', () => this.setMode('dual'));
    this.el.btnModeRxOnly.addEventListener('click', () => this.setMode('rx_only'));

    this.el.btnConnectTx.addEventListener('click', async () => {
      if (this.serial.isConnected('TX')) {
        await this.serial.disconnect('TX');
      } else {
        this._stopDemoAndReplay();
        await this.serial.connect('TX', { filterSegger: !this.el.chkAllPorts.checked });
      }
    });

    this.el.btnConnectRx.addEventListener('click', async () => {
      if (this.serial.isConnected('RX')) {
        await this.serial.disconnect('RX');
      } else {
        this._stopDemoAndReplay();
        await this.serial.connect('RX', { filterSegger: !this.el.chkAllPorts.checked });
      }
    });

    this.el.btnConnectEb.addEventListener('click', async () => {
      if (this.serial.isConnected('EB')) {
        await this.serial.disconnect('EB');
      } else {
        this._stopDemoAndReplay();
        await this.serial.connect('EB', { filterSegger: !this.el.chkAllPorts.checked });
      }
    });

    this.el.btnSwapPorts.addEventListener('click', () => {
      this.serial.swapSlots();
      this.model.setTxConnected(this.serial.isConnected('TX'));
      this.model.setRxConnected(this.serial.isConnected('RX'));
      this.model.setEbConnected(this.serial.isConnected('EB'));
      this._updateControlsState();
      this.showNotice('info', 'Updated serial port slot assignments.');
    });

    this.el.btnReconnect.addEventListener('click', async () => {
      this._stopDemoAndReplay();
      await this.serial.reconnectSaved();
    });

    this.el.btnConnectAudio.addEventListener('click', async () => {
      if (this.audio.active) {
        await this.audio.disconnect();
      } else {
        const devId = this.el.selAudioDevice.value;
        const ok = await this.audio.connect(devId);
        if (ok) {
          await this._refreshAudioDevices();
        }
      }
    });

    this.el.selAudioDevice.addEventListener('change', async () => {
      if (this.audio.active) {
        await this.audio.connect(this.el.selAudioDevice.value);
      }
    });

    this.el.btnConnectEbAudio.addEventListener('click', async () => {
      if (this.audio.ebActive) {
        await this.audio.disconnectEarbud();
      } else {
        const devId = this.el.selEbAudioDevice.value;
        const ok = await this.audio.connectEarbud(devId);
        if (ok) {
          await this._refreshAudioDevices();
        }
      }
    });

    this.el.selEbAudioDevice.addEventListener('change', async () => {
      if (this.audio.ebActive) {
        await this.audio.connectEarbud(this.el.selEbAudioDevice.value);
      }
    });

    this.el.btnDemo.addEventListener('click', () => {
      if (this.demo.running) {
        this.stopDemo();
      } else {
        const proto = this.el.selProto.value === '1' ? 1 : 2;
        this.startDemo(this.el.chkAutoShowcase.checked, false, proto);
      }
    });

    this.el.chkAutoShowcase.addEventListener('change', () => {
      this.demo.setAutoShowcase(this.el.chkAutoShowcase.checked);
    });

    this.el.inputLogFiles.addEventListener('change', async (ev) => {
      const files = Array.from(ev.target.files || []);
      if (files.length === 0) return;
      this._stopDemoAndReplay();
      this.model.resetData();
      let txText = '';
      let rxText = '';
      let ebText = '';
      for (const file of files) {
        const txt = await file.text();
        if (/\bT\s+(?:PAY|PAYH|FLT|INF|NOWR|STAT)\b/.test(txt)) {
          txText += `${txt}\n`;
        }
        if (/\b[AR]\s+(?:PAY|PAYH|ALR|GATE|SYNC|EAR|INF|STAT)\b/.test(txt)) {
          rxText += `${txt}\n`;
        }
        if (/\bE\s+(?:CONN|BASS|BUD|PA|BIG|AUD|ADV)\b/.test(txt)) {
          ebText += `${txt}\n`;
        }
      }
      const n = this.replayer.loadTexts(txText, rxText, ebText);
      if (n === 0) {
        this.showNotice('warning', 'No structured ABISA log lines found in selected file(s).');
      } else {
        this.model.sourceLabel = 'LOG REPLAY';
        this.showNotice('info', `Replaying ${n} ABISA log events from ${files.map((f) => f.name).join(', ')}.`);
        this.replayer.start();
      }
      ev.target.value = '';
    });

    this.el.selMonitor.addEventListener('change', () => {
      this.audio.setMonitorMode(this.el.selMonitor.value);
    });

    this.el.rngVolume.addEventListener('input', () => {
      this.audio.setMonitorVolume(Number(this.el.rngVolume.value) / 100);
    });

    this.el.btnPause.addEventListener('click', () => this.togglePause());
    this.el.btnRecord.addEventListener('click', () => this.toggleRecording());
    this.el.btnDrawer.addEventListener('click', () => this.toggleDrawer());
    this.el.btnCloseDrawer.addEventListener('click', () => this.toggleDrawer(false));
    this.el.btnPresent.addEventListener('click', () => this.togglePresentation());
    this.el.btnCloseNotice.addEventListener('click', () => this.hideNotice());

    // TX quick control buttons
    this.el.btnFaultAlter45.addEventListener('click', () => this.sendCommand('TX', 'abisa fault alter45 3'));
    this.el.btnFaultReplay.addEventListener('click', () => this.sendCommand('TX', 'abisa fault replay 10 5'));
    this.el.btnFaultFreeze.addEventListener('click', () => this.sendCommand('TX', 'abisa fault freeze 6'));
    this.el.btnFaultClear.addEventListener('click', () => this.sendCommand('TX', 'abisa fault clear'));

    this.el.selProto.addEventListener('change', () => {
      const next = this.el.selProto.value === '1' ? '1' : '2';
      this.sendCommand('TX', `abisa proto ${next}`);
    });
    this.el.selSignal.addEventListener('change', () => {
      this.sendCommand('TX', `abisa signal ${this.el.selSignal.value}`);
    });
    this.el.selPaInterval.addEventListener('change', () => {
      this.sendCommand('TX', `abisa pa ${this.el.selPaInterval.value}`);
    });
    this.el.btnTxHashToggle.addEventListener('click', () => {
      this.txHashOn = !this.txHashOn;
      this.el.btnTxHashToggle.textContent = this.txHashOn ? 'Hash: ON' : 'Hash: OFF';
      this.sendCommand('TX', this.txHashOn ? 'abisa hash on' : 'abisa hash off');
    });

    // Broadcast Assistant (BA) quick control buttons
    this.el.btnRxGateToggle.addEventListener('click', () => {
      this.rxGateOn = !this.rxGateOn;
      this.el.btnRxGateToggle.textContent = this.rxGateOn ? 'Gate: ON' : 'Gate: OFF';
      this.sendCommand('RX', this.rxGateOn ? 'abisa gate on' : 'abisa gate off');
    });
    this.el.btnRxHashesOn.addEventListener('click', () => this.sendCommand('RX', 'abisa log hashes on'));
    this.el.btnRxMeterOn.addEventListener('click', () => {
      this.lastMeterCmdAtMs = performance.now();
      this.sendCommand('RX', 'abisa audio meter on');
    });
    this.el.btnRxReset.addEventListener('click', () => this.sendCommand('RX', 'abisa reset'));

    this.el.formTarget.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const raw = this.el.inputTarget.value.trim();
      if (!raw) return;
      let cmd;
      if (raw.toLowerCase() === 'any' || raw.toLowerCase() === 'default') {
        cmd = `abisa target ${raw.toLowerCase()}`;
      } else if (/^(?:0x)?[0-9a-fA-F]{6}$/.test(raw)) {
        cmd = `abisa target id ${raw.replace(/^0x/i, '').toLowerCase()}`;
      } else {
        const clean = raw.replace(/^["']|["']$/g, '');
        cmd = `abisa target name "${clean}"`;
      }
      this.sendCommand('RX', cmd);
    });

    // Optional 3rd-DK Earbud Emulator (EB) quick control buttons
    this.el.btnEbAdvToggle.addEventListener('click', () => {
      this.ebAdvOn = !this.ebAdvOn;
      this.el.btnEbAdvToggle.textContent = this.ebAdvOn ? 'Adv: ON' : 'Adv: OFF';
      this.sendCommand('EB', this.ebAdvOn ? 'abisa adv on' : 'abisa adv off');
    });
    this.el.btnEbStatus.addEventListener('click', () => this.sendCommand('EB', 'abisa status'));
    this.el.btnEbUnpair.addEventListener('click', () => this.sendCommand('EB', 'abisa unpair'));

    // Raw console shell inputs
    this.el.formTxCmd.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const cmd = this.el.inputTxCmd.value.trim();
      if (!cmd) return;
      this.sendCommand('TX', cmd);
      this.el.inputTxCmd.value = '';
    });
    this.el.formRxCmd.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const cmd = this.el.inputRxCmd.value.trim();
      if (!cmd) return;
      this.sendCommand('RX', cmd);
      this.el.inputRxCmd.value = '';
    });
    this.el.formEbCmd.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const cmd = this.el.inputEbCmd.value.trim();
      if (!cmd) return;
      this.sendCommand('EB', cmd);
      this.el.inputEbCmd.value = '';
    });

    this.el.btnClearConsole.addEventListener('click', () => {
      this.txLogBuffer = [];
      this.rxLogBuffer = [];
      this.ebLogBuffer = [];
      this.el.txLogView.textContent = '';
      this.el.rxLogView.textContent = '';
      this.el.ebLogView.textContent = '';
    });

    this.el.btnDownloadLogs.addEventListener('click', () => this._downloadCapturedLogs());

    // Keyboard shortcuts
    window.addEventListener('keydown', (ev) => {
      const tag = (ev.target && ev.target.tagName) || '';
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;

      if (ev.code === 'Space') {
        ev.preventDefault();
        this.togglePause();
      } else if (ev.key === 'f' || ev.key === 'F') {
        ev.preventDefault();
        this.togglePresentation();
      } else if (ev.key === 'Escape' && this.presentationMode) {
        this.togglePresentation(false);
      } else if (ev.key === '1') {
        this.sendCommand('TX', 'abisa fault alter45 3');
      } else if (ev.key === '2') {
        this.sendCommand('TX', 'abisa fault replay 10 5');
      } else if (ev.key === '3') {
        this.sendCommand('TX', 'abisa fault freeze 6');
      } else if (ev.key === '0') {
        this.sendCommand('TX', 'abisa fault clear');
      }
    });

    if (navigator.mediaDevices && typeof navigator.mediaDevices.addEventListener === 'function') {
      navigator.mediaDevices.addEventListener('devicechange', () => this._refreshAudioDevices());
    }
  }

  setMode(mode) {
    this.model.setMode(mode);
    const isBaOnly = this.model.mode === 'rx_only';
    this.el.btnModeDual.classList.toggle('active', !isBaOnly);
    this.el.btnModeRxOnly.classList.toggle('active', isBaOnly);
    this.el.txControlGroup.style.opacity = isBaOnly && !this.serial.isConnected('TX') && !this.demo.running ? '0.45' : '1';
  }

  startDemo(autoShowcase = false, withEarbud = false, proto = 2) {
    this.replayer.stop();
    this.model.resetData();
    this.model.setTxConnected(true);
    this.model.setRxConnected(true);
    this.model.setEbConnected(withEarbud);
    this.model.sourceLabel = 'DEMO SIM';
    this.el.btnDemo.classList.add('active');
    this.el.btnDemo.textContent = 'Stop Demo';
    this.el.wrapAutoShowcase.classList.remove('hidden');
    this.el.chkAutoShowcase.checked = autoShowcase;
    this.el.selProto.value = proto === 1 ? '1' : '2';
    this.demo.start({ autoShowcase, withEarbud, proto });
    this._updateControlsState();
  }

  stopDemo() {
    this.demo.stop();
    this.el.btnDemo.classList.remove('active');
    this.el.btnDemo.textContent = 'Demo Sim';
    this.el.wrapAutoShowcase.classList.add('hidden');
    this.model.setTxConnected(this.serial.isConnected('TX'));
    this.model.setRxConnected(this.serial.isConnected('RX'));
    this.model.setEbConnected(this.serial.isConnected('EB'));
    if (this.model.audio.source === 'demo') {
      this.model.audio.source = this.audio.active ? 'usb' : (this.audio.ebActive ? 'eb_usb' : 'none');
      this.model.audio.ebSource = this.audio.ebActive ? 'eb_usb' : (this.audio.active ? 'ba_left' : 'none');
    }
    this._updateControlsState();
  }

  _stopDemoAndReplay() {
    if (this.demo.running) this.stopDemo();
    if (this.replayer.running) this.replayer.stop();
  }

  togglePause() {
    this.paused = !this.paused;
    if (this.paused) {
      this.pausedAtMs = performance.now();
      this.model.setPausedAt(this.pausedAtMs);
    } else {
      this.model.setPausedAt(null);
    }
    this.el.btnPause.classList.toggle('active', this.paused);
    this.el.btnPause.textContent = this.paused ? 'Resume' : 'Pause';
  }

  toggleRecording() {
    if (this.recorder.recording) {
      this.recorder.stop();
    } else {
      const audioStream = this.audio.getRecordingStream();
      this.recorder.start(audioStream, 30);
    }
  }

  toggleDrawer(forceState = null) {
    const open = forceState !== null ? forceState : this.el.consoleDrawer.classList.contains('hidden');
    this.el.consoleDrawer.classList.toggle('hidden', !open);
    this.el.btnDrawer.classList.toggle('active', open);
    if (open) {
      this._syncEbVisibility();
      this.el.txLogView.textContent = this.txLogBuffer.join('\n');
      this.el.txLogView.scrollTop = this.el.txLogView.scrollHeight;
      this.el.rxLogView.textContent = this.rxLogBuffer.join('\n');
      this.el.rxLogView.scrollTop = this.el.rxLogView.scrollHeight;
      this.el.ebLogView.textContent = this.ebLogBuffer.join('\n');
      this.el.ebLogView.scrollTop = this.el.ebLogView.scrollHeight;
    }
  }

  togglePresentation(forceState = null) {
    const next = forceState !== null ? forceState : !this.presentationMode;
    this.presentationMode = next;
    this.el.shell.classList.toggle('presentation-mode', next);
    if (next && document.documentElement.requestFullscreen) {
      document.documentElement.requestFullscreen().catch(() => {});
    } else if (!next && document.fullscreenElement && document.exitFullscreen) {
      document.exitFullscreen().catch(() => {});
    }
  }

  showNotice(level, text) {
    this.el.noticeBanner.className = `notice-banner ${level}`;
    this.el.noticeText.textContent = text;
  }

  hideNotice() {
    this.el.noticeBanner.classList.add('hidden');
  }

  _slotLabel(slot) {
    if (slot === 'TX') return 'TX';
    if (slot === 'EB') return 'Earbud';
    return 'Assistant';
  }

  async sendCommand(slot, cmd) {
    this._appendConsole(slot, `> ${cmd}`);
    if (this.demo.running) {
      this.demo.handleCommand(slot, cmd);
      return;
    }
    if (!this.serial.isConnected(slot)) {
      const label = this._slotLabel(slot);
      this.showNotice('warning', `Connect the ${label} DK serial port (or start Demo Sim) before sending "${cmd}".`);
      return;
    }
    try {
      await this.serial.send(slot, cmd);
    } catch (err) {
      const label = this._slotLabel(slot);
      this.showNotice('error', `Failed to send "${cmd}" to ${label}: ${err.message || err}`);
    }
  }

  _onSerialLine(slot, raw, now) {
    const expectedSide = slot === 'TX' ? 'T' : (slot === 'EB' ? 'E' : 'A');
    this.model.ingestLine(raw, now, expectedSide);
    this._syncToolbarFromModel();
    if (slot === 'RX' && this.lastMeterCmdAtMs > 0 && now - this.lastMeterCmdAtMs < 2500
        && /audio.*command not found|unknown command.*audio/i.test(raw)) {
      this.lastMeterCmdAtMs = 0;
      this.showNotice(
        'warning',
        'Serial meter requires the assistant USB build (-DFILE_SUFFIX=usb); default assistant builds do not include "abisa audio".',
      );
    }
    this._appendConsole(slot, raw);
    if (slot === 'EB' || this.model.isRealEarbudActive()) {
      this._syncEbVisibility();
    }
  }

  _syncToolbarFromModel() {
    if (this.txHashOn !== this.model.tx.hashOn) {
      this.txHashOn = this.model.tx.hashOn;
      this.el.btnTxHashToggle.textContent = this.txHashOn ? 'Hash: ON' : 'Hash: OFF';
    }
    if (this.rxGateOn !== this.model.rx.gateEnabled) {
      this.rxGateOn = this.model.rx.gateEnabled;
      this.el.btnRxGateToggle.textContent = this.rxGateOn ? 'Gate: ON' : 'Gate: OFF';
    }
    if (this.model.eb.seenTelemetry && this.ebAdvOn !== this.model.eb.advOn) {
      this.ebAdvOn = this.model.eb.advOn;
      this.el.btnEbAdvToggle.textContent = this.ebAdvOn ? 'Adv: ON' : 'Adv: OFF';
    }
    if (this.model.tx.version === 1 || this.model.tx.version === 2) {
      const protoStr = String(this.model.tx.version);
      if (this.el.selProto.value !== protoStr) {
        this.el.selProto.value = protoStr;
      }
    }
    if (this.model.tx.signal) {
      const sigVal = this.model.tx.signal.split(/\s+/)[0];
      const matchSig = Array.from(this.el.selSignal.options).find(
        (opt) => opt.value === this.model.tx.signal || opt.value.split(/\s+/)[0] === sigVal,
      );
      if (matchSig && this.el.selSignal.value !== matchSig.value) {
        this.el.selSignal.value = matchSig.value;
      }
    }
    if (Number.isFinite(this.model.tx.paIntervalMs)) {
      const paStr = String(Math.round(this.model.tx.paIntervalMs));
      const matchPa = Array.from(this.el.selPaInterval.options).find((opt) => opt.value === paStr);
      if (matchPa && this.el.selPaInterval.value !== paStr) {
        this.el.selPaInterval.value = paStr;
      }
    }
  }

  _appendConsole(slot, line) {
    if (slot === 'TX') {
      this.fullTxLog.push(line);
      this.txLogBuffer.push(line);
      if (this.txLogBuffer.length > MAX_CONSOLE_LINES) this.txLogBuffer.shift();
      if (!this.el.consoleDrawer.classList.contains('hidden')) {
        this.el.txLogView.textContent = this.txLogBuffer.join('\n');
        this.el.txLogView.scrollTop = this.el.txLogView.scrollHeight;
      }
    } else if (slot === 'EB') {
      this.fullEbLog.push(line);
      this.ebLogBuffer.push(line);
      if (this.ebLogBuffer.length > MAX_CONSOLE_LINES) this.ebLogBuffer.shift();
      if (!this.el.consoleDrawer.classList.contains('hidden')) {
        this.el.ebLogView.textContent = this.ebLogBuffer.join('\n');
        this.el.ebLogView.scrollTop = this.el.ebLogView.scrollHeight;
      }
    } else {
      this.fullRxLog.push(line);
      this.rxLogBuffer.push(line);
      if (this.rxLogBuffer.length > MAX_CONSOLE_LINES) this.rxLogBuffer.shift();
      if (!this.el.consoleDrawer.classList.contains('hidden')) {
        this.el.rxLogView.textContent = this.rxLogBuffer.join('\n');
        this.el.rxLogView.scrollTop = this.el.rxLogView.scrollHeight;
      }
    }
  }

  _onSerialState(slot, connected, msg) {
    if (slot === 'TX') {
      this.model.setTxConnected(connected);
      this.el.dotTx.classList.toggle('on', connected);
      this.el.lblConnectTx.textContent = connected ? 'TX Connected' : 'Connect TX';
      this.el.btnConnectTx.title = msg;
    } else if (slot === 'EB') {
      this.model.setEbConnected(connected);
      this.el.dotEb.classList.toggle('on', connected);
      this.el.lblConnectEb.textContent = connected ? 'Earbud Live' : 'Connect Earbud';
      this.el.btnConnectEb.title = msg;
    } else {
      this.model.setRxConnected(connected);
      this.el.dotRx.classList.toggle('on', connected);
      this.el.lblConnectRx.textContent = connected ? 'Assistant Live' : 'Connect Assistant';
      this.el.btnConnectRx.title = msg;
    }
    this._updateControlsState();
  }

  _onAudioState(active, name, monoWarning) {
    this.model.audio.source = active
      ? 'usb'
      : (this.audio.ebActive ? 'eb_usb' : (this.demo.running ? 'demo' : 'none'));
    this.model.audio.deviceName = name;
    this.model.audio.monoWarning = monoWarning;
    this.el.dotAudio.classList.toggle('on', active && !monoWarning);
    this.el.dotAudio.classList.toggle('warn', active && monoWarning);
    this.el.lblConnectAudio.textContent = active ? 'Audio Live' : 'USB Audio';
  }

  _onEbAudioState(active, name) {
    this.model.eb.audioUsbActive = active;
    this.model.eb.audioDeviceName = name;
    this.model.audio.ebSource = active
      ? 'eb_usb'
      : (this.audio.active ? 'ba_left' : (this.demo.running ? 'demo' : 'none'));
    if (active && !this.audio.active) {
      this.model.audio.source = 'eb_usb';
    } else if (!active && !this.audio.active && !this.demo.running) {
      this.model.audio.source = 'none';
    }
    this.el.dotEbAudio.classList.toggle('on', active);
    this.el.lblConnectEbAudio.textContent = active ? 'EB Audio Live' : 'EB Audio';
    this._syncEbVisibility();
  }

  _onRecordState(recording) {
    this.el.btnRecord.classList.toggle('recording', recording);
    this.el.btnRecord.textContent = recording ? '■ Stop Rec' : '● Rec';
  }

  async _refreshAudioDevices() {
    const devices = await this.audio.listInputDevices();
    const prevVal = this.el.selAudioDevice.value;
    const prevEbVal = this.el.selEbAudioDevice.value;
    this.el.selAudioDevice.innerHTML = '';
    this.el.selEbAudioDevice.innerHTML = '';

    const baDev = devices.find((d) => /abisa.*(?:assistant|\brx\b)/i.test(d.label || ''))
      || devices.find((d) => /abisa/i.test(d.label || '') && !/earbud/i.test(d.label || ''));
    const ebDev = devices.find((d) => /abisa.*earbud/i.test(d.label || ''));
    this.hasDetectedEbAudio = Boolean(ebDev);

    const autoOpt = document.createElement('option');
    autoOpt.value = '';
    autoOpt.textContent = baDev ? `Auto: ${baDev.label}` : 'Audio: Auto (abisa assistant audio)';
    this.el.selAudioDevice.appendChild(autoOpt);

    const autoEbOpt = document.createElement('option');
    autoEbOpt.value = '';
    autoEbOpt.textContent = ebDev ? `Auto: ${ebDev.label}` : 'EB Audio: Auto (abisa earbud audio)';
    this.el.selEbAudioDevice.appendChild(autoEbOpt);

    for (const dev of devices) {
      const opt = document.createElement('option');
      opt.value = dev.deviceId;
      opt.textContent = dev.label || `Audio Input (${dev.deviceId.slice(0, 8)})`;
      this.el.selAudioDevice.appendChild(opt);

      const ebOpt = opt.cloneNode(true);
      this.el.selEbAudioDevice.appendChild(ebOpt);
    }

    if (baDev && !prevVal) {
      this.el.selAudioDevice.value = baDev.deviceId;
    } else if (prevVal) {
      this.el.selAudioDevice.value = prevVal;
    }

    if (ebDev && !prevEbVal) {
      this.el.selEbAudioDevice.value = ebDev.deviceId;
    } else if (prevEbVal) {
      this.el.selEbAudioDevice.value = prevEbVal;
    }

    this._syncEbVisibility();
  }

  _syncEbVisibility() {
    const showEbUi = this.serial.isConnected('EB')
      || this.model.isRealEarbudActive()
      || this.ebLogBuffer.length > 0;
    const showEbAudio = showEbUi || this.hasDetectedEbAudio || this.audio.ebActive;

    this.el.btnConnectEbAudio.classList.toggle('hidden', !showEbAudio);
    this.el.selEbAudioDevice.classList.toggle('hidden', !showEbAudio);
    this.el.ebControlGroup.classList.toggle('hidden', !showEbUi);
    this.el.ebLogPane.classList.toggle('hidden', !showEbUi);
    this.el.drawerPanes.classList.toggle('has-eb', showEbUi);
  }

  _updateControlsState() {
    const canTx = this.serial.isConnected('TX') || this.demo.running;
    const canRx = this.serial.isConnected('RX') || this.demo.running;
    const canEb = this.serial.isConnected('EB') || (this.demo.running && this.demo.withEarbud);

    for (const ctrl of [
      this.el.btnFaultAlter45,
      this.el.btnFaultReplay,
      this.el.btnFaultFreeze,
      this.el.btnFaultClear,
      this.el.selProto,
      this.el.selSignal,
      this.el.selPaInterval,
      this.el.btnTxHashToggle,
    ]) {
      ctrl.disabled = !canTx;
    }
    for (const ctrl of [
      this.el.btnRxGateToggle,
      this.el.btnRxHashesOn,
      this.el.btnRxMeterOn,
      this.el.btnRxReset,
    ]) {
      ctrl.disabled = !canRx;
    }
    for (const ctrl of [
      this.el.btnEbAdvToggle,
      this.el.btnEbStatus,
      this.el.btnEbUnpair,
    ]) {
      ctrl.disabled = !canEb;
    }
    this._syncEbVisibility();
  }

  _downloadCapturedLogs() {
    const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const saveText = (name, lines) => {
      if (lines.length === 0) return;
      const blob = new Blob([`${lines.join('\n')}\n`], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    };
    if (this.fullTxLog.length === 0 && this.fullRxLog.length === 0 && this.fullEbLog.length === 0) {
      this.showNotice('info', 'No logs captured yet.');
      return;
    }
    saveText(`abisa_tx_${ts}.log`, this.fullTxLog);
    saveText(`abisa_asst_${ts}.log`, this.fullRxLog);
    saveText(`abisa_eb_${ts}.log`, this.fullEbLog);
  }

  _pollLiveAudio(now) {
    const baSample = this.audio.active ? this.audio.sample(this.model.rx.gateState === 'DEAUTH') : null;
    const ebSample = this.audio.ebActive ? this.audio.sampleEarbud() : null;

    if (baSample && ebSample) {
      // Both Assistant USB audio (Right = Raw) and 3rd-DK Earbud USB audio (A4) active.
      this.model.audio.source = 'usb';
      this.model.audio.ebSource = 'eb_usb';
      this.model.pushAudioSample(now, baSample.rPeak, ebSample.peak, baSample.rDb, ebSample.db);
      return;
    }

    if (baSample) {
      this.model.audio.source = 'usb';
      this.model.audio.ebSource = 'ba_left';
      let lPeak = baSample.lPeak;
      let lDb = baSample.lDb;
      let forceMute = false;

      // If 3rd DK is attached over serial only (no 2nd USB audio cable),
      // let real E BUD big_synced / big_stop gate Lane A4 cleanly.
      if (this.model.isRealEarbudActive() && this.model.eb.seenTelemetry) {
        if (!this.model.eb.playing) {
          lPeak = 0.0001;
          lDb = -86;
          forceMute = this.model.eb.paSynced && this.model.eb.bisReq === 0;
        } else if (lDb < -58 && baSample.rDb > -45) {
          // Real EB is playing even if BA's own emulated Left channel isn't active.
          lPeak = baSample.rPeak;
          lDb = baSample.rDb;
        }
      }
      this.model.pushAudioSample(now, baSample.rPeak, lPeak, baSample.rDb, lDb, forceMute);
      return;
    }

    if (ebSample) {
      // Only 3rd-DK Earbud USB audio connected (no Assistant USB audio).
      this.model.audio.source = 'eb_usb';
      this.model.audio.ebSource = 'eb_usb';
      const forceMute = this.model.eb.paSynced && !this.model.eb.playing && ebSample.db < -58;
      this.model.pushAudioSample(now, 0, ebSample.peak, -90, ebSample.db, forceMute);
      return;
    }

    // Serial-only 3rd DK without USB audio or BA serial meter: show live playing/muted envelope on A4.
    if (!this.demo.running && this.model.eb.seenTelemetry && this.model.audio.source !== 'meter') {
      if (now - this._lastEbSynthMs >= 16) {
        this._lastEbSynthMs = now;
        this.model.audio.source = 'eb_serial';
        this.model.audio.ebSource = 'eb_serial';
        if (this.model.eb.playing) {
          const baseDb = this.model.eb.lastAudRmsDb > -65 ? this.model.eb.lastAudRmsDb : -18;
          const baseAmp = Math.min(0.8, Math.max(0.16, Math.pow(10, baseDb / 20) * 1.8));
          const sec = now / 1000;
          const env = baseAmp * (0.72 + 0.28 * Math.sin(sec * 7.5));
          this.model.pushAudioSample(now, 0, env, -90, baseDb, false);
        } else {
          const forceMute = this.model.eb.paSynced && this.model.eb.bisReq === 0;
          this.model.pushAudioSample(now, 0, 0.0001, -90, -86, forceMute);
        }
      }
    }
  }

  _startRenderLoop() {
    const tick = () => {
      const now = performance.now();
      this._pollLiveAudio(now);

      const renderNow = this.paused ? this.pausedAtMs : now;
      this.model.prune(now);
      this.renderer.render(this.model, renderNow, {
        paused: this.paused,
        demoActive: this.demo.running,
        replayActive: this.replayer.running,
        recording: this.recorder.recording,
        recordTimeStr: this.recorder.getElapsedString(),
        presentationMode: this.presentationMode,
      });

      requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }
}

const app = new ScopeApp();
window.abisaScope = app;
