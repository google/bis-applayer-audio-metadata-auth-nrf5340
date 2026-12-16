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
 * Web Serial API transport for nRF5340 DK J-Link VCOM0 consoles (115200 8N1).
 *
 * Supports Broadcaster (TX), Broadcast Assistant (slot 'RX' / BA), and
 * optional 3rd-DK Earbud Emulator (EB) slots with automatic board role
 * probing via `abisa status`, automatic `abisa log hashes on` on Assistant
 * connection, VCOM1/VCOM2 silence hints, and remembered-port reconnection.
 */

import { parseLogLine, parseStatusProse } from './parser.js';

const SEGGER_VID = 0x1366;
const BAUD_RATE = 115200;
const ALL_SLOTS = ['TX', 'RX', 'EB'];
const MAX_LINE_BUFFER = 16384;

function slotDisplayName(slot) {
  if (slot === 'TX') return 'TX';
  if (slot === 'EB') return 'Earbud';
  return 'Assistant';
}

class SerialLink {
  constructor(slot, callbacks) {
    this.slot = slot; // 'TX' | 'RX' (BA) | 'EB'
    this.cb = callbacks;
    this.port = null;
    this.reader = null;
    this.writer = null;
    this.closing = false;
    this.connected = false;
    this.detectedRole = null; // 'TX' | 'RX' | 'EB' | null
    this.sawAnyData = false;
    this.probeTimer = null;
    this.sentHashesOn = false;
    this.decoder = new TextDecoder('utf-8', { fatal: false });
    this.encoder = new TextEncoder();
    this.lineBuffer = '';
    this._writeQueue = Promise.resolve();
  }

  async attachPort(port) {
    await this.disconnect();
    this.port = port;
    this.closing = false;
    this.detectedRole = null;
    this.sawAnyData = false;
    this.sentHashesOn = false;
    this.lineBuffer = '';

    await port.open({
      baudRate: BAUD_RATE,
      dataBits: 8,
      stopBits: 1,
      parity: 'none',
      flowControl: 'none',
    });

    this.connected = true;
    this.cb.onStateChange(this.slot, true, 'Connected · probing...');
    this._startReadLoop();

    // Probe role and status immediately after opening (serialized via write queue).
    setTimeout(async () => {
      if (!this.connected) return;
      await this.sendCommand('').catch(() => {});
      if (!this.connected) return;
      await this.sendCommand('abisa status').catch(() => {});
    }, 150);

    // Helpful warning if the user accidentally picked VCOM1 (net core) or VCOM2.
    this.probeTimer = setTimeout(() => {
      if (this.connected && !this.sawAnyData) {
        this.cb.onNotice(
          'warning',
          `${slotDisplayName(this.slot)}: No data received yet. Each nRF5340 DK exposes 3 J-Link COM ports — pick the lowest-numbered port for that DK (VCOM0 = Application Core) and close other terminals (PuTTY / Serial Terminal).`,
        );
      }
    }, 2400);
  }

  async _startReadLoop() {
    const port = this.port;
    if (!port || !port.readable) return;
    const reader = port.readable.getReader();
    this.reader = reader;

    try {
      while (!this.closing) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.length > 0) {
          this.sawAnyData = true;
          const text = this.decoder.decode(value, { stream: true });
          this._consumeText(text);
        }
      }
    } catch (err) {
      if (!this.closing) {
        this.cb.onNotice('error', `${slotDisplayName(this.slot)} serial error: ${err.message || err}`);
      }
    } finally {
      try {
        reader.releaseLock();
      } catch (_) {
        // Ignore release errors on unplug.
      }
      this.reader = null;
      if (!this.closing) {
        await this.disconnect();
      }
    }
  }

  _consumeText(chunk) {
    this.lineBuffer += chunk;
    const parts = this.lineBuffer.split(/\r?\n/);
    this.lineBuffer = parts.pop() || '';
    if (this.lineBuffer.length > MAX_LINE_BUFFER) {
      this.lineBuffer = this.lineBuffer.slice(-MAX_LINE_BUFFER);
    }
    const now = performance.now();

    for (const rawLine of parts) {
      if (!rawLine.trim()) continue;
      this._inspectRole(rawLine);
      this.cb.onLine(this.slot, rawLine, now);
    }
  }

  _inspectRole(rawLine) {
    const ev = parseLogLine(rawLine);
    let role = null;
    if (ev && ev.side === 'T') role = 'TX';
    else if (ev && (ev.side === 'A' || ev.side === 'R')) role = 'RX';
    else if (ev && ev.side === 'E') role = 'EB';
    else if (ev && ev.side === '#' && ev.tag === 'BOOT' && ev.fields.app === 'earbud') role = 'EB';
    else {
      const prose = parseStatusProse(rawLine);
      if (prose && prose.role) role = prose.role;
    }
    if (!role) return;

    if (this.detectedRole !== role) {
      this.detectedRole = role;
      const reassigned = this.cb.onRoleDetected ? this.cb.onRoleDetected(this.slot, role) : false;
      if (!reassigned) {
        if (role !== this.slot) {
          this.cb.onNotice(
            'warning',
            `Port connected as ${slotDisplayName(this.slot)} appears to be a ${slotDisplayName(role)} board! Use "Swap" or reconnect the matching VCOM0 port.`,
          );
          this.cb.onStateChange(this.slot, true, `Connected (looks like ${slotDisplayName(role)})`);
        } else {
          this.cb.onStateChange(this.slot, true, `Connected (${slotDisplayName(role)} VCOM0)`);
        }
      }
    }

    // Automatically turn on per-payload hex hash logs on Assistant so A1 footer shows PA vs BA hashes.
    if (role === 'RX' && !this.sentHashesOn) {
      this.sentHashesOn = true;
      setTimeout(() => {
        if (this.connected) {
          this.sendCommand('abisa log hashes on').catch(() => {});
        }
      }, 250);
    }
  }

  async sendCommand(cmd) {
    const run = async () => {
      if (!this.connected || !this.port || !this.port.writable) {
        throw new Error(`${slotDisplayName(this.slot)} serial port is not connected`);
      }
      const writer = this.port.writable.getWriter();
      this.writer = writer;
      try {
        const payload = this.encoder.encode(`${cmd}\r\n`);
        await writer.write(payload);
      } finally {
        try {
          writer.releaseLock();
        } catch (_) {
          // Ignore lock release failure on unplug.
        }
        this.writer = null;
      }
    };
    const next = this._writeQueue.then(run, run);
    this._writeQueue = next.catch(() => {});
    return next;
  }

  async disconnect() {
    this.closing = true;
    this._writeQueue = Promise.resolve();
    if (this.probeTimer) {
      clearTimeout(this.probeTimer);
      this.probeTimer = null;
    }
    if (this.reader) {
      try {
        await this.reader.cancel();
      } catch (_) {
        // Ignore cancel errors.
      }
      this.reader = null;
    }
    if (this.port) {
      try {
        await this.port.close();
      } catch (_) {
        // Ignore close errors if device was unplugged.
      }
      this.port = null;
    }
    const wasConnected = this.connected;
    this.connected = false;
    this.detectedRole = null;
    if (wasConnected) {
      this.cb.onStateChange(this.slot, false, 'Disconnected');
    }
  }
}

export class SerialPortManager {
  constructor(callbacks) {
    this.cb = callbacks;
    this._autoAssignPending = false;
    const linkCb = {
      ...callbacks,
      onRoleDetected: () => this._maybeAutoAssign(),
    };
    this.links = {
      TX: new SerialLink('TX', linkCb),
      RX: new SerialLink('RX', linkCb),
      EB: new SerialLink('EB', linkCb),
    };
  }

  /**
   * After reconnectSaved(), automatically move links into the slots matching
   * their detected roles (TX, Assistant, Earbud) once roles are known.
   */
  _maybeAutoAssign() {
    if (!this._autoAssignPending) return false;
    let moved = false;

    for (const slot of ALL_SLOTS) {
      const link = this.links[slot];
      const target = link.detectedRole;
      if (!link.connected || !target || target === slot) continue;
      const other = this.links[target];
      // Move into target if target is empty, or swap if the other side disagrees with its slot.
      if (!other.connected || other.detectedRole !== target) {
        this.links[target] = link;
        this.links[slot] = other;
        link.slot = target;
        other.slot = slot;
        moved = true;
      }
    }

    if (moved) {
      for (const s of ALL_SLOTS) {
        const l = this.links[s];
        this.cb.onStateChange(
          s,
          l.connected,
          l.connected ? `Connected (${slotDisplayName(s)} VCOM0)` : 'Disconnected',
        );
      }
      this.cb.onNotice('info', 'Auto-assigned reconnected serial ports by detected board role.');
    }

    const allMatched = ALL_SLOTS.every((s) => !this.links[s].connected || this.links[s].detectedRole === s);
    if (allMatched) {
      this._autoAssignPending = false;
    }
    return moved;
  }

  static isSupported() {
    return typeof navigator !== 'undefined' && 'serial' in navigator;
  }

  isConnected(slot) {
    return Boolean(this.links[slot] && this.links[slot].connected);
  }

  async connect(slot, { filterSegger = true } = {}) {
    if (!SerialPortManager.isSupported()) {
      this.cb.onNotice(
        'error',
        'Web Serial API is unavailable. Open this app in Chrome or Edge over http://localhost or https:// (not file://).',
      );
      return false;
    }

    const opts = filterSegger ? { filters: [{ usbVendorId: SEGGER_VID }] } : {};
    let port;
    try {
      port = await navigator.serial.requestPort(opts);
    } catch (err) {
      if (err && err.name === 'NotFoundError') {
        return false; // User cancelled picker.
      }
      this.cb.onNotice('error', `Could not select ${slotDisplayName(slot)} port: ${err.message || err}`);
      return false;
    }

    // Prevent attaching the exact same OS port to multiple slots simultaneously.
    for (const otherSlot of ALL_SLOTS) {
      if (otherSlot !== slot && this.links[otherSlot].port === port) {
        this.cb.onNotice(
          'warning',
          `That port is already open on ${slotDisplayName(otherSlot)}. Pick the other DK's VCOM0 port.`,
        );
        return false;
      }
    }

    try {
      await this.links[slot].attachPort(port);
      return true;
    } catch (err) {
      this.cb.onNotice(
        'error',
        `Failed to open ${slotDisplayName(slot)} port: ${err.message || err}. Ensure no other serial terminal holds this COM port.`,
      );
      return false;
    }
  }

  /**
   * Reconnect any previously granted J-Link ports (up to 3: TX, Assistant, Earbud)
   * and auto-assign slots by probing `abisa status`.
   */
  async reconnectSaved() {
    if (!SerialPortManager.isSupported()) return 0;
    const ports = await navigator.serial.getPorts();
    if (ports.length === 0) {
      this.cb.onNotice('info', 'No previously granted serial ports found. Click Connect TX / Assistant / Earbud first.');
      return 0;
    }

    let opened = 0;
    this._autoAssignPending = true;
    const freeSlots = ALL_SLOTS.filter((s) => !this.links[s].connected);
    for (const port of ports) {
      if (freeSlots.length === 0) break;
      if (ALL_SLOTS.some((s) => this.links[s].port === port)) continue;
      const slot = freeSlots[0];
      try {
        await this.links[slot].attachPort(port);
        freeSlots.shift();
        opened += 1;
      } catch (_) {
        // Ignore ports that are currently unplugged or busy; keep slot available.
      }
    }
    if (opened === 0) {
      this._autoAssignPending = false;
      this.cb.onNotice('warning', 'Saved ports could not be reopened (board unplugged or port busy).');
    }
    return opened;
  }

  /**
   * Swap TX and Assistant ports (or fix any mismatched slot pair including EB).
   */
  swapSlots() {
    // If any link detected a different slot role, place it into its matching slot.
    for (const slot of ALL_SLOTS) {
      const link = this.links[slot];
      const target = link.detectedRole;
      if (link.connected && target && target !== slot) {
        const other = this.links[target];
        this.links[target] = link;
        this.links[slot] = other;
        link.slot = target;
        other.slot = slot;
        for (const s of ALL_SLOTS) {
          const l = this.links[s];
          this.cb.onStateChange(s, l.connected, l.connected ? `Swapped -> ${slotDisplayName(s)}` : 'Disconnected');
        }
        return;
      }
    }

    // Default: swap TX and Assistant.
    const txLink = this.links.TX;
    const rxLink = this.links.RX;
    this.links.TX = rxLink;
    this.links.RX = txLink;
    this.links.TX.slot = 'TX';
    this.links.RX.slot = 'RX';
    this.cb.onStateChange('TX', this.links.TX.connected, this.links.TX.connected ? 'Swapped -> TX' : 'Disconnected');
    this.cb.onStateChange('RX', this.links.RX.connected, this.links.RX.connected ? 'Swapped -> Assistant' : 'Disconnected');
  }

  async send(slot, cmd) {
    return this.links[slot].sendCommand(cmd);
  }

  async disconnect(slot) {
    await this.links[slot].disconnect();
  }

  async disconnectAll() {
    await Promise.all(ALL_SLOTS.map((s) => this.links[s].disconnect()));
  }
}
