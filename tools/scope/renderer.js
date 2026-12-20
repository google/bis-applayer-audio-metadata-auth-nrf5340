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
 * 1920x1080 Dual-Scope HTML5 Canvas renderer for ABISA on nRF5340 DKs.
 *
 * Layout:
 *  - Left column: Sapphire-Blue Broadcaster (TX) DK + config/fault summary,
 *    linked by a blue curved bracket (TX) to the Top Scope (T1 AUDIO, T2 PA).
 *  - Center column: Fixed 3.2 s rolling graticule (-3s, -2s, -1s, NOW; 200ms/div),
 *    RF air-gap divider, and Bottom BA Scope with 4 lanes in vertical order:
 *      A1 VERIFY (PA vs BA Hash), A2 RAW AUDIO (Raw Audio),
 *      A3 GATE (BASS Earbud Gate), A4 EARBUD (Earbud Audio, cyan).
 *    A payload block is drawn by its own version: version 1 as before (4 windows
 *    of 50ms, result letters), version 2 as 2 windows of 100ms per BIS that show
 *    their 16-digit hashes (T2: the signed hash; A1: result letter, PA hash over
 *    BA hash). Lanes T2 and A1 carry a version tag, and for a version 2 stream
 *    lane A3 also plots the coverage credit and marks a credit deauthentication
 *    apart from a tamper one.
 *  - Right column (split):
 *      Top: Compact Emerald-Teal Broadcast Assistant (BA) DK + verifier summary,
 *           with a green curved bracket (BA) feeding lanes A1-A3.
 *      Middle: BAP / BASS CONTROL pill (BIS_Sync = 1 PLAY / BIS_Sync = 0 MUTE).
 *      Bottom: Cyan Earbud panel — real Earbud Emulator (BASS Sink DK) with live
 *              LEDs & E-side telemetry when a 3rd DK is connected, or clearly
 *              badged "Emulated (from BA)" when running in 2-DK mode — with a
 *              cyan curved bracket (EB) feeding lane A4.
 */

import { ACTIVE_RIGHT_DB, faultLabel, MUTED_LEFT_DB, WINDOW_MS } from './model.js';
import { compareHashes, CREDIT_MAX, isHexHash, isMissingHash } from './parser.js';

export const CANVAS_W = 1920;
export const CANVAS_H = 1080;

export const PALETTE = Object.freeze({
  bg: '#0B101B',
  scopeBg: '#070D18',
  cardBg: '#141F30',
  gridMaj: '#1C2E4A',
  gridMin: '#101C2E',
  textMain: '#F8FAFC',
  textMuted: '#A8B8CE',
  textDim: '#7688A2',
  tx: {
    pcbDark: '#0E2858',
    pcbSub: '#0A1C42',
    pcbSubRim: '#1E3F78',
    border: '#3B82F6',
    accent: '#60A5FA',
    text: '#93C5FD',
    bracketFill: '#184492',
  },
  ba: {
    pcbDark: '#0B4236',
    pcbSub: '#082C24',
    pcbSubRim: '#166150',
    border: '#10B981',
    accent: '#34D399',
    text: '#6EE7B7',
    bracketFill: '#0C624A',
  },
  eb: {
    pcbDark: '#0A3548',
    pcbSub: '#072433',
    pcbSubRim: '#155874',
    border: '#06B6D4',
    accent: '#38BDF8',
    text: '#7DD3FC',
    bracketFill: '#0C5873',
  },
  gpioRail: '#0E141C',
  gpioSocket: '#38485C',
  green: '#22C55E',
  red: '#EF4444',
  orange: '#F97316',
  amber: '#F59E0B',
  cyanWave: '#38BDF8',
  rawWave: '#34D399',
  slate: '#64748B',
  credit: '#FBBF24',
});

// Exact base 1920x1080 coordinates.
const LAYOUT = Object.freeze({
  title: { x: 22, y: 12, w: 1876, h: 62 },
  leftCol: { x: 22, w: 298 }, // x=22..320
  rightCol: { x: 1600, w: 298 }, // x=1600..1898
  txBracket: { x0: 325, x1: 388, y0: 86, y1: 356 },
  baBracket: { x0: 1532, x1: 1595, y0: 410, y1: 858, neckY: 472 },
  ebBracket: { x0: 1532, x1: 1595, y0: 862, y1: 1002, neckY: 928 },
  scope: { x0: 388, x1: 1532, labelW: 232, plotX0: 620, plotX1: 1516 },
  txScope: { y0: 86, y1: 356 },
  dividerY: 383,
  baScope: {
    y0: 410,
    y1: 1002,
    headerH: 30,
    // 4 lanes inside y=440..996 (556 px):
    a1Y0: 440, a1Y1: 608, // A1 VERIFY (168 px)
    a2Y0: 610, a2Y1: 740, // A2 RAW AUDIO (130 px)
    a3Y0: 742, a3Y1: 858, // A3 GATE (116 px)
    a4Y0: 860, a4Y1: 996, // A4 EARBUD (136 px)
  },
  legend: { x: 22, y: 1014, w: 1876, h: 54 },
});

const FONT_SANS = 'Inter, "Segoe UI", system-ui, -apple-system, Roboto, sans-serif';
const FONT_MONO = '"JetBrains Mono", "Cascadia Mono", Consolas, "SF Mono", ui-monospace, monospace';

function roundRectPath(ctx, x, y, w, h, r) {
  const rad = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + rad, y);
  ctx.arcTo(x + w, y, x + w, y + h, rad);
  ctx.arcTo(x + w, y + h, x, y + h, rad);
  ctx.arcTo(x, y + h, x, y, rad);
  ctx.arcTo(x, y, x + w, y, rad);
  ctx.closePath();
}

function fillRoundRect(ctx, x, y, w, h, r, fill, stroke = null, lineWidth = 1.5) {
  roundRectPath(ctx, x, y, w, h, r);
  if (fill) {
    ctx.fillStyle = fill;
    ctx.fill();
  }
  if (stroke) {
    ctx.strokeStyle = stroke;
    ctx.lineWidth = lineWidth;
    ctx.stroke();
  }
}

function faultColor(kind) {
  switch (kind) {
    case 'alter45':
    case 'alter':
    case 'badsig':
    case 'bcid':
    case 'malformed':
      return PALETTE.red;
    case 'replay':
      return PALETTE.orange;
    case 'freeze':
    case 'suspend':
      return PALETTE.amber;
    default:
      return PALETTE.red;
  }
}

function sliceColor(ch) {
  switch (ch) {
    case 'O': return PALETTE.green;
    case 'X': return PALETTE.red;
    case 'E': return PALETTE.orange;
    case 'F': return PALETTE.amber;
    default: return PALETTE.slate;
  }
}

function formatDb(db) {
  if (!Number.isFinite(db) || db <= -85) {
    return '-inf dB';
  }
  return `${db.toFixed(1)} dB`;
}

/**
 * Colour of the coverage credit gauge by level: full enough, draining, nearly out.
 */
function creditColor(credit) {
  if (credit >= 7) return PALETTE.ba.accent;
  if (credit >= 3) return PALETTE.credit;
  return PALETTE.orange;
}

/**
 * Rows and columns of a payload block's window cells: 1 row per BIS, 1 column
 * per window, when the cell count fits that grid; else a single row.
 */
function cellGrid(count, numBis, windows) {
  if (count > 0 && numBis >= 1 && windows >= 1 && numBis * windows === count) {
    return { rows: numBis, cols: windows };
  }
  return { rows: 1, cols: Math.max(1, count) };
}

export function selectFooterHashSlice(pa, ba, res) {
  const allOk = /^O+$/.test(res || '');
  let startIdx = 0;
  if (!allOk && pa.length > 2) {
    let badIdx = (res || '').indexOf('X');
    if (badIdx < 0) {
      for (let i = 0; i < (res || '').length; i += 1) {
        if (res[i] !== 'O') {
          badIdx = i;
          break;
        }
      }
    }
    if (badIdx >= 0) {
      startIdx = Math.max(0, Math.min(badIdx, Math.max(0, pa.length - 2)));
    }
  }
  return {
    startIdx,
    paSlice: pa.slice(startIdx, startIdx + 2),
    baSlice: ba.slice(startIdx, startIdx + 2),
  };
}

export class ScopeRenderer {
  constructor(canvas) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d', { alpha: false });
    this.canvas.width = CANVAS_W;
    this.canvas.height = CANVAS_H;
    this._hashFontCache = new Map();
  }

  /**
   * Largest font size (px) at which 4 hex digits fit in `maxW`, or 0 if even
   * the smallest does not. The fonts differ in width between systems, and the
   * cells are narrow, so the digits may be drawn up to 18% condensed (fillText
   * squeezes them into `maxW`) rather than smaller.
   */
  _hashFontSize(ctx, maxW) {
    const key = Math.round(maxW * 2);
    let size = this._hashFontCache.get(key);
    if (size === undefined) {
      size = 0;
      for (const px of [10.5, 10, 9.5, 9, 8.5, 8]) {
        ctx.font = `700 ${px}px ${FONT_MONO}`;
        if (ctx.measureText('8888').width * 0.82 <= maxW) {
          size = px;
          break;
        }
      }
      this._hashFontCache.set(key, size);
    }
    return size;
  }

  /**
   * Draw a hash as rows of 4 hex digits, first digits on top, centred at `cx`
   * and stacked down from `top`: up to `maxRows` rows, so 4 rows show all 16
   * digits of a version 2 hash. A missing hash is 1 row of dashes. Returns the
   * height used.
   */
  _drawHashRows(ctx, hash, cx, top, maxW, maxRows, color) {
    const px = this._hashFontSize(ctx, maxW);
    if (px === 0 || maxRows < 1 || !hash) {
      return 0;
    }
    const rowH = 11;
    ctx.font = `700 ${px}px ${FONT_MONO}`;
    ctx.fillStyle = color;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    if (!isHexHash(hash)) {
      ctx.fillText('----', cx, top + rowH / 2, maxW);
      return rowH;
    }
    const rows = Math.min(maxRows, Math.ceil(hash.length / 4));
    for (let r = 0; r < rows; r += 1) {
      ctx.fillText(hash.slice(r * 4, r * 4 + 4), cx, top + r * rowH + rowH / 2, maxW);
    }
    return rows * rowH;
  }

  /**
   * Map a timestamp (ms) into the fixed 3.2 s plot X coordinate [620..1516].
   */
  timeToX(t, nowMs) {
    const plotW = LAYOUT.scope.plotX1 - LAYOUT.scope.plotX0; // 896 px
    return LAYOUT.scope.plotX1 - ((nowMs - t) / WINDOW_MS) * plotW;
  }

  render(model, nowMs, uiState = {}) {
    const ctx = this.ctx;
    const leds = model.getLedStates(nowMs);

    ctx.save();
    ctx.fillStyle = PALETTE.bg;
    ctx.fillRect(0, 0, CANVAS_W, CANVAS_H);

    this._drawTitleBar(ctx, model, nowMs, uiState);
    this._drawTxColumn(ctx, model, nowMs, leds.tx);
    this._drawRightColumn(ctx, model, nowMs, leds.rx, leds.eb);
    this._drawCurvedTxBracket(ctx, model.mode === 'rx_only' && !model.tx.connected);
    this._drawCurvedBaBracket(ctx);
    this._drawCurvedEbBracket(ctx, model.isRealEarbudActive());
    this._drawTxScope(ctx, model, nowMs);
    this._drawRfDivider(ctx, model);
    this._drawBaScope(ctx, model, nowMs);
    this._drawLegendBar(ctx, model, uiState);

    ctx.restore();
  }

  _drawTitleBar(ctx, model, nowMs, uiState) {
    const { x, y, w, h } = LAYOUT.title;
    fillRoundRect(ctx, x, y, w, h, 14, PALETTE.cardBg, '#253856', 1.5);

    // Subtle left accent bar
    fillRoundRect(ctx, x + 12, y + 12, 7, h - 24, 3.5, PALETTE.tx.border);

    // Main title
    ctx.font = `800 28px ${FONT_SANS}`;
    ctx.fillStyle = PALETTE.textMain;
    ctx.textBaseline = 'middle';
    ctx.textAlign = 'left';
    ctx.fillText('ABISA  ·  nRF5340 DK', x + 32, y + h / 2 + 1);

    // Right status pill
    const realEb = model.isRealEarbudActive();
    const modeTag = model.mode === 'rx_only'
      ? (realEb ? 'BA+EB' : 'BA-ONLY')
      : (realEb ? '3-DK (TX+BA+EB)' : 'DK ↔ DK');
    let pillText = model.sourceLabel || 'READY';
    let pillBg = '#142642';
    let pillBorder = PALETTE.tx.border;
    let pillFg = PALETTE.tx.text;

    if (uiState.paused) {
      pillText = 'PAUSED · HOLD';
      pillBg = '#3B280B';
      pillBorder = PALETTE.amber;
      pillFg = '#FDE68A';
    } else if (model.rx.gateState === 'DEAUTH' && model.rx.gateWhy === 'credit') {
      // No alert: the version 2 coverage credit ran out (1 s of audio not verified).
      pillText = 'DEAUTH · CREDIT OUT: 1 s UNVERIFIED';
      pillBg = '#3B280B';
      pillBorder = PALETTE.amber;
      pillFg = '#FDE68A';
    } else if (model.rx.gateState === 'DEAUTH') {
      const reason = model.rx.lastAlertKind ? model.rx.lastAlertKind.toUpperCase() : 'TAMPER';
      pillText = `DEAUTH · ALERT: ${reason}`;
      pillBg = '#45121A';
      pillBorder = PALETTE.red;
      pillFg = '#FCA5A5';
    } else if (model.rx.bigSynced && model.rx.locked) {
      const srcTag = uiState.demoActive ? 'DEMO SIM' : (uiState.replayActive ? 'LOG REPLAY' : 'LIVE');
      if (!model.rx.gateEnabled) {
        pillText = `${srcTag} · ${modeTag} · GATE OFF`;
        pillBg = '#3B280B';
        pillBorder = PALETTE.amber;
        pillFg = '#FDE68A';
      } else {
        pillText = `${srcTag} · ${modeTag} · AUTH OK`;
        pillBg = '#0C352B';
        pillBorder = PALETTE.ba.border;
        pillFg = PALETTE.ba.text;
      }
    } else if (uiState.demoActive) {
      pillText = `DEMO SIM · ${modeTag} · SYNCING`;
      pillBg = '#142642';
      pillBorder = PALETTE.tx.border;
      pillFg = PALETTE.tx.text;
    } else if (model.tx.connected || model.rx.connected || model.eb.connected) {
      pillText = `LIVE · ${modeTag} · WAITING SYNC`;
      pillBg = '#1E293B';
      pillBorder = PALETTE.slate;
      pillFg = PALETTE.textMain;
    }

    ctx.font = `700 20px ${FONT_MONO}`;
    const textW = ctx.measureText(pillText).width;
    const pillW = Math.max(250, textW + 48);
    const pillH = 40;
    const pillX = x + w - pillW - 14;
    const pillY = y + (h - pillH) / 2;

    fillRoundRect(ctx, pillX, pillY, pillW, pillH, 20, pillBg, pillBorder, 2);

    ctx.beginPath();
    ctx.arc(pillX + 20, pillY + pillH / 2, 6, 0, Math.PI * 2);
    ctx.fillStyle = uiState.recording ? PALETTE.red : pillBorder;
    ctx.fill();

    ctx.fillStyle = pillFg;
    ctx.textAlign = 'left';
    ctx.fillText(pillText, pillX + 34, pillY + pillH / 2 + 1);

    if (uiState.recording) {
      const recText = `● REC ${uiState.recordTimeStr || '00:00'}`;
      ctx.font = `800 18px ${FONT_MONO}`;
      const rw = ctx.measureText(recText).width + 28;
      const rx = pillX - rw - 12;
      fillRoundRect(ctx, rx, pillY, rw, pillH, 20, '#4C0D16', PALETTE.red, 2);
      ctx.fillStyle = '#FECACA';
      ctx.textAlign = 'center';
      ctx.fillText(recText, rx + rw / 2, pillY + pillH / 2 + 1);
    }
  }

  /**
   * Draw clean no-yellow portrait nRF5340 DK board (full-height for TX,
   * compact-height for split right-column BA).
   */
  _drawDkBoard(ctx, opts) {
    const {
      x, y, w, h, theme, titleText = 'nRF5340 DK', badgeText, leds, ledLabels,
      showSideUsb = false, dimmed = false, extSource = null, compact = false,
    } = opts;

    ctx.save();
    if (dimmed) {
      ctx.globalAlpha = 0.55;
    }

    if (extSource) {
      ctx.globalAlpha = 1;
      const phW = w - 56;
      const phH = 356;
      const phX = x + (w - phW) / 2;
      const phY = y + Math.round((h - phH) / 2);
      fillRoundRect(ctx, phX, phY, phW, phH, 24, '#0E1728', PALETTE.tx.border, 2.2);
      fillRoundRect(ctx, phX + 12, phY + 20, phW - 24, phH - 44, 14, '#070D18', '#233859', 1.4);
      fillRoundRect(ctx, x + w / 2 - 26, phY + 8, 52, 5, 2.5, '#334155');
      const cx = x + w / 2;
      const cy = phY + 126;
      for (const r of [22, 38, 54]) {
        ctx.beginPath();
        ctx.arc(cx, cy, r, -Math.PI * 0.78, -Math.PI * 0.22);
        ctx.strokeStyle = PALETTE.tx.accent;
        ctx.lineWidth = 3.8;
        ctx.stroke();
      }
      ctx.beginPath();
      ctx.arc(cx, cy + 8, 8, 0, Math.PI * 2);
      ctx.fillStyle = PALETTE.tx.accent;
      ctx.fill();

      ctx.font = `800 19px ${FONT_SANS}`;
      ctx.fillStyle = PALETTE.textMain;
      ctx.textAlign = 'center';
      ctx.fillText('EXTERNAL TX', cx, phY + 190);
      ctx.font = `600 14.5px ${FONT_MONO}`;
      ctx.fillStyle = PALETTE.tx.text;
      ctx.fillText(extSource.name || 'Auracast Source', cx, phY + 224);
      ctx.fillText(`BID ${extSource.bid || '------'}`, cx, phY + 250);
      ctx.fillStyle = PALETTE.textDim;
      ctx.font = `600 13.5px ${FONT_SANS}`;
      ctx.fillText('No TX serial attached', cx, phY + 286);
      ctx.restore();
      return;
    }

    // Outer PCB shape (embedded inside the unified TX/BA card frame)
    fillRoundRect(ctx, x, y, w, h, 14, theme.pcbDark, theme.pcbSubRim, 1.8);

    // Inner silkscreen border (muted board-tinted, zero yellow/gold)
    fillRoundRect(ctx, x + 8, y + 8, w - 16, h - 16, 10, theme.pcbSub, theme.pcbSubRim, 1);

    // Muted board-tinted corner mounting holes
    const holes = [
      [x + 20, y + 20],
      [x + w - 20, y + 20],
      [x + 20, y + h - 20],
      [x + w - 20, y + h - 20],
    ];
    for (const [hx, hy] of holes) {
      ctx.beginPath();
      ctx.arc(hx, hy, compact ? 6.5 : 8, 0, Math.PI * 2);
      ctx.fillStyle = theme.pcbSub;
      ctx.fill();
      ctx.lineWidth = 1.6;
      ctx.strokeStyle = theme.pcbSubRim;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(hx, hy, compact ? 3.5 : 4.2, 0, Math.PI * 2);
      ctx.fillStyle = PALETTE.scopeBg;
      ctx.fill();
    }

    // Top USB connector shroud
    const usbW = compact ? 68 : 78;
    const usbH = compact ? 20 : 24;
    const usbX = x + (w - usbW) / 2;
    const usbY = y - 5;
    fillRoundRect(ctx, usbX, usbY, usbW, usbH, 5, '#7E8FA6', '#CBD5E1', 1.4);
    fillRoundRect(ctx, usbX + 9, usbY + 5, usbW - 18, usbH - 10, 3, '#263447');

    // Muted dark-slate recessed GPIO header sockets along left and right PCB edges
    const drawGpioRail = (rx, ry, pinCount, pitch = 14) => {
      const rw = 12;
      const pad = 5;
      const rh = pinCount * pitch + pad * 2 - (pitch - 6);
      fillRoundRect(ctx, rx, ry, rw, rh, 3, PALETTE.gpioRail, '#1C2736', 1);
      ctx.fillStyle = PALETTE.gpioSocket;
      for (let i = 0; i < pinCount; i += 1) {
        const py = ry + pad + i * pitch;
        ctx.fillRect(rx + 3, py, 6, 6);
      }
    };

    if (compact) {
      drawGpioRail(x + 12, y + 76, 6, 12);
      drawGpioRail(x + 12, y + 178, 7, 12);
      drawGpioRail(x + w - 24, y + 76, 6, 12);
      drawGpioRail(x + w - 24, y + 178, showSideUsb ? 4 : 7, 12);
      if (showSideUsb) {
        const suX = x + w - 10;
        const suY = y + 240;
        fillRoundRect(ctx, suX, suY, 15, 42, 4, '#7E8FA6', '#CBD5E1', 1.4);
        fillRoundRect(ctx, suX + 3, suY + 7, 7, 28, 2, '#263447');
      }
    } else {
      drawGpioRail(x + 13, y + 114, 9, 14);
      drawGpioRail(x + 13, y + 278, 11, 14);
      drawGpioRail(x + w - 25, y + 114, 9, 14);
      drawGpioRail(x + w - 25, y + 278, showSideUsb ? 6 : 11, 14);
      if (showSideUsb) {
        const suX = x + w - 10;
        const suY = y + 382;
        fillRoundRect(ctx, suX, suY, 16, 48, 4, '#7E8FA6', '#CBD5E1', 1.4);
        fillRoundRect(ctx, suX + 3, suY + 8, 8, 32, 2, '#263447');
      }
    }

    // Small unlabeled debugger IC at top
    const dbgW = compact ? 62 : 76;
    const dbgH = compact ? 32 : 46;
    const dbgX = x + (w - dbgW) / 2;
    const dbgY = y + (compact ? 22 : 32);
    fillRoundRect(ctx, dbgX, dbgY, dbgW, dbgH, 5, '#0E1522', '#2B3B52', 1.4);
    fillRoundRect(ctx, dbgX + 5, dbgY + 5, dbgW - 10, dbgH - 10, 3, '#0A101B', 'rgba(255,255,255,0.05)', 1);
    ctx.beginPath();
    ctx.arc(dbgX + 10, dbgY + 10, 2, 0, Math.PI * 2);
    ctx.fillStyle = '#475569';
    ctx.fill();

    // Board title + role/BID pill
    ctx.font = `800 ${compact ? 16 : 19}px ${FONT_SANS}`;
    ctx.fillStyle = PALETTE.textMain;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(titleText, x + w / 2, y + (compact ? 72 : 104));

    const bdW = w - 68;
    const bdH = compact ? 28 : 34;
    const bdX = x + (w - bdW) / 2;
    const bdY = y + (compact ? 88 : 122);
    fillRoundRect(ctx, bdX, bdY, bdW, bdH, 8, '#081326', theme.border, 1.5);
    ctx.font = `700 ${compact ? 13.5 : 14.5}px ${FONT_MONO}`;
    ctx.fillStyle = theme.text;
    ctx.textAlign = 'center';
    ctx.fillText(badgeText, bdX + bdW / 2, bdY + bdH / 2 + 1);

    // Recessed USER LEDs box (2x2 grid)
    const ledBoxW = w - 66;
    const ledBoxH = compact ? 106 : 136;
    const ledBoxX = x + (w - ledBoxW) / 2;
    const ledBoxY = y + (compact ? 124 : 172);
    this._drawLedGridBox(ctx, {
      x: ledBoxX,
      y: ledBoxY,
      w: ledBoxW,
      h: ledBoxH,
      rimColor: theme.pcbSubRim,
      leds,
      ledLabels,
      compact,
    });

    // Bottom half: Main Nordic SoC as a clean pinless BGA square (no leads, no text)
    const socSize = compact ? 70 : 134;
    const socX = x + (w - socSize) / 2;
    const socY = compact ? (ledBoxY + ledBoxH + 14) : (ledBoxY + ledBoxH + 34);
    const socGrad = ctx.createLinearGradient(socX, socY, socX + socSize, socY + socSize);
    socGrad.addColorStop(0, '#141E30');
    socGrad.addColorStop(1, '#0A101B');
    fillRoundRect(ctx, socX, socY, socSize, socSize, 8, socGrad, '#33455F', 1.8);
    fillRoundRect(
      ctx, socX + 7, socY + 7, socSize - 14, socSize - 14, 4,
      '#0C1320', 'rgba(255, 255, 255, 0.05)', 1,
    );
    ctx.beginPath();
    ctx.arc(socX + 15, socY + 15, compact ? 2.6 : 3.4, 0, Math.PI * 2);
    ctx.fillStyle = '#64748B';
    ctx.fill();

    ctx.restore();
  }

  _drawLedGridBox(ctx, { x, y, w, h, rimColor, leds, ledLabels, compact = false, ledColors = null }) {
    fillRoundRect(ctx, x, y, w, h, 10, 'rgba(7, 13, 24, 0.58)', rimColor, 1.3);

    ctx.font = `700 ${compact ? 11 : 12}px ${FONT_MONO}`;
    ctx.fillStyle = PALETTE.textMuted;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText('USER LEDs', x + w / 2, y + (compact ? 14 : 18));

    const cellGap = compact ? 6 : 8;
    const innerPad = compact ? 8 : 10;
    const topOff = compact ? 26 : 34;
    const cellW = (w - innerPad * 2 - cellGap) / 2;
    const cellH = (h - topOff - innerPad - cellGap) / 2;
    const ledKeys = ['l1', 'l2', 'l3', 'l4'];
    const colors = ledColors || [PALETTE.green, PALETTE.green, PALETTE.amber, PALETTE.red];

    for (let i = 0; i < 4; i += 1) {
      const col = i % 2;
      const row = Math.floor(i / 2);
      const lx = x + innerPad + col * (cellW + cellGap);
      const ly = y + topOff + row * (cellH + cellGap);
      const isOn = Boolean(leds && leds[ledKeys[i]]);
      const color = colors[i];

      fillRoundRect(
        ctx, lx, ly, cellW, cellH, 7,
        isOn ? 'rgba(15, 23, 42, 0.94)' : 'rgba(7, 13, 24, 0.78)',
        isOn ? color : '#22324A',
        isOn ? 2 : 1,
      );

      const dotX = lx + (compact ? 13 : 15);
      const dotY = ly + cellH / 2;
      if (isOn) {
        ctx.save();
        ctx.shadowColor = color;
        ctx.shadowBlur = 12;
        ctx.beginPath();
        ctx.arc(dotX, dotY, compact ? 5.5 : 6.5, 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.fill();
        ctx.restore();
      } else {
        ctx.beginPath();
        ctx.arc(dotX, dotY, compact ? 4.8 : 5.5, 0, Math.PI * 2);
        ctx.fillStyle = '#1E293B';
        ctx.fill();
        ctx.strokeStyle = '#334155';
        ctx.lineWidth = 1.2;
        ctx.stroke();
      }

      ctx.font = `700 ${compact ? 11.5 : 12.5}px ${FONT_MONO}`;
      ctx.fillStyle = isOn ? PALETTE.textMain : PALETTE.textDim;
      ctx.textAlign = 'left';
      ctx.textBaseline = 'middle';
      ctx.fillText(ledLabels[i], lx + (compact ? 24 : 28), ly + cellH / 2 + 1);
    }
  }

  _drawTxColumn(ctx, model, nowMs, txLeds) {
    const { x, w } = LAYOUT.leftCol;
    const baOnly = model.mode === 'rx_only' && !model.tx.connected;
    const bidStr = (model.tx.bid !== '------' ? model.tx.bid : model.rx.bid).toUpperCase();

    // ONE unified Sapphire-Blue BROADCASTER · TX box (y=86..1002, h=916)
    const boxY = 86;
    const boxH = 916;
    fillRoundRect(ctx, x, boxY, w, boxH, 16, PALETTE.cardBg, PALETTE.tx.border, 2.2);

    // Unified header band
    fillRoundRect(ctx, x + 2, boxY + 2, w - 4, 42, 14, PALETTE.tx.pcbDark);
    ctx.font = `800 17px ${FONT_SANS}`;
    ctx.fillStyle = PALETTE.tx.text;
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillText(baOnly ? 'BROADCASTER · EXT' : 'BROADCASTER · TX', x + 16, boxY + 24);

    ctx.beginPath();
    ctx.arc(x + w - 20, boxY + 23, 6, 0, Math.PI * 2);
    ctx.fillStyle = model.tx.connected ? PALETTE.green : (baOnly ? PALETTE.tx.accent : PALETTE.slate);
    ctx.fill();

    // Embedded portrait nRF5340 DK PCB inside upper portion of unified box
    this._drawDkBoard(ctx, {
      x: x + 14,
      y: boxY + 58,
      w: w - 28,
      h: 516,
      theme: PALETTE.tx,
      titleText: 'abisa TX',
      badgeText: `TX · 0x${bidStr}`,
      leds: txLeds,
      ledLabels: ['L1 STRM', 'L2 PA', 'L3 OFF', 'L4 FLT'],
      dimmed: baOnly,
      extSource: baOnly ? { name: model.rx.name, bid: `0x${bidStr}` } : null,
      compact: false,
    });

    // Subtle internal horizontal divider (no second floating rectangle)
    const divY = boxY + 590;
    ctx.strokeStyle = PALETTE.tx.pcbSubRim;
    ctx.lineWidth = 1.2;
    ctx.beginPath();
    ctx.moveTo(x + 16, divY);
    ctx.lineTo(x + w - 16, divY);
    ctx.stroke();

    // Integrated lower telemetry rows inside the same unified TX box
    const rowsY = divY + 34;
    const rowGap = 58;
    const activeFault = model.tx.activeFreeze
      ? 'FREEZE (NOWR)'
      : (model.tx.activeFault && (nowMs - model.tx.activeFault.lastT < 1100 || model.tx.activeFault.armedOnly)
        ? model.tx.activeFault.kind.toUpperCase()
        : 'None');
    const faultCol = activeFault === 'None'
      ? PALETTE.green
      : (activeFault.includes('REPLAY') ? PALETTE.orange : (activeFault.includes('FREEZE') ? PALETTE.amber : PALETTE.red));

    const paMs = baOnly ? model.rx.paIntervalMs : model.tx.paIntervalMs;
    const items = [
      { k: 'PA CADENCE', v: `PA ${paMs}ms · N=${model.tx.numHashes}`, c: PALETTE.textMain },
      { k: 'FAULT', v: baOnly ? 'External source' : activeFault, c: baOnly ? PALETTE.textMuted : faultCol },
      { k: 'AUDIO', v: 'LC3 16 kHz mono', c: PALETTE.ba.text },
      { k: 'SIGNAL', v: baOnly ? (model.rx.name || 'Auracast') : `${model.tx.signal} · ${model.tx.hashOn ? 'HASH ON' : 'HASH OFF'}`, c: PALETTE.textMuted },
      { k: 'LAST TX #', v: model.tx.lastCounter !== null ? `#${model.tx.lastCounter}` : '—', c: PALETTE.tx.text },
    ];

    for (let i = 0; i < items.length; i += 1) {
      const ry = rowsY + i * rowGap;
      ctx.font = `700 13px ${FONT_MONO}`;
      ctx.fillStyle = PALETTE.textDim;
      ctx.textAlign = 'left';
      ctx.fillText(items[i].k, x + 18, ry);

      ctx.font = `700 18px ${FONT_MONO}`;
      ctx.fillStyle = items[i].c;
      ctx.fillText(items[i].v, x + 18, ry + 22);
    }
  }

  /**
   * Right Column Split Layout (with unified single-box BA + unified Earbud):
   *  - Top Half (y=86..584): ONE unified Emerald-Teal BROADCAST ASSISTANT · BA box
   *  - Middle (y=598..666): BAP / BASS CONTROL pill (BIS_Sync = 1 PLAY / 0 MUTE)
   *  - Bottom Half (y=684..1002): ONE unified Cyan Earbud box (Real 3rd DK or Emulated from BA)
   */
  _drawRightColumn(ctx, model, nowMs, baLeds, ebLeds) {
    const { x, w } = LAYOUT.rightCol;
    const bidStr = model.rx.bid.toUpperCase();
    const isDeauth = model.rx.gateState === 'DEAUTH';
    // Deauthenticated because the version 2 coverage credit ran out (no tampering
    // seen): amber instead of the red of a tamper or alert deauthentication.
    const creditDeauth = isDeauth && model.rx.gateWhy === 'credit';
    const deauthCol = creditDeauth ? PALETTE.amber : PALETTE.red;
    const realEb = model.isRealEarbudActive();

    // --- Top Half: ONE unified Emerald-Teal BROADCAST ASSISTANT · BA box (y=86..584, h=498) ---
    const baY = 86;
    const baH = 498;
    fillRoundRect(ctx, x, baY, w, baH, 16, PALETTE.cardBg, isDeauth ? deauthCol : PALETTE.ba.border, 2.2);

    // Unified BA header band
    fillRoundRect(ctx, x + 2, baY + 2, w - 4, 38, 14, isDeauth ? (creditDeauth ? '#3B280B' : '#45121A') : PALETTE.ba.pcbDark);
    ctx.font = `800 15.5px ${FONT_SANS}`;
    ctx.fillStyle = isDeauth ? (creditDeauth ? '#FDE68A' : '#FCA5A5') : PALETTE.ba.text;
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillText('BROADCAST ASSISTANT · BA', x + 14, baY + 22);

    ctx.beginPath();
    ctx.arc(x + w - 18, baY + 21, 5.5, 0, Math.PI * 2);
    ctx.fillStyle = model.rx.connected ? (isDeauth ? deauthCol : PALETTE.green) : PALETTE.slate;
    ctx.fill();

    // Embedded compact BA nRF5340 DK PCB inside upper area (y=138..470, h=332)
    this._drawDkBoard(ctx, {
      x: x + 14,
      y: baY + 52,
      w: w - 28,
      h: 332,
      theme: PALETTE.ba,
      titleText: 'abisa BA',
      badgeText: model.rx.bigSynced ? `BA · 0x${bidStr}` : 'BA · SCANNING',
      leds: baLeds,
      ledLabels: ['L1 SYNC', 'L2 OK', 'L3 GAP', 'L4 ALR'],
      showSideUsb: true,
      compact: true,
    });

    // Subtle internal divider inside the same BA box
    const baDivY = baY + 396;
    ctx.strokeStyle = isDeauth ? (creditDeauth ? '#6B4A12' : '#6E222D') : PALETTE.ba.pcbSubRim;
    ctx.lineWidth = 1.2;
    ctx.beginPath();
    ctx.moveTo(x + 16, baDivY);
    ctx.lineTo(x + w - 16, baDivY);
    ctx.stroke();

    // Integrated compact verifier & gate footer inside the unified BA box. A
    // version 2 stream adds a coverage credit row, so its 4 rows sit closer.
    const showCredit = model.hasCredit();
    const rowY = showCredit
      ? [baDivY + 20, baDivY + 42, baDivY + 64, baDivY + 86]
      : [baDivY + 24, baDivY + 52, null, baDivY + 78];
    const gateOff = !model.rx.gateEnabled;
    const gateStr = gateOff
      ? 'OFF'
      : (isDeauth ? (creditDeauth ? 'DEAUTH (CREDIT)' : 'DEAUTH (MUTED)') : (model.rx.locked ? 'AUTH OK' : 'WAITING LOCK'));
    const gateCol = gateOff ? PALETTE.amber : (isDeauth ? deauthCol : (model.rx.locked ? PALETTE.green : PALETTE.amber));

    ctx.font = `700 15.5px ${FONT_MONO}`;
    ctx.fillStyle = PALETTE.textMain;
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillText(`ok=${model.rx.okTotal}   tam=${model.rx.tamTotal}`, x + 16, rowY[0]);

    ctx.fillStyle = PALETTE.textDim;
    ctx.fillText('Gate:', x + 16, rowY[1]);
    ctx.fillStyle = gateCol;
    ctx.fillText(gateStr, x + 72, rowY[1]);

    if (showCredit) {
      // Coverage credit: 10 segments, 1 per 100ms of audio that may still play unverified.
      const credit = model.rx.credit;
      ctx.fillStyle = PALETTE.textDim;
      ctx.fillText('Credit', x + 16, rowY[2]);
      this._drawCreditGauge(ctx, x + 84, rowY[2] - 7, 11, 14, 3, credit);
      ctx.fillStyle = credit === 0 ? PALETTE.red : creditColor(credit);
      ctx.fillText(`${credit}/${CREDIT_MAX}`, x + 228, rowY[2]);
    }

    const lastBaStr = model.rx.lastPayC !== null ? `#${model.rx.lastPayC} (${model.rx.lastPayRes || '----'})` : '—';
    ctx.font = `600 13.5px ${FONT_MONO}`;
    ctx.fillStyle = PALETTE.textMuted;
    ctx.fillText(`LAST BA ${lastBaStr}`, x + 16, rowY[3]);

    // --- Middle Connector: BAP / BASS CONTROL pill (y=592..676) ---
    const bisPlay = realEb && model.eb.seenTelemetry
      ? (model.eb.bisSynced || model.eb.playing || model.eb.bisReq > 0)
      : (!isDeauth && model.rx.earbudState !== 'pa_only');

    const cx = x + w / 2;
    const ctrlCol = bisPlay ? PALETTE.green : PALETTE.red;
    ctx.strokeStyle = ctrlCol;
    ctx.lineWidth = 2.5;
    ctx.beginPath();
    ctx.moveTo(cx, baY + baH);
    ctx.lineTo(cx, 600);
    ctx.moveTo(cx, 666);
    ctx.lineTo(cx, 678);
    ctx.stroke();

    // Downward arrowhead into Earbud card
    ctx.fillStyle = ctrlCol;
    ctx.beginPath();
    ctx.moveTo(cx - 7, 674);
    ctx.lineTo(cx + 7, 674);
    ctx.lineTo(cx, 684);
    ctx.closePath();
    ctx.fill();

    fillRoundRect(
      ctx,
      x + 8,
      600,
      w - 16,
      66,
      12,
      bisPlay ? '#0B2F26' : '#45121A',
      ctrlCol,
      2,
    );
    ctx.font = `700 12px ${FONT_MONO}`;
    ctx.fillStyle = bisPlay ? PALETTE.ba.text : '#FCA5A5';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText('BAP / BASS CONTROL', cx, 619);

    ctx.font = `800 17px ${FONT_MONO}`;
    ctx.fillStyle = bisPlay ? '#86EFAC' : '#FECACA';
    ctx.fillText(bisPlay ? 'BIS_Sync = 1 · PLAY' : 'BIS_Sync = 0 · MUTE', cx, 646);

    // --- Bottom Half: Cyan Earbud Panel (y=684..1002, h=318) ---
    const ebY = 684;
    const ebH = 318;
    const ebBorder = bisPlay ? PALETTE.eb.border : PALETTE.red;
    fillRoundRect(ctx, x, ebY, w, ebH, 16, PALETTE.cardBg, ebBorder, 2.2);

    // Header band
    fillRoundRect(ctx, x + 2, ebY + 2, w - 4, 42, 14, bisPlay ? PALETTE.eb.pcbDark : '#45121A');
    ctx.font = `800 17px ${FONT_SANS}`;
    ctx.fillStyle = bisPlay ? PALETTE.eb.text : '#FCA5A5';
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillText(realEb ? 'EARBUD · EB DK' : 'EARBUD', x + 14, ebY + 24);

    // Right badge in header
    const hdrBadge = realEb ? 'BASS Sink DK' : 'Emulated (from BA)';
    ctx.font = `700 11.5px ${FONT_MONO}`;
    const hbw = ctx.measureText(hdrBadge).width + 16;
    fillRoundRect(
      ctx,
      x + w - hbw - 10,
      ebY + 11,
      hbw,
      24,
      12,
      realEb ? '#0A2535' : '#16253A',
      realEb ? PALETTE.eb.accent : '#475569',
      1.3,
    );
    ctx.fillStyle = realEb ? PALETTE.eb.text : '#CBD5E1';
    ctx.textAlign = 'center';
    ctx.fillText(hdrBadge, x + w - hbw / 2 - 10, ebY + 24);

    if (realEb) {
      // Real 3rd-DK Earbud Emulator state + live hardware LEDs
      const ebStateText = model.eb.playing
        ? 'PLAYING'
        : (model.eb.paSynced ? 'MUTED · GATED' : (model.eb.paState === 'acquiring' ? 'ACQUIRING PA' : 'IDLE'));
      const ebStateBg = model.eb.playing
        ? '#0A3548'
        : (model.eb.paSynced ? '#45121A' : '#1E293B');
      const ebStateStroke = model.eb.playing
        ? PALETTE.eb.accent
        : (model.eb.paSynced ? PALETTE.red : PALETTE.amber);
      const ebStateFg = model.eb.playing
        ? '#BAE6FD'
        : (model.eb.paSynced ? '#FECACA' : '#FDE68A');

      fillRoundRect(ctx, x + 16, ebY + 54, w - 32, 34, 8, ebStateBg, ebStateStroke, 1.8);
      ctx.font = `800 16px ${FONT_MONO}`;
      ctx.fillStyle = ebStateFg;
      ctx.textAlign = 'center';
      ctx.fillText(ebStateText, cx, ebY + 72);

      // PA_Sync / BIS_Sync pills
      ctx.font = `700 13.5px ${FONT_MONO}`;
      ctx.textAlign = 'left';
      ctx.fillStyle = PALETTE.textDim;
      ctx.fillText('PA_Sync:', x + 18, ebY + 106);
      ctx.fillStyle = model.eb.paSynced ? PALETTE.green : PALETTE.amber;
      ctx.fillText(model.eb.paSynced ? 'YES' : 'NO', x + 90, ebY + 106);

      ctx.fillStyle = PALETTE.textDim;
      ctx.fillText('BIS_Sync:', x + 150, ebY + 106);
      ctx.fillStyle = model.eb.bisSynced ? PALETTE.eb.accent : PALETTE.red;
      ctx.fillText(model.eb.bisSynced ? '1' : '0', x + 230, ebY + 106);

      // Live 4-LED grid matching apps/earbud/README.md
      this._drawLedGridBox(ctx, {
        x: x + 16,
        y: ebY + 122,
        w: w - 32,
        h: 122,
        rimColor: PALETTE.eb.pcbSubRim,
        leds: ebLeds,
        ledLabels: ['L1 LINK', 'L2 PLAY', 'L3 PA', 'L4 GATE'],
        compact: true,
        ledColors: [PALETTE.green, PALETTE.eb.accent, PALETTE.green, PALETTE.red],
      });

      // Bottom audio & device strip
      const ebAudioText = model.eb.audioUsbActive
        ? 'USB: abisa earbud audio'
        : (model.audio.source === 'demo'
          ? 'Audio: Demo Stereo (EB)'
          : (model.audio.source === 'usb' ? 'Audio: BA Left + EB Gate' : 'Audio: EB Serial State'));
      ctx.font = `700 13px ${FONT_MONO}`;
      ctx.fillStyle = model.eb.audioUsbActive ? PALETTE.eb.text : PALETTE.textMuted;
      ctx.textAlign = 'left';
      ctx.fillText(ebAudioText, x + 18, ebY + 266);

      const ebBid = (model.eb.bid !== '------' ? model.eb.bid : model.rx.bid).toUpperCase();
      ctx.font = `600 12.5px ${FONT_MONO}`;
      ctx.fillStyle = PALETTE.textDim;
      ctx.fillText(`${model.eb.name || 'abisa earbud'} · 0x${ebBid}`, x + 18, ebY + 292);
    } else {
      // Default 2-DK BA-Emulated Earbud mode
      const emuPlaying = !isDeauth && model.rx.earbudState !== 'pa_only' && (model.rx.bigSynced || model.audio.source === 'demo');

      // Minimalist cyan earbud icon + acoustic arcs (or muted cross)
      const iconCy = ebY + 108;
      fillRoundRect(ctx, cx - 34, iconCy - 24, 34, 46, 16, '#0E293B', emuPlaying ? PALETTE.eb.accent : PALETTE.red, 2.2);
      fillRoundRect(ctx, cx - 22, iconCy + 16, 12, 26, 6, '#0E293B', emuPlaying ? PALETTE.eb.accent : PALETTE.red, 2);
      ctx.beginPath();
      ctx.arc(cx - 17, iconCy - 4, 7, 0, Math.PI * 2);
      ctx.fillStyle = emuPlaying ? PALETTE.eb.accent : PALETTE.red;
      ctx.fill();

      if (emuPlaying) {
        for (const r of [16, 28, 40]) {
          ctx.beginPath();
          ctx.arc(cx + 8, iconCy - 2, r, -Math.PI * 0.34, Math.PI * 0.34);
          ctx.strokeStyle = PALETTE.eb.accent;
          ctx.lineWidth = 3;
          ctx.stroke();
        }
      } else {
        ctx.strokeStyle = PALETTE.red;
        ctx.lineWidth = 3.5;
        ctx.beginPath();
        ctx.moveTo(cx + 14, iconCy - 16);
        ctx.lineTo(cx + 42, iconCy + 12);
        ctx.moveTo(cx + 42, iconCy - 16);
        ctx.lineTo(cx + 14, iconCy + 12);
        ctx.stroke();
      }

      // Live PLAYING / MUTED pill
      const stTxt = emuPlaying ? 'PLAYING' : (model.rx.bigSynced ? 'MUTED · GATED' : 'STANDBY');
      fillRoundRect(
        ctx,
        x + 24,
        ebY + 168,
        w - 48,
        36,
        9,
        emuPlaying ? '#0A3548' : '#45121A',
        emuPlaying ? PALETTE.eb.accent : PALETTE.red,
        1.8,
      );
      ctx.font = `800 17px ${FONT_MONO}`;
      ctx.fillStyle = emuPlaying ? '#BAE6FD' : '#FECACA';
      ctx.textAlign = 'center';
      ctx.fillText(stTxt, cx, ebY + 187);

      // Emulated PA_Sync / BIS_Sync readout
      ctx.font = `700 13.5px ${FONT_MONO}`;
      ctx.fillStyle = PALETTE.textMuted;
      ctx.fillText(
        `PA_Sync: ${model.rx.paSynced ? 'YES' : 'NO'}   ·   BIS_Sync: ${emuPlaying ? '1' : '0'}`,
        cx,
        ebY + 226,
      );

      // Audio source & optional 3rd-DK hint
      const srcStr = model.audio.source === 'usb'
        ? (model.audio.monoWarning ? 'Audio: USB (MONO WARN)' : 'Audio: BA USB Left')
        : (model.audio.source === 'demo' ? 'Audio: Demo Stereo' : (model.audio.source === 'meter' ? 'Audio: BA Serial Meter' : 'Audio: Not attached'));
      ctx.font = `700 13.5px ${FONT_MONO}`;
      ctx.fillStyle = model.audio.monoWarning ? PALETTE.amber : PALETTE.eb.text;
      ctx.fillText(srcStr, cx, ebY + 258);

      ctx.font = `600 12px ${FONT_SANS}`;
      ctx.fillStyle = PALETTE.textDim;
      ctx.fillText('Optional: plug 3rd Earbud DK for live EB', cx, ebY + 290);
    }
  }

  /**
   * Solid filled curved sapphire-blue TX bracket (x=325..388, y=86..356)
   * tying the TX board directly to the Top TX Scope.
   */
  _drawCurvedTxBracket(ctx, dimmed) {
    const { x0, x1, y0, y1 } = LAYOUT.txBracket;
    const midY = (y0 + y1) / 2;
    const neckH = 66;

    ctx.save();
    if (dimmed) ctx.globalAlpha = 0.45;
    ctx.beginPath();
    ctx.moveTo(x0, midY - neckH / 2);
    ctx.bezierCurveTo(x0 + 28, midY - neckH / 2, x1 - 26, y0 + 8, x1, y0 + 12);
    ctx.lineTo(x1, y1 - 12);
    ctx.bezierCurveTo(x1 - 26, y1 - 8, x0 + 28, midY + neckH / 2, x0, midY + neckH / 2);
    ctx.closePath();

    const grad = ctx.createLinearGradient(x0, midY, x1, midY);
    grad.addColorStop(0, PALETTE.tx.bracketFill);
    grad.addColorStop(1, 'rgba(59, 130, 246, 0.35)');
    ctx.fillStyle = grad;
    ctx.fill();
    ctx.strokeStyle = PALETTE.tx.border;
    ctx.lineWidth = 2;
    ctx.stroke();

    ctx.font = `800 18px ${FONT_MONO}`;
    ctx.fillStyle = PALETTE.textMain;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText('TX', (x0 + x1) / 2 - 4, midY);
    ctx.restore();
  }

  /**
   * Solid filled curved emerald-teal BA bracket (x=1532..1595, y=410..858)
   * tying the Broadcast Assistant board/card to Lanes A1-A3.
   */
  _drawCurvedBaBracket(ctx) {
    const { x0, x1, y0, y1, neckY } = LAYOUT.baBracket;
    const neckH = 74;

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(x1, neckY - neckH / 2);
    ctx.bezierCurveTo(x1 - 28, neckY - neckH / 2, x0 + 26, y0 + 10, x0, y0 + 14);
    ctx.lineTo(x0, y1 - 10);
    ctx.bezierCurveTo(x0 + 28, y1 - 10, x1 - 28, neckY + neckH / 2, x1, neckY + neckH / 2);
    ctx.closePath();

    const grad = ctx.createLinearGradient(x0, neckY, x1, neckY);
    grad.addColorStop(0, 'rgba(16, 185, 129, 0.35)');
    grad.addColorStop(1, PALETTE.ba.bracketFill);
    ctx.fillStyle = grad;
    ctx.fill();
    ctx.strokeStyle = PALETTE.ba.border;
    ctx.lineWidth = 2;
    ctx.stroke();

    ctx.font = `800 17px ${FONT_MONO}`;
    ctx.fillStyle = PALETTE.textMain;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText('BA', (x0 + x1) / 2 + 4, neckY);
    ctx.restore();
  }

  /**
   * Solid filled curved cyan EB bracket (x=1532..1595, y=862..1002)
   * tying the Earbud panel directly to Lane A4 (Earbud Audio).
   */
  _drawCurvedEbBracket(ctx, isRealEb) {
    const { x0, x1, y0, y1, neckY } = LAYOUT.ebBracket;
    const neckH = 56;

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(x1, neckY - neckH / 2);
    ctx.bezierCurveTo(x1 - 24, neckY - neckH / 2, x0 + 24, y0 + 6, x0, y0 + 8);
    ctx.lineTo(x0, y1 - 10);
    ctx.bezierCurveTo(x0 + 24, y1 - 8, x1 - 24, neckY + neckH / 2, x1, neckY + neckH / 2);
    ctx.closePath();

    const grad = ctx.createLinearGradient(x0, neckY, x1, neckY);
    grad.addColorStop(0, 'rgba(56, 189, 248, 0.32)');
    grad.addColorStop(1, PALETTE.eb.bracketFill);
    ctx.fillStyle = grad;
    ctx.fill();
    ctx.strokeStyle = PALETTE.eb.border;
    ctx.lineWidth = 2;
    ctx.stroke();

    ctx.font = `800 17px ${FONT_MONO}`;
    ctx.fillStyle = PALETTE.textMain;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText('EB', (x0 + x1) / 2 + 4, neckY);
    ctx.restore();
  }

  /**
   * Draw the fixed rock-steady oscilloscope graticule (-3s, -2s, -1s, NOW; minor every 200ms).
   */
  _drawGraticule(ctx, plotY0, plotY1, axisY, accentColor) {
    const { plotX0, plotX1 } = LAYOUT.scope;
    const plotW = plotX1 - plotX0; // 896 px (0.28 px/ms -> 200ms = 56 px)

    ctx.fillStyle = PALETTE.scopeBg;
    ctx.fillRect(plotX0, plotY0, plotW, plotY1 - plotY0);

    ctx.lineWidth = 1;
    for (let msAgo = 200; msAgo < WINDOW_MS; msAgo += 200) {
      const gx = plotX1 - (msAgo / WINDOW_MS) * plotW;
      const isMajor = msAgo % 1000 === 0;
      ctx.strokeStyle = isMajor ? PALETTE.gridMaj : PALETTE.gridMin;
      ctx.lineWidth = isMajor ? 1.5 : 1;
      ctx.beginPath();
      ctx.moveTo(gx, plotY0);
      ctx.lineTo(gx, plotY1);
      ctx.stroke();
    }

    // NOW right-edge cursor line
    ctx.strokeStyle = accentColor;
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(plotX1 - 1, plotY0);
    ctx.lineTo(plotX1 - 1, plotY1);
    ctx.stroke();

    // Axis labels
    ctx.font = `700 13px ${FONT_MONO}`;
    ctx.textBaseline = 'middle';
    for (const sec of [3, 2, 1]) {
      const gx = plotX1 - ((sec * 1000) / WINDOW_MS) * plotW;
      ctx.fillStyle = PALETTE.textDim;
      ctx.textAlign = 'center';
      ctx.fillText(`-${sec}s`, gx, axisY);
    }
    ctx.fillStyle = accentColor;
    ctx.textAlign = 'right';
    ctx.fillText('NOW', plotX1 - 4, axisY);
  }

  _drawLaneLabel(ctx, y0, y1, title, subtitle, accentColor, bgTint = '#0D1729', versionTag = null) {
    const { x0, plotX0 } = LAYOUT.scope;
    const midY = (y0 + y1) / 2;

    ctx.fillStyle = bgTint;
    ctx.fillRect(x0 + 2, y0, plotX0 - x0 - 2, y1 - y0);

    fillRoundRect(ctx, x0 + 12, y0 + 10, 5, y1 - y0 - 20, 2.5, accentColor);

    ctx.font = `800 17.5px ${FONT_MONO}`;
    ctx.fillStyle = PALETTE.textMain;
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillText(title, x0 + 26, midY - 11);

    ctx.font = `600 14px ${FONT_SANS}`;
    ctx.fillStyle = PALETTE.textMuted;
    ctx.fillText(subtitle, x0 + 26, midY + 13);

    if (versionTag) {
      // Payload version of the stream under the subtitle ("v2 · SHA-256 · 2×100ms"):
      // lit in the lane's colour for version 2, muted for version 1.
      const isV2 = versionTag.version === 2;
      ctx.font = `700 12px ${FONT_MONO}`;
      const maxTextW = plotX0 - x0 - 26 - 10 - 16;
      const tw = Math.min(maxTextW, ctx.measureText(versionTag.text).width);
      const py = midY + 28;
      fillRoundRect(
        ctx, x0 + 26, py, tw + 16, 20, 6,
        isV2 ? 'rgba(7, 13, 24, 0.92)' : 'rgba(7, 13, 24, 0.55)',
        isV2 ? accentColor : '#3B4B63',
        isV2 ? 1.6 : 1.2,
      );
      ctx.fillStyle = isV2 ? PALETTE.textMain : PALETTE.textMuted;
      ctx.fillText(versionTag.text, x0 + 34, py + 10.5, tw);
    }

    ctx.strokeStyle = '#1E3150';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(plotX0, y0);
    ctx.lineTo(plotX0, y1);
    ctx.stroke();
  }

  /**
   * Coverage credit gauge: CREDIT_MAX segments from (x, y), the first `credit` lit.
   */
  _drawCreditGauge(ctx, x, y, segW, segH, gap, credit) {
    const lit = creditColor(credit);
    for (let i = 0; i < CREDIT_MAX; i += 1) {
      const sx = x + i * (segW + gap);
      if (i < credit) {
        fillRoundRect(ctx, sx, y, segW, segH, 2, lit);
      } else {
        fillRoundRect(
          ctx, sx, y, segW, segH, 2, 'rgba(15, 23, 42, 0.9)',
          credit === 0 ? 'rgba(239, 68, 68, 0.8)' : '#33455F', 1,
        );
      }
    }
  }

  /**
   * Mark where a stream switched payload version: a dashed line down the lane
   * with a small "v1" / "v2" flag at its foot.
   */
  _drawVersionMark(ctx, x, yTop, yFlag, version, color) {
    ctx.save();
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.5;
    ctx.setLineDash([4, 3]);
    ctx.beginPath();
    ctx.moveTo(x, yTop);
    ctx.lineTo(x, yFlag);
    ctx.stroke();
    ctx.setLineDash([]);
    const label = `v${version}`;
    ctx.font = `800 11px ${FONT_MONO}`;
    const lw = ctx.measureText(label).width + 10;
    fillRoundRect(ctx, x, yFlag, lw, 14, 3, '#0B1324', color, 1.3);
    ctx.fillStyle = PALETTE.textMain;
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillText(label, x + 5, yFlag + 7.5);
    ctx.restore();
  }

  /**
   * Version 2 payload on lane T2: 2 windows of 100ms per BIS (1 row per BIS),
   * each cell showing its signed hash as rows of 4 hex digits, all 16 digits
   * when the cell is tall enough.
   */
  _drawPaHashCells(ctx, blk, bx0, top, bw, h, textCol, isFault) {
    const { rows, cols } = cellGrid(blk.hashes.length, blk.numBis, blk.n);
    const pad = 2.5;
    const cellW = (bw - pad * 2) / cols;
    const cellH = (h - pad * 2) / rows;
    const rowH = 11;
    const maxRows = Math.floor((cellH - 5) / rowH);
    for (let r = 0; r < rows; r += 1) {
      for (let c = 0; c < cols; c += 1) {
        const hash = blk.hashes[r * cols + c];
        const cx0 = bx0 + pad + c * cellW;
        const cy0 = top + pad + r * cellH;
        fillRoundRect(
          ctx, cx0 + 0.75, cy0 + 0.75, cellW - 1.5, cellH - 1.5, 3,
          isFault ? 'rgba(40, 8, 12, 0.6)' : 'rgba(7, 16, 40, 0.62)',
        );
        if (cellW >= 18 && maxRows >= 1 && hash) {
          const shown = isHexHash(hash) ? Math.min(maxRows, Math.ceil(hash.length / 4)) : 1;
          this._drawHashRows(
            ctx, hash, cx0 + cellW / 2, cy0 + (cellH - shown * rowH) / 2, cellW - 4, maxRows, textCol,
          );
        }
      }
    }
  }

  /**
   * Version 2 payload on lane A1: 2 windows of 100ms per BIS (1 row per BIS).
   * Each cell is coloured by its result and shows, top to bottom, the result
   * letter, the signed PA hash, "=" or "≠", and the BA hash of the received
   * audio (the first 8 digits of each as 2 rows of 4; fewer when rows are short).
   */
  _drawVerifyCellsV2(ctx, blk, bx0, top, bw, h) {
    const res = blk.res || 'OO';
    const { rows, cols } = cellGrid(res.length, blk.numBis, blk.n);
    const cellW = bw / cols;
    const cellH = (h - 4) / rows;
    const gapY = rows > 1 ? 1.5 : 0;
    // Signed hashes as the assistant logged them, else from the paired TX payload.
    const signed = blk.paHashes.length > 0 ? blk.paHashes : (blk.txBlock ? blk.txBlock.hashes : []);
    const letterH = 16;
    const rowH = 11;
    const signH = 9;

    for (let r = 0; r < rows; r += 1) {
      for (let c = 0; c < cols; c += 1) {
        const i = r * cols + c;
        const ch = res[i];
        const sx = bx0 + c * cellW + 1;
        const sw = Math.max(3, cellW - 2);
        const sy = top + 2 + r * cellH + gapY / 2;
        const sh = cellH - gapY;
        fillRoundRect(ctx, sx, sy, sw, sh, 4, sliceColor(ch));
        if (sw < 11 || sh < 12) {
          continue;
        }

        const pa = signed[i];
        const ba = blk.rxHashes[i];
        const showPa = isHexHash(pa) && sw >= 18 && this._hashFontSize(ctx, sw - 3) > 0;
        const showBa = showPa && ba !== undefined;
        // Rows of 4 digits per hash that fit under the letter: 2, 1 or none.
        let hashRows = 0;
        let withBa = showBa;
        if (showPa) {
          if (showBa && letterH + 2 * rowH + signH + 2 * rowH <= sh - 6) hashRows = 2;
          else if (showBa && letterH + rowH + signH + rowH <= sh - 6) hashRows = 1;
          else if (letterH + 2 * rowH <= sh - 6 && !showBa) hashRows = 2;
          else if (letterH + rowH <= sh - 6) {
            hashRows = 1;
            withBa = false;
          }
        }
        const total = letterH + hashRows * rowH + (hashRows > 0 && withBa ? signH + hashRows * rowH : 0);
        let y = hashRows > 0 ? sy + (sh - total) / 2 : sy + sh / 2 - letterH / 2;

        ctx.font = `800 14px ${FONT_MONO}`;
        ctx.fillStyle = '#07101B';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(ch, sx + sw / 2, y + letterH / 2 + 1);
        y += letterH;
        if (hashRows === 0) {
          continue;
        }
        this._drawHashRows(ctx, pa, sx + sw / 2, y, sw - 3, hashRows, '#07101B');
        y += hashRows * rowH;
        if (withBa) {
          const cmp = compareHashes(pa, ba);
          if (cmp === 'match' || cmp === 'differ') {
            ctx.font = `800 10px ${FONT_MONO}`;
            ctx.fillStyle = '#07101B';
            ctx.fillText(cmp === 'match' ? '=' : '≠', sx + sw / 2, y + signH / 2);
          }
          y += signH;
          this._drawHashRows(ctx, isMissingHash(ba) ? '----' : ba, sx + sw / 2, y, sw - 3, hashRows, '#07101B');
        }
      }
    }
  }

  _drawTxScope(ctx, model, nowMs) {
    const { x0, x1, plotX0, plotX1 } = LAYOUT.scope;
    const { y0, y1 } = LAYOUT.txScope;
    const w = x1 - x0;
    const h = y1 - y0;
    const headerH = 30;
    const lane1Y0 = y0 + headerH;
    const lane1Y1 = lane1Y0 + 104;
    const lane2Y0 = lane1Y1 + 2;
    const lane2Y1 = y1 - 6;

    fillRoundRect(ctx, x0, y0, w, h, 14, PALETTE.scopeBg, PALETTE.tx.border, 2.2);

    // Header strip (cleanly inside 232 px tray, clear of -3s tick)
    fillRoundRect(ctx, x0 + 2, y0 + 2, w - 4, headerH - 2, 12, '#0E2040');
    ctx.font = `800 15px ${FONT_MONO}`;
    ctx.fillStyle = PALETTE.tx.text;
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillText('TX SCOPE · BROADCASTER', x0 + 14, y0 + headerH / 2 + 1);

    this._drawGraticule(ctx, lane1Y0, lane2Y1, y0 + headerH / 2 + 1, PALETTE.tx.accent);

    this._drawLaneLabel(ctx, lane1Y0, lane1Y1, 'T1 · AUDIO', 'LC3 + Faults', PALETTE.green);
    this._drawLaneLabel(
      ctx, lane2Y0, lane2Y1, 'T2 · PA', 'Signed Hashes', PALETTE.tx.accent, undefined,
      model.getVersionTag('tx'),
    );

    ctx.strokeStyle = '#1D3254';
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(x0 + 2, lane1Y1 + 1);
    ctx.lineTo(x1 - 2, lane1Y1 + 1);
    ctx.stroke();

    ctx.save();
    ctx.beginPath();
    ctx.rect(plotX0, lane1Y0, plotX1 - plotX0, lane2Y1 - lane1Y0);
    ctx.clip();

    // --- T1 · AUDIO lane ---
    const bandY = lane1Y0 + 22;
    const bandH = 60;
    const txActive = model.tx.streaming || model.tx.paBlocks.length > 0;
    if (txActive) {
      const startX = model.tx.rxAudioSpanStart !== null
        ? Math.max(plotX0, this.timeToX(model.tx.rxAudioSpanStart, nowMs))
        : plotX0;
      const bw = plotX1 - startX;
      if (bw > 2) {
        fillRoundRect(ctx, startX, bandY, bw, bandH, 8, 'rgba(34, 197, 94, 0.22)', PALETTE.green, 2);

        ctx.beginPath();
        ctx.strokeStyle = 'rgba(74, 222, 128, 0.45)';
        ctx.lineWidth = 2;
        const midY = bandY + bandH / 2;
        for (let px = startX + 4; px < plotX1 - 4; px += 6) {
          const tSample = nowMs - ((plotX1 - px) / (plotX1 - plotX0)) * WINDOW_MS;
          const amp = 11 + 8 * Math.sin(tSample * 0.017) * Math.cos(tSample * 0.0053);
          const yVal = midY + Math.sin(tSample * 0.095) * amp;
          if (px === startX + 4) ctx.moveTo(px, yVal);
          else ctx.lineTo(px, yVal);
        }
        ctx.stroke();

        ctx.font = `800 16px ${FONT_MONO}`;
        ctx.fillStyle = '#BBF7D0';
        ctx.textAlign = 'left';
        ctx.textBaseline = 'middle';
        const sduMs = model.getSduIntervalMs ? model.getSduIntervalMs() : 10;
        ctx.fillText(`LC3 16 kHz mono  (${sduMs}ms frames)`, Math.max(plotX0 + 14, startX + 14), bandY + bandH / 2);
      }
    } else {
      ctx.font = `600 16px ${FONT_MONO}`;
      ctx.fillStyle = PALETTE.textDim;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      const msg = model.mode === 'rx_only'
        ? 'ASSISTANT-ONLY MODE · EXTERNAL BROADCASTER (NO TX SERIAL)'
        : 'Waiting for TX telemetry (connect TX VCOM0 or start Demo Sim)';
      ctx.fillText(msg, (plotX0 + plotX1) / 2, bandY + bandH / 2);
    }

    // Bold TX fault overlay spans on T1
    for (const sp of model.tx.faultSpans) {
      const endT = sp.active ? nowMs : sp.endT;
      if (endT < nowMs - WINDOW_MS || sp.startT > nowMs) continue;
      const sx0 = Math.max(plotX0, this.timeToX(sp.startT, nowMs));
      const sx1 = Math.min(plotX1, this.timeToX(endT, nowMs));
      const sw = Math.max(12, sx1 - sx0);
      // A version 2 event that the assistant still verifies (`exp=ok`) is no fault
      // to it: drawn in neutral slate instead of a fault colour.
      const benign = sp.expect === 'ok';
      const col = benign ? '#334155' : faultColor(sp.kind);
      fillRoundRect(ctx, sx0, bandY - 4, sw, bandH + 8, 8, `${col}F2`, benign ? '#94A3B8' : '#FFFFFF', 2);

      const lbl = benign ? `${faultLabel(sp.kind).replace(/^FAULT: /, '')} · OK` : faultLabel(sp.kind);
      ctx.font = `800 15px ${FONT_MONO}`;
      const lw = ctx.measureText(lbl).width;
      if (sw >= lw + 16) {
        ctx.fillStyle = '#FFFFFF';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(lbl, sx0 + sw / 2, bandY + bandH / 2);
      } else if (sw >= 36) {
        ctx.fillStyle = '#FFFFFF';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(sp.kind.slice(0, 4).toUpperCase(), sx0 + sw / 2, bandY + bandH / 2);
      }
    }

    // --- T2 · PA lane (2-pass rendering: normal blue first, then orange replay/fault on top) ---
    const paTop = lane2Y0 + 16;
    const paH = 66;

    const drawPaBlock = (blk) => {
      if (blk.endT < nowMs - WINDOW_MS - 40 || blk.startT > nowMs + 40) return;
      const bx0 = this.timeToX(blk.startT, nowMs) + 1.5;
      const bx1 = this.timeToX(blk.endT, nowMs) - 1.5;
      const bw = Math.max(10, bx1 - bx0);

      let fill = '#1E3A8A';
      let stroke = PALETTE.tx.accent;
      let textCol = '#EFF6FF';
      if (blk.isReplay) {
        fill = '#C2410C';
        stroke = '#FDBA74';
        textCol = '#FFF7ED';
      } else if (blk.isFault) {
        fill = '#991B1B';
        stroke = '#FCA5A5';
        textCol = '#FEF2F2';
      }

      fillRoundRect(ctx, bx0, paTop, bw, paH, 6, fill, stroke, blk.isReplay ? 2.2 : 1.5);

      const showLabel = blk.isReplay || blk.isFault || (blk.c % 5 === 0);
      if (blk.v === 2 && !blk.isReplay && blk.hashes.length > 0) {
        // Version 2: 2 windows of 100ms per BIS with their signed hashes; the
        // counter label sits above the block.
        this._drawPaHashCells(ctx, blk, bx0, paTop, bw, paH, textCol, blk.isFault);
        if (showLabel && bw >= 34) {
          ctx.font = `700 12px ${FONT_MONO}`;
          ctx.fillStyle = blk.isFault ? '#FCA5A5' : PALETTE.tx.text;
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.fillText(`#${blk.c}`, bx0 + bw / 2, paTop - 8);
        }
        return;
      }
      if (showLabel && bw >= 34) {
        ctx.font = `700 14px ${FONT_MONO}`;
        ctx.fillStyle = textCol;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(`#${blk.c}`, bx0 + bw / 2, paTop + (blk.isReplay ? 22 : paH / 2));
        if (blk.isReplay && bw >= 42) {
          ctx.font = `800 11px ${FONT_MONO}`;
          ctx.fillStyle = '#FED7AA';
          ctx.fillText('RPL', bx0 + bw / 2, paTop + 44);
        }
      }
    };

    for (const blk of model.tx.paBlocks) {
      if (!blk.isReplay && !blk.isFault) drawPaBlock(blk);
    }
    for (const blk of model.tx.paBlocks) {
      if (blk.isReplay || blk.isFault) drawPaBlock(blk);
    }

    // Where the broadcaster switched payload version (`abisa proto 1|2`)
    for (const mk of model.tx.protoMarks) {
      if (mk.t < nowMs - WINDOW_MS || mk.t > nowMs) continue;
      this._drawVersionMark(ctx, this.timeToX(mk.t, nowMs), lane2Y0 + 3, paTop + paH + 3, mk.v, PALETTE.tx.accent);
    }

    // Amber PA FROZEN (NOWR) banner during freeze
    for (const fz of model.tx.freezeSpans) {
      const endT = fz.active ? nowMs : fz.endT;
      if (endT < nowMs - WINDOW_MS || fz.startT > nowMs) continue;
      const fx0 = Math.max(plotX0, this.timeToX(fz.startT, nowMs));
      const fx1 = Math.min(plotX1, this.timeToX(endT, nowMs));
      const fw = Math.max(16, fx1 - fx0);
      fillRoundRect(ctx, fx0, paTop + 4, fw, paH - 8, 6, 'rgba(245, 158, 11, 0.30)', PALETTE.amber, 2.2);
      const txt = 'PA FROZEN (NOWR)';
      ctx.font = `800 15px ${FONT_MONO}`;
      if (fw >= ctx.measureText(txt).width + 18) {
        ctx.fillStyle = '#FEF3C7';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(txt, fx0 + fw / 2, paTop + paH / 2);
      }
    }

    // Live TX hex hash footer
    const footY = lane2Y1 - 18;
    const footW = plotX1 - plotX0 - 24;
    ctx.font = `700 15px ${FONT_MONO}`;
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    if (model.tx.lastCounter !== null) {
      if (model.tx.activeFreeze) {
        ctx.fillStyle = '#FCD34D';
        ctx.fillText(`TX PA FROZEN · HOLDING LAST PAYLOAD #${model.tx.lastCounter}`, plotX0 + 12, footY);
      } else if (model.tx.lastPayIsReplay) {
        ctx.fillStyle = '#FDBA74';
        ctx.fillText(`TX PA #${model.tx.lastCounter}: REPLAYED OLD SIGNED AD`, plotX0 + 12, footY);
      } else if (model.tx.lastHashes.length > 0) {
        ctx.fillStyle = PALETTE.tx.text;
        const extra = model.tx.lastHashes.length > 4 ? `  (+${model.tx.lastHashes.length - 4})` : '';
        ctx.fillText(
          `TX PA #${model.tx.lastCounter}: ${model.tx.lastHashes.slice(0, 4).join('  ')}${extra}`,
          plotX0 + 12, footY, footW,
        );
      }
    }

    ctx.restore();
  }

  /**
   * RF Air-Gap Divider (y=383): blue-to-emerald dashed line + pill.
   */
  _drawRfDivider(ctx, model) {
    const { x0, x1 } = LAYOUT.scope;
    const y = LAYOUT.dividerY;

    ctx.save();
    const grad = ctx.createLinearGradient(x0, y, x1, y);
    grad.addColorStop(0, PALETTE.tx.border);
    grad.addColorStop(0.5, '#38BDF8');
    grad.addColorStop(1, PALETTE.ba.border);

    ctx.strokeStyle = grad;
    ctx.lineWidth = 2.5;
    ctx.setLineDash([10, 8]);
    ctx.beginPath();
    ctx.moveTo(x0, y);
    ctx.lineTo(x1, y);
    ctx.stroke();
    ctx.setLineDash([]);

    const pillText = model.rx.paIntervalMs && model.rx.paIntervalMs !== 100
      ? `▼  2.4 GHz BLE OVER-THE-AIR · LC3 AUDIO + SIGNED PA (${model.rx.paIntervalMs}ms)  ▼`
      : '▼  2.4 GHz BLE OVER-THE-AIR · LC3 AUDIO + SIGNED PA  ▼';
    ctx.font = `800 15px ${FONT_MONO}`;
    const tw = ctx.measureText(pillText).width;
    const pw = tw + 36;
    const ph = 30;
    const px = (x0 + x1 - pw) / 2;
    const py = y - ph / 2;

    fillRoundRect(ctx, px, py, pw, ph, 15, '#0F1C33', '#2F6F9E', 1.8);
    ctx.fillStyle = '#E0F2FE';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(pillText, (x0 + x1) / 2, y + 1);
    ctx.restore();
  }

  /**
   * Bottom Scope (BA SCOPE · VERIFIER + GATE) with 4-lane vertical order:
   *  A1 · VERIFY    (PA vs BA Hash)
   *  A2 · RAW AUDIO (Raw Audio)
   *  A3 · GATE      (BASS Earbud Gate)
   *  A4 · EARBUD    (Earbud Audio, cyan)
   */
  _drawBaScope(ctx, model, nowMs) {
    const { x0, x1, plotX0, plotX1 } = LAYOUT.scope;
    const { y0, y1, headerH, a1Y0, a1Y1, a2Y0, a2Y1, a3Y0, a3Y1, a4Y0, a4Y1 } = LAYOUT.baScope;
    const w = x1 - x0;
    const h = y1 - y0;

    // Outer emerald-teal scope frame
    fillRoundRect(ctx, x0, y0, w, h, 14, PALETTE.scopeBg, PALETTE.ba.border, 2.2);

    // Header strip (13.5 px keeps title cleanly left of -3s tick at x=676)
    fillRoundRect(ctx, x0 + 2, y0 + 2, w - 4, headerH - 2, 12, '#0B2F27');
    ctx.font = `800 13.5px ${FONT_MONO}`;
    ctx.fillStyle = PALETTE.ba.text;
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillText('BA SCOPE · VERIFIER + GATE', x0 + 12, y0 + headerH / 2 + 1);

    // Graticule across all 4 lanes
    this._drawGraticule(ctx, a1Y0, a4Y1, y0 + headerH / 2 + 1, PALETTE.ba.accent);

    // Lane labels in vertical order
    const ebSub = model.isRealEarbudActive() ? 'Earbud Audio (EB)' : 'Earbud Audio';
    this._drawLaneLabel(
      ctx, a1Y0, a1Y1, 'A1 · VERIFY', 'PA vs BA Hash', PALETTE.green, undefined,
      model.getVersionTag('rx'),
    );
    this._drawLaneLabel(ctx, a2Y0, a2Y1, 'A2 · RAW AUDIO', 'Raw Audio', PALETTE.rawWave);
    this._drawLaneLabel(ctx, a3Y0, a3Y1, 'A3 · GATE', 'BASS Earbud Gate', PALETTE.ba.accent);
    this._drawLaneLabel(ctx, a4Y0, a4Y1, 'A4 · EARBUD', ebSub, PALETTE.cyanWave, '#0A1C2B');

    // Horizontal lane dividers (cyan-tinted separator right above A4 EARBUD)
    ctx.lineWidth = 1.5;
    for (const [dy, col] of [[a1Y1 + 1, '#183834'], [a2Y1 + 1, '#183834'], [a3Y1 + 1, '#12506A']]) {
      ctx.strokeStyle = col;
      ctx.beginPath();
      ctx.moveTo(x0 + 2, dy);
      ctx.lineTo(x1 - 2, dy);
      ctx.stroke();
    }

    // Subtle cyan outline accent along A4 right edge to meet cyan EB bracket
    ctx.strokeStyle = PALETTE.eb.border;
    ctx.lineWidth = 2.4;
    ctx.beginPath();
    ctx.moveTo(x1, a4Y0);
    ctx.lineTo(x1, y1 - 12);
    ctx.stroke();

    ctx.save();
    ctx.beginPath();
    ctx.rect(plotX0, a1Y0, plotX1 - plotX0, a4Y1 - a1Y0);
    ctx.clip();

    this._drawBaVerifyLane(ctx, model, nowMs, a1Y0, a1Y1);
    this._drawAudioLane(ctx, model, nowMs, a2Y0, a2Y1, 'raw');
    this._drawBaGateLane(ctx, model, nowMs, a3Y0, a3Y1);
    this._drawAudioLane(ctx, model, nowMs, a4Y0, a4Y1, 'earbud');

    ctx.restore();
  }

  _drawBaVerifyLane(ctx, model, nowMs, y0, y1) {
    const { plotX0, plotX1 } = LAYOUT.scope;
    const labelY = y0 + 20;
    const blkY = y0 + 36;
    const blkH = 88;
    const footY = y1 - 19;

    const visibleBlocks = [];
    for (const blk of model.rx.verifyBlocks) {
      if (blk.tr > nowMs) continue;
      if (blk.slotEnd < nowMs - WINDOW_MS - 40) continue;
      visibleBlocks.push(blk);
    }

    if (visibleBlocks.length === 0) {
      ctx.font = `600 16px ${FONT_MONO}`;
      ctx.fillStyle = PALETTE.textDim;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText('Waiting for Assistant verification verdicts (connect Assistant VCOM0 or start Demo Sim)', (plotX0 + plotX1) / 2, blkY + blkH / 2);
      return;
    }

    const drawBlock = (blk) => {
      const bx0 = this.timeToX(blk.slotStart, nowMs) + 1;
      const bx1 = this.timeToX(blk.slotEnd, nowMs) - 1;
      const bw = Math.max(16, bx1 - bx0);
      const res = blk.res || 'OOOO';
      const n = Math.max(1, res.length);
      const sliceW = bw / n;

      fillRoundRect(ctx, bx0, blkY, bw, blkH, 6, '#0B1324', blk.isAlert ? '#FDBA74' : '#1E293B', blk.isAlert ? 2 : 1);

      if (blk.v === 2) {
        // Version 2: 2 windows of 100ms per BIS, with result letter and hashes.
        this._drawVerifyCellsV2(ctx, blk, bx0, blkY, bw, blkH);
        return;
      }

      for (let i = 0; i < n; i += 1) {
        const ch = res[i];
        const sx = bx0 + i * sliceW + 1;
        const sw = Math.max(3, sliceW - 2);
        const col = sliceColor(ch);

        fillRoundRect(ctx, sx, blkY + 2, sw, blkH - 4, 4, col);

        if (sw >= 11) {
          ctx.font = `800 14px ${FONT_MONO}`;
          ctx.fillStyle = '#07101B';
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.fillText(ch, sx + sw / 2, blkY + blkH / 2 + 1);
        }
      }
    };

    for (const blk of visibleBlocks) {
      if (!blk.isAlert) drawBlock(blk);
    }
    for (const blk of visibleBlocks) {
      if (blk.isAlert) drawBlock(blk);
    }

    // Where the stream switched payload version (`A INF kind=version`)
    for (const mk of model.rx.versionMarks) {
      if (mk.t < nowMs - WINDOW_MS || mk.t > nowMs) continue;
      this._drawVersionMark(ctx, this.timeToX(mk.t, nowMs), y0 + 30, blkY + blkH + 2, mk.v, PALETTE.ba.accent);
    }

    // Non-overlapping #counter labels (>= 76 px spacing, prioritizing alert & tamper labels).
    const candidates = visibleBlocks.map((blk) => {
      const cx = (this.timeToX(blk.slotStart, nowMs) + this.timeToX(blk.slotEnd, nowMs)) / 2;
      const hasTamper = blk.isAlert || /[XEF]/.test(blk.res || '');
      return {
        blk,
        cx,
        priority: blk.isAlert ? 3 : (hasTamper ? 2 : 1),
      };
    }).filter((c) => c.cx >= plotX0 + 24 && c.cx <= plotX1 - 24);

    candidates.sort((a, b) => (b.priority - a.priority) || (b.cx - a.cx));
    const placedX = [];
    ctx.font = `700 14px ${FONT_MONO}`;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';

    for (const item of candidates) {
      if (placedX.some((px) => Math.abs(px - item.cx) < 76)) {
        continue;
      }
      placedX.push(item.cx);
      const { blk } = item;
      ctx.fillStyle = blk.isAlert
        ? (blk.alertKind === 'frozen_pa' ? '#FCD34D' : '#FDBA74')
        : (/[X]/.test(blk.res || '') ? '#FCA5A5' : PALETTE.textMuted);
      ctx.fillText(`#${blk.c}`, item.cx, labelY);
    }

    // Live hash comparison / alert footer
    const footW = plotX1 - plotX0 - 24;
    ctx.font = `700 15px ${FONT_MONO}`;
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';

    const recentAlert = nowMs - model.rx.lastAlertT < 1200 &&
      (model.rx.lastAlertKind === 'replay' ||
       model.rx.lastAlertKind === 'frozen_pa' ||
       model.rx.lastAlertKind === 'signature' ||
       model.rx.lastAlertKind === 'broadcast_id' ||
       model.rx.lastAlertKind === 'malformed');

    if (recentAlert) {
      const cLabel = model.rx.lastAlertC ?? '?';
      if (model.rx.lastAlertKind === 'frozen_pa') {
        ctx.fillStyle = '#FCD34D';
        ctx.fillText(`ALR: FROZEN PA  (#${cLabel})  ·  STALE REPEATED PAYLOAD`, plotX0 + 12, footY);
      } else if (model.rx.lastAlertKind === 'replay') {
        ctx.fillStyle = '#FDBA74';
        ctx.fillText(`ALR: REPLAYED PA  (#${cLabel})  ·  SUPERSEDED SIGNATURE / OLD TIMESTAMP`, plotX0 + 12, footY);
      } else if (model.rx.lastAlertKind === 'signature') {
        ctx.fillStyle = '#FDBA74';
        ctx.fillText(`ALR: BAD SIGNATURE  (#${cLabel})  ·  ED25519 VERIFICATION FAILED`, plotX0 + 12, footY);
      } else if (model.rx.lastAlertKind === 'broadcast_id') {
        ctx.fillStyle = '#FDBA74';
        ctx.fillText(`ALR: WRONG BROADCAST ID  (#${cLabel})  ·  PAYLOAD DOES NOT MATCH SYNCED BIG`, plotX0 + 12, footY);
      } else {
        ctx.fillStyle = '#FDBA74';
        ctx.fillText(`ALR: MALFORMED PA  (#${cLabel})  ·  INVALID ABISA AD STRUCTURE`, plotX0 + 12, footY);
      }
      return;
    }

    const recentCryptoErr = model.rx.cryptoErrActive || (nowMs - model.rx.lastCryptoErrT < 3000);
    if (recentCryptoErr) {
      ctx.fillStyle = '#FCD34D';
      const vStr = model.rx.lastCryptoErrV !== null && model.rx.lastCryptoErrV !== undefined
        ? ` (v=${model.rx.lastCryptoErrV})`
        : '';
      ctx.fillText(`INF: CRYPTO BACKEND ERROR${vStr}  ·  PA VERIFY SKIPPED`, plotX0 + 12, footY);
      return;
    }

    if (model.rx.lastPayC !== null) {
      const pa = model.rx.lastPaHashes;
      const ba = model.rx.lastRxHashes;
      const res = model.rx.lastPayRes || '';
      const hasHashes = pa.length > 0;
      const allMissing = ba.length > 0 && ba.every((h) => /^-+$/.test(h));
      const allOk = /^O+$/.test(res);

      if (hasHashes) {
        const { startIdx, paSlice, baSlice } = selectFooterHashSlice(pa, ba, res);
        const paPair = paSlice.join(' ');
        const baPair = baSlice.join(' ');
        const winTag = startIdx > 0 ? ` [w${startIdx}]` : '';
        if (allMissing || !baPair) {
          ctx.fillStyle = '#FCA5A5';
          ctx.fillText(`PA #${model.rx.lastPayC}${winTag}: ${paPair}   ·   NO MATCH (${res || 'XXXX'})`, plotX0 + 12, footY, footW);
        } else if (allOk) {
          ctx.fillStyle = PALETTE.ba.text;
          ctx.fillText(`PA #${model.rx.lastPayC}: ${paPair}   =   BA: ${baPair}`, plotX0 + 12, footY, footW);
        } else {
          ctx.fillStyle = '#FCA5A5';
          ctx.fillText(`PA #${model.rx.lastPayC}${winTag}: ${paPair}   ≠   BA: ${baPair}  (${res})`, plotX0 + 12, footY, footW);
        }
      } else {
        ctx.fillStyle = allOk ? PALETTE.ba.text : '#FCA5A5';
        ctx.fillText(`BA PAY #${model.rx.lastPayC}: res=${res}   (enable "Hashes ON" to display hex hashes)`, plotX0 + 12, footY);
      }
    }
  }

  _drawBaGateLane(ctx, model, nowMs, y0, y1) {
    const { plotX0, plotX1 } = LAYOUT.scope;
    const highY = y0 + 29;
    const lowY = y1 - 23;
    const startT = nowMs - WINDOW_MS;

    ctx.strokeStyle = 'rgba(52, 211, 153, 0.16)';
    ctx.lineWidth = 1;
    ctx.setLineDash([4, 6]);
    ctx.beginPath();
    ctx.moveTo(plotX0, highY);
    ctx.lineTo(plotX1, highY);
    ctx.stroke();

    ctx.strokeStyle = 'rgba(239, 68, 68, 0.16)';
    ctx.beginPath();
    ctx.moveTo(plotX0, lowY);
    ctx.lineTo(plotX1, lowY);
    ctx.stroke();
    ctx.setLineDash([]);

    const history = model.rx.gateHistory;
    let initState = model.rx.gateState;
    let initWhy = model.rx.gateWhy;
    for (let i = history.length - 1; i >= 0; i -= 1) {
      if (history[i].t <= startT) {
        initState = history[i].state;
        initWhy = history[i].why || '';
        break;
      }
    }

    const events = history.filter((e) => e.t > startT && e.t <= nowMs);
    const segs = [];
    let curT = startT;
    let curState = initState;
    let curWhy = initWhy;
    for (const ev of events) {
      segs.push({ t0: curT, t1: ev.t, state: curState, why: curWhy });
      curT = ev.t;
      curState = ev.state;
      curWhy = ev.why || '';
    }
    segs.push({ t0: curT, t1: nowMs, state: curState, why: curWhy });

    // A low segment is red after a tamper or alert, and amber when the version 2
    // coverage credit ran out (nothing was found wrong; the audio went unverified).
    const lowIsCredit = (seg) => seg.state !== 'AUTH' && seg.why === 'credit';

    for (const seg of segs) {
      const sx0 = this.timeToX(seg.t0, nowMs);
      const sx1 = this.timeToX(seg.t1, nowMs);
      ctx.fillStyle = seg.state === 'AUTH'
        ? 'rgba(16, 185, 129, 0.17)'
        : (lowIsCredit(seg) ? 'rgba(245, 158, 11, 0.20)' : 'rgba(239, 68, 68, 0.22)');
      ctx.fillRect(sx0, highY, sx1 - sx0, lowY - highY);
    }

    // Version 2 coverage credit over time, between the 2 gate levels: full at the
    // top, and at the bottom when it runs out and the gate drops.
    this._drawCreditTrace(ctx, model, nowMs, highY + 7, lowY - 5);

    ctx.lineWidth = 3.5;
    ctx.lineJoin = 'miter';
    for (let i = 0; i < segs.length; i += 1) {
      const seg = segs[i];
      const sx0 = this.timeToX(seg.t0, nowMs);
      const sx1 = this.timeToX(seg.t1, nowMs);
      const sy = seg.state === 'AUTH' ? highY : lowY;
      const lowCol = lowIsCredit(seg) ? PALETTE.amber : PALETTE.red;
      ctx.strokeStyle = seg.state === 'AUTH' ? PALETTE.ba.accent : lowCol;
      ctx.beginPath();
      ctx.moveTo(sx0, sy);
      ctx.lineTo(sx1, sy);
      ctx.stroke();

      if (i > 0) {
        const prevSy = segs[i - 1].state === 'AUTH' ? highY : lowY;
        if (prevSy !== sy) {
          ctx.strokeStyle = sy === lowY ? lowCol : PALETTE.ba.accent;
          ctx.beginPath();
          ctx.moveTo(sx0, prevSy);
          ctx.lineTo(sx0, sy);
          ctx.stroke();
        }
      }
    }

    let lastLabelX = -1e9;
    let lastLabelGap = 105;
    ctx.font = `800 13px ${FONT_MONO}`;
    ctx.textBaseline = 'middle';
    for (const ev of events) {
      if (!ev.label) continue;
      const ex = this.timeToX(ev.t, nowMs);
      if (ex - lastLabelX < lastLabelGap) continue;
      lastLabelX = ex;
      const isDeauth = ev.state === 'DEAUTH';
      const isCredit = isDeauth && ev.why === 'credit';
      const lw = ctx.measureText(ev.label).width + 16;
      // The longer "DEAUTH · CREDIT" badge keeps the next label clear of itself.
      lastLabelGap = Math.max(105, ev.label === 'DEAUTH · CREDIT' ? lw + 14 : 0);
      const padX = Math.min(plotX1 - lw - 12, Math.max(plotX0 + 8, ex + 8));
      const badgeY = isDeauth ? lowY - 22 : highY + 18;
      fillRoundRect(
        ctx, padX, badgeY - 11, lw, 22, 6,
        isDeauth ? (isCredit ? '#3B280B' : '#45121A') : '#0B352B',
        isDeauth ? (isCredit ? PALETTE.amber : PALETTE.red) : PALETTE.ba.accent,
        1.5,
      );
      ctx.fillStyle = isDeauth ? (isCredit ? '#FDE68A' : '#FECACA') : '#D1FAE5';
      ctx.textAlign = 'left';
      ctx.fillText(ev.label, padX + 8, badgeY + 1);
    }

    const gateOff = !model.rx.gateEnabled;
    const isAuth = model.rx.gateState === 'AUTH';
    const creditLow = !isAuth && model.rx.gateWhy === 'credit';
    const stateText = gateOff ? 'GATE OFF' : (isAuth ? 'HIGH · AUTH' : 'LOW · MUTED');
    ctx.font = `800 14px ${FONT_MONO}`;
    const sw = ctx.measureText(stateText).width + 20;
    fillRoundRect(
      ctx, plotX1 - sw - 12, y0 + 8, sw, 26, 7,
      gateOff || creditLow ? 'rgba(59, 40, 11, 0.92)' : (isAuth ? 'rgba(11, 53, 43, 0.92)' : 'rgba(69, 18, 26, 0.92)'),
      gateOff || creditLow ? PALETTE.amber : (isAuth ? PALETTE.ba.border : PALETTE.red),
      1.5,
    );
    ctx.fillStyle = gateOff || creditLow ? '#FDE68A' : (isAuth ? PALETTE.ba.text : '#FCA5A5');
    ctx.textAlign = 'center';
    ctx.fillText(stateText, plotX1 - sw / 2 - 12, y0 + 22);

    // Version 2 only: the coverage credit now, left of the gate state.
    if (model.hasCredit()) {
      const credit = model.rx.credit;
      ctx.font = `800 13px ${FONT_MONO}`;
      const labelW = ctx.measureText('CREDIT').width;
      const valueW = ctx.measureText(`${CREDIT_MAX}/${CREDIT_MAX}`).width;
      const segW = 5;
      const segGap = 2;
      const gaugeW = CREDIT_MAX * segW + (CREDIT_MAX - 1) * segGap;
      const pw = 10 + labelW + 8 + gaugeW + 8 + valueW + 10;
      const px = plotX1 - sw - 12 - 8 - pw;
      fillRoundRect(
        ctx, px, y0 + 8, pw, 26, 7, 'rgba(11, 22, 38, 0.92)',
        credit === 0 ? PALETTE.red : PALETTE.credit, 1.5,
      );
      ctx.fillStyle = '#FDE68A';
      ctx.textAlign = 'left';
      ctx.fillText('CREDIT', px + 10, y0 + 22);
      this._drawCreditGauge(ctx, px + 10 + labelW + 8, y0 + 15, segW, 12, segGap, credit);
      ctx.fillStyle = credit === 0 ? '#FCA5A5' : creditColor(credit);
      ctx.textAlign = 'right';
      ctx.fillText(`${credit}/${CREDIT_MAX}`, px + pw - 10, y0 + 22);
    }
  }

  /**
   * Step plot of the version 2 coverage credit (0..CREDIT_MAX) across the visible
   * window: `yFull` is the level of a full credit, `yEmpty` of none. Drawn only
   * where the credit is known; a version 1 stream has none.
   */
  _drawCreditTrace(ctx, model, nowMs, yFull, yEmpty) {
    const track = model.rx.creditTrack;
    if (track.length === 0) {
      return;
    }
    const startT = nowMs - WINDOW_MS;
    const yOf = (v) => yEmpty - (v / CREDIT_MAX) * (yEmpty - yFull);
    let first = 0;
    for (let i = track.length - 1; i >= 0; i -= 1) {
      if (track[i].t <= startT) {
        first = i;
        break;
      }
    }

    ctx.save();
    ctx.lineJoin = 'miter';
    ctx.lineWidth = 2;
    ctx.strokeStyle = '#FCD34D';
    ctx.fillStyle = 'rgba(251, 191, 36, 0.07)';
    let open = false;
    ctx.beginPath();
    for (let i = first; i < track.length; i += 1) {
      const step = track[i];
      if (step.t > nowMs) {
        break;
      }
      const next = i + 1 < track.length ? track[i + 1] : null;
      const t0 = Math.max(step.t, startT);
      const t1 = next ? Math.min(next.t, nowMs) : nowMs;
      if (step.v === null || t1 <= t0) {
        if (step.v === null) open = false;
        continue;
      }
      const sx0 = this.timeToX(t0, nowMs);
      const sx1 = this.timeToX(t1, nowMs);
      const sy = yOf(step.v);
      ctx.fillRect(sx0, sy, sx1 - sx0, yEmpty - sy);
      if (open) {
        ctx.lineTo(sx0, sy);
      } else {
        ctx.moveTo(sx0, sy);
        open = true;
      }
      ctx.lineTo(sx1, sy);
    }
    ctx.stroke();
    ctx.restore();
  }

  /**
   * Draw A2 RAW AUDIO (emerald #34D399) or A4 EARBUD (cyan #38BDF8 + GATED MUTED overlay).
   */
  _drawAudioLane(ctx, model, nowMs, y0, y1, laneKind) {
    const { plotX0, plotX1 } = LAYOUT.scope;
    const isRaw = laneKind === 'raw';
    const midY = (y0 + y1) / 2;
    const maxAmp = (y1 - y0) * 0.39;
    const waveColor = isRaw ? PALETTE.rawWave : PALETTE.cyanWave;
    const startT = nowMs - WINDOW_MS;

    // Zero baseline
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.22)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(plotX0, midY);
    ctx.lineTo(plotX1, midY);
    ctx.stroke();

    // Red GATED · MUTED overlay spans on A4 EARBUD
    if (!isRaw) {
      for (const sp of model.audio.gatedMuteSpans) {
        if (sp.endT < startT || sp.startT > nowMs) continue;
        const mx0 = Math.max(plotX0, this.timeToX(sp.startT, nowMs));
        const mx1 = Math.min(plotX1, this.timeToX(sp.endT, nowMs));
        const mw = mx1 - mx0;
        if (mw < 4) continue;
        ctx.fillStyle = 'rgba(239, 68, 68, 0.22)';
        ctx.fillRect(mx0, y0 + 6, mw, y1 - y0 - 12);
        ctx.strokeStyle = 'rgba(239, 68, 68, 0.72)';
        ctx.lineWidth = 1.5;
        ctx.strokeRect(mx0 + 0.5, y0 + 6.5, mw - 1, y1 - y0 - 13);

        const txt = 'GATED · MUTED';
        ctx.font = `800 15px ${FONT_MONO}`;
        if (mw >= ctx.measureText(txt).width + 20) {
          ctx.fillStyle = '#FECACA';
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.fillText(txt, mx0 + mw / 2, midY);
        }
      }
    }

    // Chunky 8 px vertical oscilloscope waveform bars
    const stepPx = 10;
    const barW = 8;
    const numCols = Math.floor((plotX1 - plotX0) / stepPx);
    const colPeaks = new Float32Array(numCols);
    let anyData = false;

    for (const s of model.audio.samples) {
      if (s.t < startT || s.t > nowMs) continue;
      const sx = this.timeToX(s.t, nowMs);
      const col = Math.floor((sx - plotX0) / stepPx);
      if (col < 0 || col >= numCols) continue;
      const peak = isRaw ? s.rPeak : s.lPeak;
      if (peak > colPeaks[col]) {
        colPeaks[col] = peak;
      }
      anyData = true;
    }

    if (anyData) {
      ctx.fillStyle = waveColor;
      for (let col = 0; col < numCols; col += 1) {
        const pk = colPeaks[col];
        if (pk <= 0.002) continue;
        const visual = Math.min(1, Math.pow(pk, 0.75) * 1.15);
        const halfH = Math.max(2, visual * maxAmp);
        const bx = plotX0 + col * stepPx + 1;
        fillRoundRect(ctx, bx, midY - halfH, barW, halfH * 2, 3, waveColor);
      }
    } else {
      ctx.font = `600 15px ${FONT_MONO}`;
      ctx.fillStyle = PALETTE.textDim;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(
        isRaw
          ? 'Connect Assistant USB Audio ("abisa assistant audio") or enable Serial Meter'
          : 'Earbud audio (from 3rd Earbud DK USB Audio or BA-emulated Left channel)',
        (plotX0 + plotX1) / 2,
        midY,
      );
    }

    // Live dBFS pill on top-right of lane
    const dbVal = isRaw ? model.audio.lastRDb : model.audio.lastLDb;
    const ebUnpaired = !isRaw && model.isRealEarbudActive() && model.eb.seenTelemetry && !model.eb.paSynced;
    const isMutedNow = !isRaw && !ebUnpaired && (
      (model.audio.lastLDb < MUTED_LEFT_DB && model.audio.lastRDb > ACTIVE_RIGHT_DB) ||
      (model.isRealEarbudActive() && model.eb.paSynced && !model.eb.playing && model.audio.lastLDb < MUTED_LEFT_DB)
    );
    const hasAudio = isRaw
      ? (model.audio.source !== 'none' && model.audio.source !== 'eb_usb' && model.audio.source !== 'eb_serial')
      : (model.audio.source !== 'none');

    const dbLabel = !hasAudio
      ? 'NO AUDIO'
      : (ebUnpaired ? `IDLE (${formatDb(dbVal)})` : (isMutedNow ? `MUTED (${formatDb(dbVal)})` : formatDb(dbVal)));

    ctx.font = `800 14px ${FONT_MONO}`;
    const pw = ctx.measureText(dbLabel).width + 20;
    fillRoundRect(
      ctx,
      plotX1 - pw - 12,
      y0 + 8,
      pw,
      26,
      7,
      isMutedNow ? 'rgba(69, 18, 26, 0.92)' : 'rgba(11, 22, 38, 0.9)',
      isMutedNow ? PALETTE.red : waveColor,
      1.5,
    );
    ctx.fillStyle = isMutedNow ? '#FCA5A5' : waveColor;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(dbLabel, plotX1 - pw / 2 - 12, y0 + 22);
  }

  /**
   * Bottom Legend Bar (y=1014..1068): O OK, X Tamper, E Payload alert, F Frozen, Can't verify, Raw Audio, Earbud Audio.
   */
  _drawLegendBar(ctx, model, uiState) {
    const { x, y, w, h } = LAYOUT.legend;
    fillRoundRect(ctx, x, y, w, h, 14, PALETTE.cardBg, '#253856', 1.5);

    const badgeItems = [
      { badge: 'O', bg: PALETTE.green, fg: '#07101B', label: 'OK' },
      { badge: 'X', bg: PALETTE.red, fg: '#07101B', label: 'Tamper' },
      { badge: 'E', bg: PALETTE.orange, fg: '#07101B', label: 'Payload alert' },
      { badge: 'F', bg: PALETTE.amber, fg: '#07101B', label: 'Frozen' },
      { badge: '–', bg: PALETTE.slate, fg: '#07101B', label: "Can't verify" },
    ];

    let cx = x + 22;
    const midY = y + h / 2;
    ctx.textBaseline = 'middle';

    for (const item of badgeItems) {
      fillRoundRect(ctx, cx, midY - 14, 28, 28, 6, item.bg);
      ctx.font = `800 16px ${FONT_MONO}`;
      ctx.fillStyle = item.fg;
      ctx.textAlign = 'center';
      ctx.fillText(item.badge, cx + 14, midY + 1);

      ctx.font = `700 17px ${FONT_SANS}`;
      ctx.fillStyle = PALETTE.textMain;
      ctx.textAlign = 'left';
      ctx.fillText(item.label, cx + 38, midY + 1);

      cx += 38 + ctx.measureText(item.label).width + 26;
    }

    // Audio waveform swatches: Raw Audio (emerald) & Earbud Audio (cyan)
    const audioItems = [
      { col: PALETTE.rawWave, label: 'Raw Audio' },
      { col: PALETTE.cyanWave, label: 'Earbud Audio' },
    ];
    for (const ai of audioItems) {
      // Mini 3-bar waveform swatch
      fillRoundRect(ctx, cx, midY - 6, 5, 12, 2, ai.col);
      fillRoundRect(ctx, cx + 7, midY - 12, 5, 24, 2, ai.col);
      fillRoundRect(ctx, cx + 14, midY - 8, 5, 16, 2, ai.col);

      ctx.font = `700 17px ${FONT_SANS}`;
      ctx.fillStyle = PALETTE.textMain;
      ctx.textAlign = 'left';
      ctx.fillText(ai.label, cx + 28, midY + 1);

      cx += 28 + ctx.measureText(ai.label).width + 26;
    }

    // Version 2 only: the coverage credit steps plotted on lane A3
    if (model.hasCredit()) {
      ctx.strokeStyle = '#FCD34D';
      ctx.lineWidth = 2;
      ctx.lineJoin = 'miter';
      ctx.beginPath();
      ctx.moveTo(cx, midY - 9);
      ctx.lineTo(cx + 7, midY - 9);
      ctx.lineTo(cx + 7, midY);
      ctx.lineTo(cx + 14, midY);
      ctx.lineTo(cx + 14, midY + 9);
      ctx.lineTo(cx + 21, midY + 9);
      ctx.stroke();

      ctx.font = `700 17px ${FONT_SANS}`;
      ctx.fillStyle = PALETTE.textMain;
      ctx.textAlign = 'left';
      ctx.fillText('Credit', cx + 30, midY + 1);

      cx += 30 + ctx.measureText('Credit').width + 26;
    }

    const rightInfo = uiState.presentationMode
      ? '3.2 s rolling · 200ms/div   ·   Press Esc / F to exit fullscreen'
      : '3.2 s rolling · 200ms/div   ·   Space: Pause  ·  F: Presentation';
    ctx.font = `600 15px ${FONT_MONO}`;
    ctx.fillStyle = PALETTE.textMuted;
    ctx.textAlign = 'right';
    ctx.fillText(rightInfo, x + w - 22, midY + 1);
  }
}
