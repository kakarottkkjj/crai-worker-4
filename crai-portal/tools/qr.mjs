// Minimal zero-dependency QR Code (Byte mode, ECC-L, Version 1..10) -> SVG & PNG + NAPAS VietQR
import { deflateSync } from 'node:zlib';

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
})();

function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]];
}

function rsGenerator(deg) {
  let g = [1];
  for (let i = 0; i < deg; i++) {
    const ng = new Array(g.length + 1).fill(0);
    const root = EXP[i];
    for (let j = 0; j < g.length; j++) {
      ng[j] ^= g[j];
      ng[j + 1] ^= gfMul(g[j], root);
    }
    g = ng;
  }
  return g;
}

function rsEncode(data, ecLen) {
  const gen = rsGenerator(ecLen);
  const res = new Uint8Array(data.length + ecLen);
  res.set(data);
  for (let i = 0; i < data.length; i++) {
    const c = res[i];
    if (c !== 0) {
      for (let j = 0; j < gen.length; j++) res[i + j] ^= gfMul(gen[j], c);
    }
  }
  return res.slice(data.length);
}

// [version, totalCodewords, ecPerBlock, blocksG1, dataG1, blocksG2, dataG2, alignPos[]]
const VERSIONS = [
  null,
  [1, 26, 7, 1, 19, 0, 0, []],
  [2, 44, 10, 1, 34, 0, 0, [6, 18]],
  [3, 70, 15, 1, 55, 0, 0, [6, 22]],
  [4, 100, 20, 1, 80, 0, 0, [6, 26]],
  [5, 134, 26, 1, 108, 0, 0, [6, 30]],
  [6, 172, 18, 2, 68, 0, 0, [6, 34]],
  [7, 196, 20, 2, 78, 0, 0, [6, 22, 38]],
  [8, 242, 24, 2, 97, 0, 0, [6, 24, 42]],
  [9, 292, 30, 2, 116, 0, 0, [6, 26, 46]],
  [10, 346, 18, 2, 68, 2, 69, [6, 28, 50]],
];

function buildQrMatrix(text) {
  const bytes = Buffer.from(String(text || ''), 'utf8');
  let ver = null;
  for (let v = 1; v < VERSIONS.length; v++) {
    const cfg = VERSIONS[v];
    const dataCap = cfg[3] * cfg[4] + cfg[5] * cfg[6];
    const lenBits = v < 10 ? 8 : 16;
    if (4 + lenBits + bytes.length * 8 <= dataCap * 8) { ver = cfg; break; }
  }
  if (!ver) return null;

  const [v, , ecLen, b1, d1, b2, d2, align] = ver;
  const dataCap = b1 * d1 + b2 * d2;
  const bits = [];
  const push = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1); };
  push(0b0100, 4); // Byte mode
  push(bytes.length, v < 10 ? 8 : 16);
  for (const b of bytes) push(b, 8);
  push(0, Math.min(4, dataCap * 8 - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);
  const pads = [0xec, 0x11];
  for (let i = 0; bits.length < dataCap * 8; i++) push(pads[i % 2], 8);

  const raw = new Uint8Array(dataCap);
  for (let i = 0; i < dataCap; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j];
    raw[i] = b;
  }

  const dataBlocks = [];
  const ecBlocks = [];
  let off = 0;
  for (let i = 0; i < b1; i++) {
    const blk = raw.slice(off, off + d1); off += d1;
    dataBlocks.push(blk); ecBlocks.push(rsEncode(blk, ecLen));
  }
  for (let i = 0; i < b2; i++) {
    const blk = raw.slice(off, off + d2); off += d2;
    dataBlocks.push(blk); ecBlocks.push(rsEncode(blk, ecLen));
  }

  const cw = [];
  const maxD = Math.max(d1, d2);
  for (let i = 0; i < maxD; i++) for (const blk of dataBlocks) if (i < blk.length) cw.push(blk[i]);
  for (let i = 0; i < ecLen; i++) for (const blk of ecBlocks) cw.push(blk[i]);

  const size = v * 4 + 17;
  const mat = Array.from({ length: size }, () => new Int8Array(size).fill(-1));
  const reserved = Array.from({ length: size }, () => new Uint8Array(size));

  const setRes = (r, c, val) => {
    if (r >= 0 && r < size && c >= 0 && c < size) { mat[r][c] = val; reserved[r][c] = 1; }
  };
  const finder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) {
      const r = r0 + dr, c = c0 + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const inB = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const on = inB && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
      setRes(r, c, on ? 1 : 0);
    }
  };
  finder(0, 0); finder(0, size - 7); finder(size - 7, 0);

  // Place alignment patterns BEFORE timing patterns; skip only when overlapping the 3 finder patterns
  for (const ar of align) for (const ac of align) {
    if ((ar < 9 && ac < 9) || (ar < 9 && ac >= size - 8) || (ar >= size - 8 && ac < 9)) continue;
    for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) {
      const on = Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0);
      setRes(ar + dr, ac + dc, on ? 1 : 0);
    }
  }
  for (let i = 8; i < size - 8; i++) {
    if (!reserved[6][i]) setRes(6, i, i % 2 === 0 ? 1 : 0);
    if (!reserved[i][6]) setRes(i, 6, i % 2 === 0 ? 1 : 0);
  }
  setRes(size - 8, 8, 1);

  // Reserve & write 18-bit Version Information for QR Versions >= 7
  if (v >= 7) {
    let rem = v << 12;
    for (let bit = 17; bit >= 12; bit--) {
      if ((rem >> bit) & 1) rem ^= 0x1f25 << (bit - 12);
    }
    const verBits = (v << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const bit = (verBits >> i) & 1;
      const r = Math.floor(i / 3);
      const c = size - 11 + (i % 3);
      setRes(r, c, bit);
      setRes(c, r, bit);
    }
  }

  // Reserve format info (15 bits) with mask 0, ECC-L (01) -> 01 000 -> BCH = 0x77c4
  const fmtBits = 0b111011111000100;
  for (let i = 0; i < 15; i++) {
    const bit = (fmtBits >> (14 - i)) & 1;
    if (i < 6) setRes(8, i, bit);
    else if (i < 8) setRes(8, i + 1, bit);
    else if (i === 8) setRes(7, 8, bit);
    else setRes(14 - i, 8, bit);

    if (i < 7) setRes(size - 1 - i, 8, bit);
    else setRes(8, size - 15 + i, bit);
  }

  // Place data bits with mask 0 ((r + c) % 2 === 0)
  let bitIdx = 0;
  const totalBits = cw.length * 8;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col--;
    const up = ((size - 1 - col) >> 1) % 2 === 0;
    for (let step = 0; step < size; step++) {
      const r = up ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (reserved[r][c]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          bit = (cw[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        mat[r][c] = bit ^ (((r + c) & 1) === 0 ? 1 : 0);
      }
    }
  }

  return { mat, size };
}

export function makeQrSvgDataUrl(text) {
  const built = buildQrMatrix(text);
  if (!built) return '';
  const { mat, size } = built;
  const quiet = 4;
  const dim = size + quiet * 2;
  let paths = '';
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (mat[r][c] === 1) paths += `M${c + quiet},${r + quiet}h1v1h-1z`;
    }
  }
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><path d="${paths}" fill="#000"/></svg>`;
  return 'data:image/svg+xml;base64,' + Buffer.from(svg, 'utf8').toString('base64');
}

const PNG_CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();

function pngChunk(type, data) {
  const tBuf = Buffer.from(type, 'ascii');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  let crc = 0xffffffff;
  for (let i = 0; i < 4; i++) crc = PNG_CRC_TABLE[(crc ^ tBuf[i]) & 0xff] ^ (crc >>> 8);
  for (let i = 0; i < data.length; i++) crc = PNG_CRC_TABLE[(crc ^ data[i]) & 0xff] ^ (crc >>> 8);
  const cBuf = Buffer.alloc(4);
  cBuf.writeUInt32BE((crc ^ 0xffffffff) >>> 0, 0);
  return Buffer.concat([len, tBuf, data, cBuf]);
}

export function makeQrPngBuffer(text, scale = 10) {
  const built = buildQrMatrix(text);
  if (!built) return null;
  const { mat, size } = built;
  const quiet = 4;
  const dim = (size + quiet * 2) * scale;
  const raw = Buffer.alloc((dim + 1) * dim);
  for (let y = 0; y < dim; y++) {
    const rowOff = y * (dim + 1);
    raw[rowOff] = 0; // filter None
    const mr = Math.floor(y / scale) - quiet;
    for (let x = 0; x < dim; x++) {
      const mc = Math.floor(x / scale) - quiet;
      const dark = mr >= 0 && mr < size && mc >= 0 && mc < size && mat[mr][mc] === 1;
      raw[rowOff + 1 + x] = dark ? 0 : 255; // 8-bit grayscale: 0=black, 255=white
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(dim, 0);
  ihdr.writeUInt32BE(dim, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 0; // color type: grayscale
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    sig,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', deflateSync(raw, { level: 6 })),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

// Official NAPAS 247 IBFT VietQR (EMVCo TLV + CRC16-CCITT) — 100% local, 0 external dependency
const VN_BANK_BINS = {
  MB: '970422', MBBANK: '970422',
  VCB: '970436', VIETCOMBANK: '970436',
  TCB: '970407', TECHCOMBANK: '970407',
  ACB: '970416',
  BIDV: '970418',
  ICB: '970415', VTB: '970415', VIETINBANK: '970415',
  TPB: '970423', TPBANK: '970423',
  VPB: '970432', VPBANK: '970432',
  OCB: '970448',
  MSB: '970426',
  VIB: '970441',
  SHB: '970443',
  STB: '970403', SACOMBANK: '970403',
  HDB: '970437', HDBANK: '970437',
  EIB: '970431', EXIMBANK: '970431',
  LPB: '970449', LPBANK: '970449',
  SEAB: '970440', SEABANK: '970440',
  CAKE: '546034',
  TIMO: '963388',
  AGRI: '970405', AGRIBANK: '970405',
  KLB: '970452', KIENLONGBANK: '970452',
};

function tlv(tag, val) {
  const s = String(val ?? '');
  return `${tag}${String(s.length).padStart(2, '0')}${s}`;
}

function crc16Ccitt(str) {
  let crc = 0xffff;
  for (let i = 0; i < str.length; i++) {
    crc ^= str.charCodeAt(i) << 8;
    for (let b = 0; b < 8; b++) {
      crc = (crc & 0x8000) ? (((crc << 1) ^ 0x1021) & 0xffff) : ((crc << 1) & 0xffff);
    }
  }
  return crc.toString(16).toUpperCase().padStart(4, '0');
}

export function buildNapasVietQrPayload({ bankId, accountNo, amountVnd = 0, memo = '' }) {
  const rawBank = String(bankId || '').trim().toUpperCase();
  const bin = /^\d{6}$/.test(rawBank) ? rawBank : VN_BANK_BINS[rawBank];
  const acct = String(accountNo || '').trim().replace(/\s+/g, '');
  if (!bin || !acct) return '';
  const beneficiary = tlv('00', bin) + tlv('01', acct);
  const merchantAcc = tlv('00', 'A000000727') + tlv('01', beneficiary) + tlv('02', 'QRIBFTTA');
  const rawAmt = Number(amountVnd || 0);
  const amt = Number.isFinite(rawAmt) && rawAmt > 0 ? Math.min(999_999_999, Math.round(rawAmt)) : 0;
  const cleanMemo = String(memo || '').replace(/[^\x20-\x7E]/g, '').trim().slice(0, 50);
  const parts = [
    tlv('00', '01'),
    tlv('01', amt > 0 ? '12' : '11'),
    tlv('38', merchantAcc),
    tlv('53', '704'),
    amt > 0 ? tlv('54', String(amt)) : '',
    tlv('58', 'VN'),
    cleanMemo ? tlv('62', tlv('08', cleanMemo)) : '',
    '6304',
  ].join('');
  return parts + crc16Ccitt(parts);
}

export function makeVietQrSvgDataUrl(opts) {
  const payload = buildNapasVietQrPayload(opts);
  return payload ? makeQrSvgDataUrl(payload) : '';
}

export function makeVietQrPngBuffer(opts, scale = 10) {
  const payload = buildNapasVietQrPayload(opts);
  return payload ? makeQrPngBuffer(payload, scale) : null;
}
