// Draws the app icon, so the repository holds no binary images: a black rounded square with
// the PAI mark, the same one as the menu bar item. Writes a PNG with nothing but zlib.
import { deflateSync } from 'node:zlib';
import { BOX, inMark } from '../mark.mjs';

/** The mark's box takes this share of the square's side, as in the brand's own icon (26 of 32). */
const MARK_SHARE = 0.8125;

const crcTable = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

function crc32(bytes) {
  let c = 0xffffffff;
  for (const b of bytes) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const out = Buffer.alloc(body.length + 8);
  out.writeUInt32BE(data.length, 0);
  body.copy(out, 4);
  out.writeUInt32BE(crc32(body), body.length + 4);
  return out;
}

/** An RGBA PNG. `pixel(x, y)` returns [r, g, b, a], each 0 to 255. */
export function png(size, pixel) {
  const raw = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y += 1) {
    const row = y * (size * 4 + 1);
    for (let x = 0; x < size; x += 1) raw.set(pixel(x, y), row + 1 + x * 4);
  }
  const header = Buffer.alloc(13);
  header.writeUInt32BE(size, 0);
  header.writeUInt32BE(size, 4);
  header.set([8, 6, 0, 0, 0], 8);
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', header), chunk('IDAT', deflateSync(raw, { level: 9 })), chunk('IEND', Buffer.alloc(0))]);
}

/** The app icon at `size` pixels. Proportions follow the macOS icon grid: the shape fills 824 of 1024. */
export function appIcon(size = 1024) {
  const unit = size / 1024;
  const half = 412 * unit;
  const radius = 185 * unit;
  const centre = size / 2;
  const samples = 3;
  // 0: outside the shape, 1: the black square, 2: the white mark.
  const at = (px, py) => {
    const dx = Math.abs(px - centre);
    const dy = Math.abs(py - centre);
    if (dx > half || dy > half) return 0;
    const cx = Math.max(dx - (half - radius), 0);
    const cy = Math.max(dy - (half - radius), 0);
    if (Math.hypot(cx, cy) > radius) return 0;
    const perUnit = (MARK_SHARE * 2 * half) / BOX;
    return inMark((px - centre) / perUnit, (py - centre) / perUnit) ? 2 : 1;
  };
  return png(size, (x, y) => {
    let inside = 0;
    let mark = 0;
    for (let sy = 0; sy < samples; sy += 1) {
      for (let sx = 0; sx < samples; sx += 1) {
        const kind = at(x + (sx + 0.5) / samples, y + (sy + 0.5) / samples);
        if (kind > 0) inside += 1;
        if (kind === 2) mark += 1;
      }
    }
    const total = samples * samples;
    const white = inside === 0 ? 0 : Math.round((mark / inside) * 245);
    return [white, white, white === 0 ? 0 : white + 2, Math.round((inside / total) * 255)];
  });
}
