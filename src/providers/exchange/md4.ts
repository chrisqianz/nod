import { Buffer } from 'node:buffer';

const shift1 = [3, 7, 11, 19];
const shift2 = [3, 5, 9, 13];
const shift3 = [3, 9, 11, 15];

function rotate(value: number, count: number) {
  return (value << count) | (value >>> (32 - count));
}

function add(...values: number[]) {
  let total = 0;
  for (const value of values) total = (total + (value >>> 0)) >>> 0;
  return total;
}

export function md4(input: Uint8Array): Uint8Array {
  const message = Buffer.from(input);
  const bits = message.length * 8;
  const padded = Buffer.alloc((((message.length + 8) >> 6) + 1) << 6);
  message.copy(padded);
  padded[message.length] = 0x80;
  padded.writeUInt32LE(bits >>> 0, padded.length - 8);
  padded.writeUInt32LE(Math.floor(bits / 0x1_0000_0000), padded.length - 4);

  let a = 0x67452301;
  let b = 0xefcdab89;
  let c = 0x98badcfe;
  let d = 0x10325476;
  const x = new Array<number>(16);

  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let index = 0; index < 16; index++) x[index] = padded.readUInt32LE(offset + index * 4);
    const [aa, bb, cc, dd] = [a, b, c, d];
    const f = (p: number, q: number, r: number) => (p & q) | (~p & r);
    const g = (p: number, q: number, r: number) => (p & q) | (p & r) | (q & r);
    const h = (p: number, q: number, r: number) => p ^ q ^ r;

    for (let index = 0; index < 16; index += 4) {
      a = rotate(add(a, f(b, c, d), x[index]), shift1[0]);
      d = rotate(add(d, f(a, b, c), x[index + 1]), shift1[1]);
      c = rotate(add(c, f(d, a, b), x[index + 2]), shift1[2]);
      b = rotate(add(b, f(c, d, a), x[index + 3]), shift1[3]);
    }
    for (let index = 0; index < 4; index++) {
      a = rotate(add(a, g(b, c, d), x[index], 0x5a827999), shift2[0]);
      d = rotate(add(d, g(a, b, c), x[index + 4], 0x5a827999), shift2[1]);
      c = rotate(add(c, g(d, a, b), x[index + 8], 0x5a827999), shift2[2]);
      b = rotate(add(b, g(c, d, a), x[index + 12], 0x5a827999), shift2[3]);
    }
    for (const index of [0, 2, 1, 3]) {
      a = rotate(add(a, h(b, c, d), x[index], 0x6ed9eba1), shift3[0]);
      d = rotate(add(d, h(a, b, c), x[index + 8], 0x6ed9eba1), shift3[1]);
      c = rotate(add(c, h(d, a, b), x[index + 4], 0x6ed9eba1), shift3[2]);
      b = rotate(add(b, h(c, d, a), x[index + 12], 0x6ed9eba1), shift3[3]);
    }

    a = add(a, aa);
    b = add(b, bb);
    c = add(c, cc);
    d = add(d, dd);
  }

  const digest = Buffer.alloc(16);
  digest.writeUInt32LE(a, 0);
  digest.writeUInt32LE(b, 4);
  digest.writeUInt32LE(c, 8);
  digest.writeUInt32LE(d, 12);
  return digest;
}
