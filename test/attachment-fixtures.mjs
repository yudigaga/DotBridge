import { deflateSync } from 'node:zlib';

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, bytes = Buffer.alloc(0)) {
  const tag = Buffer.from(type);
  const length = Buffer.alloc(4);
  const checksum = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length);
  checksum.writeUInt32BE(crc32(Buffer.concat([tag, bytes])));
  return Buffer.concat([length, tag, bytes, checksum]);
}

function fixturePng(width = 1, compression) {
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width);
  header.writeUInt32BE(width, 4);
  header[8] = 8;
  header[9] = 6;
  const row = Buffer.alloc(1 + 4 * width);
  row.fill(Buffer.from([0x24, 0x70, 0xa0, 0xff]), 1);
  const pixels = Buffer.concat(Array(width).fill(row));
  return Buffer.concat([
    Buffer.from('89504e470d0a1a0a', 'hex'),
    pngChunk('IHDR', header),
    pngChunk('IDAT', deflateSync(pixels, compression)),
    pngChunk('IEND'),
  ]);
}

export function directImageFixture(compression) {
  return { name: '合成直传图.png', mime: 'image/png', bytes: fixturePng(64, compression) };
}

export function fixturePdf(title = 'Synthetic attachment') {
  const page = `BT /F1 14 Tf 32 100 Td (${title}) Tj ET\n`;
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 240 140] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    `<< /Length ${Buffer.byteLength(page)} >>\nstream\n${page}endstream`,
  ];
  let document = '%PDF-1.4\n';
  const offsets = [];
  for (const [index, object] of objects.entries()) {
    offsets.push(Buffer.byteLength(document));
    document += `${index + 1} 0 obj\n${object}\nendobj\n`;
  }
  const xref = Buffer.byteLength(document);
  document += `xref\n0 ${offsets.length + 1}\n0000000000 65535 f \n`;
  document += offsets.map((offset) => `${String(offset).padStart(10, '0')} 00000 n \n`).join('');
  document += `trailer\n<< /Size ${offsets.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(document);
}

export function fixtureZip(text = Buffer.from('Synthetic attachment fixture\n')) {
  const filename = Buffer.from('sample.txt');
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50);
  local.writeUInt16LE(20, 4);
  local.writeUInt32LE(crc32(text), 14);
  local.writeUInt32LE(text.length, 18);
  local.writeUInt32LE(text.length, 22);
  local.writeUInt16LE(filename.length, 26);
  const folder = Buffer.alloc(46);
  folder.writeUInt32LE(0x02014b50);
  folder.writeUInt16LE(20, 4);
  folder.writeUInt16LE(20, 6);
  folder.writeUInt32LE(crc32(text), 16);
  folder.writeUInt32LE(text.length, 20);
  folder.writeUInt32LE(text.length, 24);
  folder.writeUInt16LE(filename.length, 28);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(folder.length + filename.length, 12);
  end.writeUInt32LE(local.length + filename.length + text.length, 16);
  return Buffer.concat([local, filename, text, folder, filename, end]);
}

export function attachmentFixtures() {
  return [
    { name: '合成像素.png', mime: 'image/png', bytes: fixturePng() },
    { name: '合成单页.pdf', mime: 'application/pdf', bytes: fixturePdf() },
    { name: '合成样本.zip', mime: 'application/zip', bytes: fixtureZip() },
  ];
}
