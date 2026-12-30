import { commonAttachmentType } from './attachment-types.mjs';

const utf8 = new TextDecoder('utf-8', { fatal: true });
const utf16le = new TextDecoder('utf-16le', { fatal: true });
const utf16be = new TextDecoder('utf-16be', { fatal: true });
const gb18030 = new TextDecoder('gb18030', { fatal: true });
const plainText = new Set(['.txt', '.md', '.csv', '.tsv', '.json', '.jsonl', '.ndjson', '.xml', '.yaml', '.yml', '.log']);
const signatures = [
  [['.jpg', '.jpeg'], ['ffd8ff']],
  [['.png'], ['89504e470d0a1a0a']],
  [['.gif'], ['474946383761', '474946383961']],
  [['.bmp'], ['424d']],
  [['.tif', '.tiff'], ['49492a00', '4d4d002a', '49492b00', '4d4d002b']],
  [['.doc', '.xls', '.ppt'], ['d0cf11e0a1b11ae1']],
  [['.rtf'], ['7b5c727466']],
  [['.rar'], ['526172211a0700', '526172211a070100']],
  [['.7z'], ['377abcaf271c']],
  [['.gz', '.tgz', '.tar.gz'], ['1f8b08']],
  [['.bz2', '.tar.bz2'], ['425a68']],
  [['.xz', '.tar.xz'], ['fd377a585a00']],
  [['.flac'], ['664c6143']],
  [['.ogg', '.oga', '.opus'], ['4f67675300']],
  [['.wma', '.wmv'], ['3026b2758e66cf11a6d900aa0062ce6c']],
  [['.mpg', '.mpeg'], ['000001ba', '000001b3']],
  [['.mkv', '.webm'], ['1a45dfa3']],
];
const byExtension = new Map(signatures.flatMap(([extensions, prefixes]) => extensions.map(
  extension => [extension, prefixes.map(prefix => Buffer.from(prefix, 'hex'))],
)));
const zipped = new Set(['.zip', '.docx', '.xlsx', '.pptx', '.odt', '.ods', '.odp']);
const riffType = new Map([['.webp', 'WEBP'], ['.wav', 'WAVE'], ['.avi', 'AVI ']]);
const heicBrands = new Set(['heic', 'heix', 'hevc', 'hevx', 'heim', 'heis']);
const heifBrands = new Set(['mif1', 'msf1']);
const avifBrands = new Set(['avif', 'avis']);
const bmffTypes = new Set(['.m4a', '.mp4', '.m4v', '.mov', '.3gp']);
const bmffBrands = new Set(['isom', 'iso2', 'iso4', 'iso5', 'iso6', 'iso8', 'mp41', 'mp42', 'avc1',
  'M4A ', 'M4V ', 'qt  ', 'dash']);
const leadingBoxes = new Set(['free', 'skip', 'wide', 'mdat']);

function mediaContainer(byteCount, read) {
  let offset = 0;
  for (let index = 0; index < 8 && offset + 8 <= byteCount; index++) {
    const bytes = read(offset, Math.min(byteCount - offset, 256));
    const type = bytes.toString('latin1', 4, 8);
    let size = bytes.readUInt32BE(0);
    let header = 8;
    if (size === 1 && bytes.length >= 16) {
      size = Number(bytes.readBigUInt64BE(8));
      header = 16;
    }
    if (!size) size = byteCount - offset;
    if (size < header || size > byteCount - offset) break;
    if (type === 'moov' && size > header + 8) return { brands: [], quickTime: true };
    if (type === 'ftyp' && size >= header + 8 && (size - header) % 4 === 0) {
      const start = header;
      const brands = [bytes.toString('latin1', start, start + 4)];
      for (let brand = start + 8; brand + 4 <= Math.min(size, bytes.length); brand += 4) {
        brands.push(bytes.toString('latin1', brand, brand + 4));
      }
      return { brands };
    }
    if (!leadingBoxes.has(type)) break;
    offset += size;
  }
  return { brands: [] };
}

function decode(decoder, bytes) {
  try {
    return decoder.decode(bytes);
  } catch { return null; }
}

export function decodeAttachmentText(type, bytes) {
  if (!plainText.has(type.extension)) return undefined;
  const bom = bytes.length >= 2 ? bytes.readUInt16BE(0) : 0;
  const text = bom === 0xfffe ? decode(utf16le, bytes) : bom === 0xfeff ? decode(utf16be, bytes)
    : decode(utf8, bytes) ?? decode(gb18030, bytes);
  return text?.trim() && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(text) ? text : null;
}

export function attachmentTextDecoders(type, prefix) {
  if (!plainText.has(type.extension)) return [];
  const bom = prefix.length >= 2 ? prefix.readUInt16BE(0) : 0;
  const encodings = bom === 0xfffe ? ['utf-16le'] : bom === 0xfeff ? ['utf-16be'] : ['utf-8', 'gb18030'];
  return encodings.map(encoding => new TextDecoder(encoding, { fatal: true }));
}

// Check the container without extracting it or reconstructing the original.
export function matchesAttachmentContent(type, bytes) {
  return matchesAttachmentReader(type, bytes.length, (offset, length) => bytes.subarray(offset, offset + length));
}

export function matchesAttachmentReader(type, byteCount, read) {
  const bytes = read(0, Math.min(byteCount, 512));
  const { extension } = type;
  const prefixes = byExtension.get(extension);
  if (prefixes) return bytes.length >= 4 && prefixes.some(prefix => bytes.subarray(0, prefix.length).equals(prefix));
  if (zipped.has(extension)) {
    return (bytes.length >= 30 && bytes.readUInt32LE(0) === 0x04034b50) ||
      (bytes.length >= 22 && bytes.readUInt32LE(0) === 0x06054b50);
  }
  if (riffType.has(extension)) {
    const riff = bytes.toString('latin1', 0, 4);
    return bytes.length >= 12 && (riff === 'RIFF' || (extension === '.wav' && ['RIFX', 'RF64', 'BW64'].includes(riff))) &&
      bytes.toString('latin1', 8, 12) === riffType.get(extension);
  }
  if (extension === '.pdf') return /^%PDF-[12]\.\d/u.test(bytes.toString('ascii', 0, 8));
  if (extension === '.tar') return bytes.length >= 512 && bytes.toString('latin1', 257, 262) === 'ustar';
  if (extension === '.mp3') {
    return bytes.length >= 4 && (bytes.toString('ascii', 0, 3) === 'ID3' ||
      (bytes[0] === 0xff && (bytes[1] & 0xe0) === 0xe0 && (bytes[1] & 0x06) !== 0));
  }
  if (extension === '.aac') {
    let offset = 0;
    if (bytes.length >= 10 && bytes.toString('ascii', 0, 3) === 'ID3') {
      const size = bytes.subarray(6, 10);
      if (size.some(byte => byte > 127)) return false;
      offset = 10 + size.reduce((total, byte) => total * 128 + byte, 0) + ((bytes[5] & 0x10) ? 10 : 0);
    }
    if (offset + 7 > byteCount) return false;
    const header = read(offset, 7);
    return header.toString('ascii', 0, 4) === 'ADIF' || (header[0] === 0xff && (header[1] & 0xf6) === 0xf0);
  }
  const { brands, quickTime } = mediaContainer(byteCount, read);
  if (extension === '.avif') return brands.some(brand => avifBrands.has(brand));
  if (extension === '.heic') return brands.some(brand => heicBrands.has(brand));
  if (extension === '.heif') return brands.some(brand => heifBrands.has(brand) || heicBrands.has(brand));
  return bmffTypes.has(extension) && ((extension === '.mov' && quickTime) ||
    brands.some(brand => bmffBrands.has(brand) || /^3g[pe2s][0-9a-z]$/u.test(brand)));
}

const originalImageNames = ['image.jpg', 'image.png', 'image.gif', 'image.webp', 'image.bmp', 'image.tif',
  'image.avif', 'image.heic', 'image.heif'];

export function ownerImageName(bytes) {
  return originalImageNames.find(name => matchesAttachmentContent(commonAttachmentType(name), bytes)) ?? null;
}

// A shared ISO container brand alone cannot distinguish a video from an audio attachment.
export function isNativeMp4(byteCount, read) {
  const { brands } = mediaContainer(byteCount, read);
  if (!brands.some(brand => bmffBrands.has(brand) && brand !== 'M4A ' && brand !== 'qt  ')) return false;
  const path = ['moov', 'trak', 'mdia', 'hdlr'];
  let remaining = 4096;
  function containsTrack(offset, end, depth) {
    while (offset + 8 <= end && remaining-- > 0) {
      const box = read(offset, Math.min(end - offset, 28));
      let size = box.readUInt32BE(0);
      const header = size === 1 ? 16 : 8;
      if (box.length < header) return false;
      if (size === 1) size = Number(box.readBigUInt64BE(8));
      else if (size === 0) size = end - offset;
      if (size < header || size > end - offset) return false;
      if (box.toString('latin1', 4, 8) === path[depth]) {
        if (depth === path.length - 1) {
          if (size >= header + 12 && box.toString('latin1', header + 8, header + 12) === 'vide') return true;
        } else if (containsTrack(offset + header, offset + size, depth + 1)) return true;
      }
      offset += size;
    }
    return false;
  }
  return containsTrack(0, byteCount, 0);
}
