import { Inflate } from 'fflate/browser';

const miB = 1024 * 1024;
const maxArchiveBytes = 10 * miB;
const maxMembers = 256;
const maxMemberBytes = 4 * miB;
const maxExpandedBytes = 8 * miB;
const maxCompressedBytes = 4 * miB;
const maxExcerptBytes = 2048;
const maxExcerpts = 4;
const digest = /^[a-f0-9]{64}$/u;
const logName = /\.(?:log|txt|jsonl|ndjson)$/iu;
const credentialName = /(?:^|[. _/-])(?:env|netrc|id(?:[_-])(?:rsa|ecdsa|ed25519)|private[_-]?key|keystore|passwords?|credentials?|secrets?|tokens?)(?:$|[. _/-])/iu;
const credentialLine = /\b(?:authorization|password|passwd|(?:client[ _-]?)?secret|credential|(?:access[ _-]?|refresh[ _-]?|bot[ _-]?|api[ _-]?)?token|(?:api|access|signing|private)[ _-]?key|cookie|session[ _-]?id)\b\s*["']?\s*[:=]|\b(?:bearer|basic)\s+[a-z0-9+/_=-]+/iu;
const crcTable = Uint32Array.from({ length: 256 }, (_, value) => {
  for (let bit = 0; bit < 8; bit++) value = (value >>> 1) ^ ((value & 1) ? 0xedb88320 : 0);
  return value;
});

function utf8(bytes) {
  let encoded = '';
  for (const byte of bytes) encoded += '%' + byte.toString(16).padStart(2, '0');
  try { return decodeURIComponent(encoded); }
  catch { return null; }
}

function zipError() {
  return new Error('Unsupported or invalid ZIP');
}

function centralEnd(view) {
  const last = view.byteLength - 22;
  for (let at = last; at >= Math.max(0, last - 0xffff); at--) {
    if (view.getUint32(at, true) === 0x06054b50 && at + 22 + view.getUint16(at + 20, true) === view.byteLength) return at;
  }
  throw zipError();
}

function localMember(view, bytes, entry, centralStart) {
  const { local, compressed, expanded, flags, method, crc, rawName } = entry;
  if (local + 30 > centralStart || view.getUint32(local, true) !== 0x04034b50 ||
      view.getUint16(local + 6, true) !== flags || view.getUint16(local + 8, true) !== method ||
      view.getUint16(local + 26, true) !== rawName.length) throw zipError();
  const start = local + 30 + rawName.length + view.getUint16(local + 28, true);
  const end = start + compressed;
  if (end > centralStart || !rawName.every((byte, i) => byte === bytes[local + 30 + i])) throw zipError();

  const descriptor = (flags & 8) !== 0;
  const localFields = [view.getUint32(local + 14, true), view.getUint32(local + 18, true), view.getUint32(local + 22, true)];
  const fields = [crc, compressed, expanded];
  if (localFields.some((value, index) => value !== fields[index] && (!descriptor || value !== 0))) throw zipError();
  if (!descriptor) return { start, end, recordEnd: end };

  const matchesDescriptor = at => at + 12 <= centralStart && fields.every((value, index) => view.getUint32(at + index * 4, true) === value);
  if (end + 16 <= centralStart && view.getUint32(end, true) === 0x08074b50 && matchesDescriptor(end + 4)) {
    return { start, end, recordEnd: end + 16 };
  }
  if (matchesDescriptor(end)) return { start, end, recordEnd: end + 12 };
  throw zipError();
}

function listMembers(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const end = centralEnd(view);
  const memberCount = view.getUint16(end + 10, true);
  const centralLength = view.getUint32(end + 12, true);
  const centralStart = view.getUint32(end + 16, true);
  if (view.getUint16(end + 4, true) !== 0 || view.getUint16(end + 6, true) !== 0 ||
      view.getUint16(end + 8, true) !== memberCount || memberCount === 0 || memberCount > maxMembers ||
      centralStart + centralLength !== end) throw zipError();

  const members = [];
  let at = centralStart;
  for (let index = 0; index < memberCount; index++) {
    if (at + 46 > end || view.getUint32(at, true) !== 0x02014b50 || view.getUint16(at + 34, true) !== 0) throw zipError();
    const nameLength = view.getUint16(at + 28, true);
    const next = at + 46 + nameLength + view.getUint16(at + 30, true) + view.getUint16(at + 32, true);
    if (nameLength === 0 || next > end) throw zipError();
    const entry = {
      rawName: bytes.subarray(at + 46, at + 46 + nameLength),
      compressed: view.getUint32(at + 20, true), expanded: view.getUint32(at + 24, true),
      local: view.getUint32(at + 42, true), flags: view.getUint16(at + 8, true),
      method: view.getUint16(at + 10, true), crc: view.getUint32(at + 16, true),
      attributes: view.getUint32(at + 38, true),
    };
    members.push({ ...entry, ...localMember(view, bytes, entry, centralStart) });
    at = next;
  }

  if (at !== end) throw zipError();
  const byOffset = members.toSorted((a, b) => a.local - b.local);
  if (byOffset[0].local !== 0 || byOffset.some((member, index) => index > 0 && member.local < byOffset[index - 1].recordEnd)) throw zipError();
  return members;
}

function memberName(member) {
  const fileType = member.attributes >>> 28;
  if ((fileType !== 0 && fileType !== 8) || (member.attributes & 16) !== 0 ||
      (member.flags & ~0x080e) !== 0 || (member.method !== 0 && member.method !== 8) ||
      member.expanded === 0 || member.rawName.length > 240) return null;
  const name = utf8(member.rawName);
  if (!name || /[\\:\p{C}]/u.test(name) || name.split('/').some(part => !part || part === '.' || part === '..') ||
      !logName.test(name) || credentialName.test(name)) return null;
  return name;
}

function readExcerpt(bytes, member) {
  const compressed = bytes.subarray(member.start, member.end);
  const tail = new Uint8Array(Math.min(member.expanded, maxExcerptBytes + 1));
  let expanded = 0;
  let crc = 0xffffffff;
  let binary = false;

  function accept(chunk) {
    if (expanded + chunk.length > member.expanded) throw zipError();
    const retained = chunk.subarray(Math.max(0, chunk.length - tail.length));
    const start = (expanded + chunk.length - retained.length) % tail.length;
    const first = retained.subarray(0, tail.length - start);
    tail.set(first, start);
    tail.set(retained.subarray(first.length));
    for (const byte of chunk) {
      crc = (crc >>> 8) ^ crcTable[(crc ^ byte) & 0xff];
      if ((byte < 32 && byte !== 9 && byte !== 10 && byte !== 13) || byte === 127) binary = true;
    }
    expanded += chunk.length;
  }

  if (member.method === 0) {
    accept(compressed);
  } else {
    if (!compressed.length) throw zipError();
    const stream = new Inflate(accept);
    // A push can expand before its callback runs. Small pushes cap that intermediate work.
    for (let at = 0; at < compressed.length; at += 1024) {
      const end = Math.min(at + 1024, compressed.length);
      stream.push(compressed.subarray(at, end), end === compressed.length);
    }
  }
  if (expanded !== member.expanded || ((crc ^ 0xffffffff) >>> 0) !== member.crc) throw zipError();
  if (binary) return null;

  const truncated = expanded > maxExcerptBytes;
  const wrappedAt = expanded % tail.length;
  const sample = wrappedAt === 0 ? tail : new Uint8Array(tail.length);
  if (wrappedAt !== 0) {
    sample.set(tail.subarray(wrappedAt));
    sample.set(tail.subarray(0, wrappedAt), tail.length - wrappedAt);
  }
  let start = Number(truncated);
  if (truncated && sample[0] !== 10) {
    const lineBreak = sample.indexOf(10, start);
    if (lineBreak === -1) return null;
    start = lineBreak + 1;
  }
  let text = utf8(sample.subarray(start));
  if (!text || /[\u0080-\u009f]/u.test(text) || /-----BEGIN [^-\r\n]*PRIVATE KEY-----/iu.test(text)) return null;
  text = text.split(/\r?\n/u).map(line => credentialLine.test(line) ? '[skip]' : line).join('\n');
  return text.trim() ? { text, truncated } : null;
}

export function extractQuotedZipContext(bytes, { name, mimeType, sha256 } = {}) {
  const unavailable = { status: 'unavailable', sha256: typeof sha256 === 'string' && digest.test(sha256) ? sha256 : null };
  if (!(bytes instanceof Uint8Array) || bytes.length < 22 || bytes.length > maxArchiveBytes ||
      typeof name !== 'string' || !/\.zip$/iu.test(name) || mimeType !== 'application/zip' || !unavailable.sha256) return unavailable;

  try {
    const members = listMembers(bytes);
    const entries = [];
    const seen = new Set();
    let compressedBudget = maxCompressedBytes;
    let expandedBudget = maxExpandedBytes;
    for (const member of members) {
      const entryName = memberName(member);
      if (!entryName || seen.has(entryName) || member.compressed > compressedBudget || member.expanded > maxMemberBytes ||
          member.expanded > expandedBudget) continue;
      seen.add(entryName);
      compressedBudget -= member.compressed;
      expandedBudget -= member.expanded;
      const excerpt = readExcerpt(bytes, member);
      if (!excerpt) continue;
      entries.push({ name: entryName, ...excerpt });
      if (entries.length === maxExcerpts) break;
    }
    return entries.length ? { status: 'ready', sha256, entries } : unavailable;
  } catch {
    return unavailable;
  }
}
