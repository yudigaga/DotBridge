import assert from 'node:assert/strict';
import test from 'node:test';
import { strToU8, Zip, ZipDeflate, zipSync } from 'fflate';
import { extractQuotedZipContext } from '../host/attachment-handoff-zip.mjs';

const sha256 = 'a'.repeat(64);
const metadata = { name: 'sample.zip', mimeType: 'application/zip', sha256 };
const unavailable = { status: 'unavailable', sha256 };

test('reads deflated UTF-8 logs and stored text without TextDecoder', () => {
  const text = '首尔日志：已收到附件 🎯\n';
  const bytes = zipSync({ '目录/运行.log': strToU8(text), 'README.txt': [strToU8('context only'), { level: 0 }] });
  const decoder = globalThis.TextDecoder;
  let result;
  try {
    globalThis.TextDecoder = undefined;
    result = extractQuotedZipContext(bytes, metadata);
  } finally {
    globalThis.TextDecoder = decoder;
  }
  assert.deepEqual(result, { status: 'ready', sha256, entries: [
    { name: '目录/运行.log', text, truncated: false },
    { name: 'README.txt', text: 'context only', truncated: false },
  ] });
});

test('handles streaming ZIP data descriptors and keeps a complete UTF-8 tail line', () => {
  const chunks = [];
  const archive = new Zip((error, chunk) => {
    if (error) throw error;
    chunks.push(chunk);
  });
  const log = new ZipDeflate('app.log');
  archive.add(log);
  const text = '误'.repeat(900) + '\n应用崩溃：已保存 🎯';
  log.push(strToU8(text), true);
  archive.end();

  const result = extractQuotedZipContext(Buffer.concat(chunks), metadata);
  assert.deepEqual(result, { status: 'ready', sha256, entries: [
    { name: 'app.log', text: '应用崩溃：已保存 🎯', truncated: true },
  ] });
});

test('bounds long log output to a tail of complete lines', () => {
  const bytes = zipSync({ 'run.log': strToU8('iteration\n'.repeat(400) + 'latest crash\n') });
  const result = extractQuotedZipContext(bytes, metadata);
  assert.equal(result.status, 'ready');
  assert.equal(result.entries.length, 1);
  assert.equal(result.entries[0].truncated, true);
  assert.match(result.entries[0].text, /^(?:iteration\n)+latest crash\n$/u);
  assert.ok(Buffer.byteLength(result.entries[0].text) <= 2048);
});

test('omits binary, unsafe paths and credential material and redacts credential lines', () => {
  const bytes = zipSync({
    '../escaped.log': strToU8('wrong file'),
    'session/token.log': strToU8('should not appear'),
    'binary.log': Uint8Array.of(0, 1, 2),
    'malformed.log': Uint8Array.of(0xc0, 0x80),
    'result.log': strToU8('connected\naccess_token=synthetic-hidden\nAuthorization: Bearer synthetic-hidden\nretry expected\n'),
    'notes.json': strToU8('not an allowed log entry'),
  });
  assert.deepEqual(extractQuotedZipContext(bytes, metadata), { status: 'ready', sha256, entries: [
    { name: 'result.log', text: 'connected\n[skip]\n[skip]\nretry expected\n', truncated: false },
  ] });
});

test('enforces member and expanded limits, including actual output beyond a claimed size', () => {
  const large = new Uint8Array(4 * 1024 * 1024 + 1).fill(0x61);
  assert.deepEqual(extractQuotedZipContext(zipSync({ 'large.log': large }), metadata), unavailable);
  const many = Object.fromEntries(Array.from({ length: 257 }, (_, i) => [`${i}.log`, strToU8('x')]));
  assert.deepEqual(extractQuotedZipContext(zipSync(many), metadata), unavailable);

  const badLength = zipSync({ 'ordinary.log': strToU8('normal log\n'.repeat(256)) });
  const view = new DataView(badLength.buffer, badLength.byteOffset, badLength.byteLength);
  const central = view.getUint32(view.byteLength - 22 + 16, true);
  view.setUint32(central + 24, 2, true);
  view.setUint32(22, 2, true);
  assert.deepEqual(extractQuotedZipContext(badLength, metadata), unavailable);
});

test('rejects malformed ZIP records and inconsistent CRC', () => {
  const bytes = zipSync({ 'run.log': strToU8('one line') });
  assert.deepEqual(extractQuotedZipContext(bytes.subarray(0, -1), metadata), unavailable);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const central = view.getUint32(view.byteLength - 22 + 16, true);
  view.setUint32(central + 16, 0, true);
  view.setUint32(14, 0, true);
  assert.deepEqual(extractQuotedZipContext(bytes, metadata), unavailable);
});
