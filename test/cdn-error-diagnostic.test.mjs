import assert from 'node:assert/strict';
import test from 'node:test';
import { cdnErrorMessage } from '../offline/ilink/cdn-error-diagnostic.mjs';

test('keeps recognizable stage and provider code', () => {
  assert.deepEqual(cdnErrorMessage('read request body timeout; errcode=-5123'), {
    message: 'request body read timeout (code -5123)', messageRedacted: true,
  });
  assert.equal(cdnErrorMessage('request body write timed out').message, 'request body write timeout');
  assert.equal(cdnErrorMessage('ERR_UPLOAD_TIMEOUT').message, 'upload deadline exceeded (ERR_UPLOAD_TIMEOUT)');
  assert.equal(cdnErrorMessage('写入请求体超时').message, 'request body write timeout');
  assert.deepEqual(cdnErrorMessage('ECONNRESET'), { message: 'ECONNRESET' });
  assert.equal(cdnErrorMessage('502').message, 'code 502');
});

test('never includes URL, header values, raw text, signed names or control characters', () => {
  for (const value of [
    'read body timeout https://signed.example.invalid/path?token=private&errcode=4321',
    'read body timeout; Authorization: Bearer opaque error code 1234',
    'read body timeout; X-API-key=opaque ret=1234',
    'read body timeout; encrypt_query_param=opaque code 1234',
    'read body timeout\r\ncode 1234 Cookie: private',
    'read body timeout\u0000user-identity-and-secret',
  ]) {
    assert.deepEqual(cdnErrorMessage(value), {
      message: 'request body read timeout', messageRedacted: true,
    });
  }
});

test('omits missing header and redacts unrecognized or opaque input', () => {
  assert.equal(cdnErrorMessage(null), undefined);
  assert.equal(cdnErrorMessage(''), undefined);
  for (const value of [
    'unrecognized vendor detail', 'ret221456', '123456', 'code:1234567', 'code 12.34',
    'https://opaque.invalid/?code=515', 'e30.bearer.opaque', 'unknown '.repeat(8192) + 'timeout',
  ]) {
    assert.deepEqual(cdnErrorMessage(value), { message: '[redacted]', messageRedacted: true });
  }
});
