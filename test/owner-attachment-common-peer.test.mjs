import assert from 'node:assert/strict';
import { createCipheriv, createHash, randomUUID } from 'node:crypto';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';

import { openAttachmentGray } from '../offline/ilink/attachment-gray.mjs';
import { ownerAttachmentBindingKey } from '../offline/ilink/personal-file-bridge.mjs';
import { ownerPeerBinding } from '../wechat/scope.js';

const now = 1_800_000_000_000;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const zip = Buffer.from('504b0506000000000000000000000000000000000000', 'hex');
const webp = Buffer.from('RIFF\u0010\0\0\0WEBPVP8 \x04\0\0\0test', 'latin1');
const mp4 = Buffer.from('\0\0\0\x08free\0\0\0\x18ftypisom\0\0\0\0mp42isom', 'latin1');
const wav = Buffer.from('524946580000002657415645666d7420000000100001000100001f4000003e800002001064617461000000020000', 'hex');

test('the owner media bridge stages common files, classifies originals, and serves exact bytes in its live scope', async t => {
  const parent = await realpath(tmpdir());
  const directory = await mkdtemp(join(parent, 'dotbridge-common-'));
  const pairing = { pairingId: randomUUID(), botId: 'fixture-bot', scannerId: 'fixture-owner', botToken: 'fixture-token' };
  const binding = ownerPeerBinding({ accountId: pairing.botId, botId: pairing.botId, senderId: pairing.scannerId });
  const subscriptionId = 'sub_' + 'a'.repeat(64);
  const bindingKey = ownerAttachmentBindingKey(pairing);
  await writeFile(join(directory, 'owner-files.json'), JSON.stringify({
    startsAt: now - 2000, subscriptionId, bindingKey,
  }), { mode: 0o600 });
  const gray = openAttachmentGray({ directory, loadBinding: () => pairing, now: () => now });
  t.after(async () => {
    gray?.close();
    assert.equal(dirname(await realpath(directory)), parent);
    await rm(directory, { recursive: true, force: true });
  });
  assert.ok(gray);
  const read = gray.channel;
  const published = [];
  const key = Buffer.alloc(16, 1);
  const media = { encrypt_query_param: 'fixture-download', aes_key: Buffer.from(key.toString('hex')).toString('base64'), encrypt_type: 1 };
  let ciphertext;
  let downloads = 0;
  const intake = gray.createIntake({
    request: async () => { downloads++; return new Response(ciphertext); },
    classifyAttachment: true,
    publish: async value => { published.push(value); return true; },
  });
  let messageId = 320;
  let subscription = subscriptionId;
  async function receive(name, bytes, { image = false, sender = pairing.scannerId } = {}) {
    const cipher = createCipheriv('aes-128-ecb', key, null);
    ciphertext = Buffer.concat([cipher.update(bytes), cipher.final()]);
    const item = image ? { type: 2, image_item: { media, mid_size: ciphertext.length } } : {
      type: 4, file_item: { file_name: name, len: String(bytes.length), media,
        md5: createHash('md5').update(bytes).digest('hex') },
    };
    return intake.receive({ message_id: String(messageId++), message_type: 1, from_user_id: sender,
      to_user_id: pairing.botId, create_time_ms: now - 1000, item_list: [item] }, {
      startedAt: now - 2000, pairingId: pairing.pairingId, readActiveSubscription: () => subscription,
    });
  }

  const originals = [
    ['数据表.xlsx', zip, 'file', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
    ['运行.LOG', Buffer.from('验收日志\n'), 'archive', 'text/plain'],
    ['设备日志.log', Buffer.from('d6d0cec40a', 'hex'), 'archive', 'text/plain'],
    ['行程.csv', Buffer.from('\ufeff日期,地点\n', 'utf16le'), 'file', 'text/csv'],
    ['图表.WEBP', webp, 'image', 'image/webp'],
    ['image.webp', webp, 'image', 'image/webp', true],
    ['录像.mp4', mp4, 'file', 'video/mp4'],
    ['录音.wav', wav, 'file', 'audio/wav'],
  ];
  for (const [name, bytes, kind, mimeType, image] of originals) {
    const sourceId = String(messageId);
    assert.deepEqual(await receive(name, bytes, { image }), { outcome: 'published' });
    const { attachmentId, attachmentKind } = published.at(-1);
    assert.equal(attachmentKind, kind);
    const args = { attachmentId, binding, subscriptionId, grantId: 'synthetic-grant', stillAuthorized: () => true };
    assert.equal(await read.verifyInbound(args), true);
    assert.equal(await gray.resolveAttachmentReference({ binding, sourceId, subscriptionId }), attachmentId);
    const { expiresAt, ...description } = await read.describeInbound(args);
    assert.deepEqual(description, { name, sha256: sha256(bytes), byteCount: bytes.length });
    assert.ok(Number.isSafeInteger(expiresAt) && expiresAt > now);
    assert.equal(await read.describeInbound({ ...args, stillAuthorized: () => false }), null);
    const chunk = await read.readAttachmentChunk({ ...args, offset: 0, expectedSha256: sha256(bytes) });
    assert.deepEqual(chunk.structuredContent,
      { attachmentId, name, sha256: sha256(bytes), byteCount: bytes.length, mimeType, offset: 0, nextOffset: null });
    assert.deepEqual(Buffer.from(chunk.content[0].resource.blob, 'base64'), bytes);
    assert.equal((await read.readAttachmentChunk({ ...args, offset: 0, expectedSha256: null,
      stillAuthorized: () => false })).isError, true);
  }
  assert.equal(downloads, originals.length);
  await receive('假图片.webp', mp4);
  await receive('credentials.csv', Buffer.from('a,b\n'));
  await receive('表格.csv', Buffer.from('password=fixture-value\n'));
  await receive('表格.csv', Buffer.from('\ufeffpassword=fixture-value\n', 'utf16le'));
  await receive('工具.exe', Buffer.from('MZ'));
  await receive('表格.csv', Buffer.from('a,b\n'), { sender: 'other-sender' });
  subscription = 'sub_' + 'b'.repeat(64);
  await receive('表格.csv', Buffer.from('a,b\n'));
  assert.equal(published.length, originals.length);
  assert.equal(downloads, originals.length + 3);
});
