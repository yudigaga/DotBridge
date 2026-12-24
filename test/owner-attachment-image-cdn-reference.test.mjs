import assert from 'node:assert/strict';
import { createCipheriv } from 'node:crypto';
import test from 'node:test';

import { createIlinkFileTransport } from '../offline/ilink/file-transport.mjs';

const base = 'https://novac2c.cdn.weixin.qq.com/c2c/download';
const locator = 'image+/fixture';
const providerUrl = `${base}?ticket=fixture%2B%2F&encrypted_query_param=image%2B%2Ffixture&v=1`;
const key = Buffer.alloc(16, 3);
const original = Buffer.from('89504e470d0a1a0a0000000d4948445200000001000000010802000000', 'hex');
const cipher = createCipheriv('aes-128-ecb', key, null);
const ciphertext = Buffer.concat([cipher.update(original), cipher.final()]);
const owner = { ownerNativeImage: true };

function image(full_url, encrypt_query_param) {
  return { type: 2, image_item: { mid_size: original.length, media: {
    full_url, encrypt_query_param, aes_key: key.toString('base64'), encrypt_type: 1,
  } } };
}

test('owner image downloads use the full provider URL without rewriting its parameters', async () => {
  const requested = [];
  const transport = createIlinkFileTransport({ request: async (url, options) => {
    requested.push(url.href);
    assert.equal(options.credentials, 'omit');
    assert.equal(options.redirect, 'manual');
    return new Response(ciphertext);
  } });
  assert.deepEqual(await transport.download(image(providerUrl, locator), owner), original);
  assert.deepEqual(await transport.download(image(providerUrl), owner), original);
  assert.deepEqual(requested, [providerUrl, providerUrl]);
});

test('owner images reject unrelated URLs and inconsistent provider references before requesting bytes', async () => {
  let requested = 0;
  const transport = createIlinkFileTransport({ request: async () => { requested++; return new Response(ciphertext); } });
  for (const url of [providerUrl.replace('novac2c.cdn.weixin.qq.com', 'example.invalid'),
    providerUrl.replace('/c2c/download?', '/c2c/other?'), providerUrl + '#fragment',
    providerUrl + '&%74icket=duplicate', providerUrl + '&encrypted_query_param=duplicate',
    `${base}?ticket=fixture`, providerUrl + "&extra='" ]) {
    await assert.rejects(transport.download(image(url, locator), owner), { message: 'attachment_url_rejected' });
  }
  await assert.rejects(transport.download(image(providerUrl, 'other-reference'), owner),
    { message: 'attachment_url_rejected' });
  const strict = image(providerUrl, locator);
  strict.image_item.mid_size = ciphertext.length;
  await assert.rejects(transport.download(strict), { message: 'attachment_url_rejected' });
  assert.equal(requested, 0);
});

test('the owner image extension keeps response-origin and redirect checks', async () => {
  const redirect = createIlinkFileTransport({ request: async () => Response.redirect('https://example.invalid') });
  await assert.rejects(redirect.download(image(providerUrl, locator), owner),
    { message: 'attachment_provider_rejected' });
  const changed = createIlinkFileTransport({ request: async () => {
    const response = new Response(ciphertext);
    Object.defineProperty(response, 'url', { value: `${base}?encrypted_query_param=other` });
    return response;
  } });
  await assert.rejects(changed.download(image(providerUrl, locator), owner),
    { message: 'attachment_provider_rejected' });
});
