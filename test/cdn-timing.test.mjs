import assert from 'node:assert/strict';
import { channel } from 'node:diagnostics_channel';
import { createServer } from 'node:http';
import test from 'node:test';
import { createIlinkFileTransport } from '../offline/ilink/file-transport.mjs';

test('correlates concurrent CDN uploads and distinguishes an unsent response', { timeout: 10_000 }, async t => {
  const bodyLength = 2_801_845;
  const bytes = Buffer.alloc(bodyLength);
  Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex').copy(bytes);
  const names = { success: 'fixture-success-locator', stall: 'fixture-stall-locator' };
  const taskId = 'c'.repeat(32);
  const encryptedParam = 'fixture-private-cdn-response';
  const { promise: stallBody, resolve: stallBodyReceived } = Promise.withResolvers();
  const received = new Map();
  const server = createServer(async (request, response) => {
    const url = new URL(request.url, 'http://127.0.0.1');
    let count = 0;
    for await (const chunk of request) count += chunk.length;
    const label = url.searchParams.get('encrypted_query_param');
    received.set(label, count);
    if (label === names.stall) stallBodyReceived(count);
    else response.writeHead(200, { 'x-encrypted-param': encryptedParam }).end();
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => {
    server.close(resolve);
    server.closeAllConnections();
  }));

  const nativeRequests = [];
  const transport = createIlinkFileTransport({ async request(url, options) {
    if (url.pathname === '/ilink/bot/getuploadurl') {
      const { filekey, to_user_id: target } = JSON.parse(options.body);
      const locator = names[target];
      return Response.json({ upload_full_url: `https://novac2c.cdn.weixin.qq.com/c2c/upload?encrypted_query_param=${locator}&filekey=${filekey}&taskid=${taskId}` });
    }
    if (url.pathname === '/c2c/upload') {
      const response = await fetch(`http://127.0.0.1:${server.address().port}${url.pathname}${url.search}`, options);
      return new Response(response.body, { status: response.status, headers: response.headers });
    }
    assert.equal(url.pathname, '/ilink/bot/sendmessage');
    nativeRequests.push(JSON.parse(options.body).msg.to_user_id);
    return Response.json({ ret: 0, message_id: '981' });
  }});
  const events = { success: [], stall: [] };
  const channels = ['undici:request:create', 'undici:client:sendHeaders', 'undici:request:bodySent', 'undici:request:headers'];
  const subscribers = channels.map(name => channel(name).hasSubscribers);
  const abort = new AbortController();
  const attempt = label => transport.sendImage({
    botToken: 'fixture-bot-token', contextToken: 'fixture-context-token', toUserId: label,
    bytes, clientId: 'fixture-client-id', stillAuthorized: () => true,
    signal: label === 'stall' ? abort.signal : undefined,
    diagnostic: item => events[label].push(item),
  });
  const success = attempt('success');
  const stalled = attempt('stall');
  try {
    assert.equal(await stallBody, 2_801_856);
  } finally {
    abort.abort(new DOMException('Fixture response deadline', 'TimeoutError'));
  }
  assert.deepEqual(await success, { outcome: 'submitted' });
  assert.deepEqual(await stalled, { outcome: 'rejected' });
  assert.equal(received.get(names.success), 2_801_856);
  assert.deepEqual(nativeRequests, ['success']);

  const cdn = (outcome, code, status) => ({ stage: 'attachment_cdn_upload', outcome, code,
    ...(status === undefined ? {} : { httpStatus: status }) });
  const localWrite = [cdn('progress', 'upload_socket_ready'), cdn('progress', 'upload_body_queued')];
  assert.deepEqual(events.success.filter(row => row.stage === 'attachment_cdn_upload'), [
    ...localWrite, cdn('progress', 'upload_response_headers', 200), cdn('ready', 'encrypted_upload_ready'),
  ]);
  assert.deepEqual(events.stall.filter(row => row.stage === 'attachment_cdn_upload'), [
    ...localWrite, cdn('rejected', 'timeout'),
  ]);
  assert.deepEqual(channels.map(name => channel(name).hasSubscribers), subscribers);
});
