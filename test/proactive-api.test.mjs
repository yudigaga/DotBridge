import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, unlink, writeFile } from 'node:fs/promises';
import { request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createStandalone } from '../runtime/server.mjs';
import { createOAuthKV } from '../runtime/kv.mjs';
import { ownerPeerBinding } from '../wechat/scope.js';

const origin = 'https://dotbridge.test';
const redirect = 'https://oauth-client.test/callback';
const resource = origin + '/mcp';
const oldScopes = ['personal:subscribe', 'personal:reply'];
const proactiveScope = 'personal:proactive';
const queue = 'queue_personal_proactive';
const status = 'get_personal_proactive_status';
const key = () => randomBytes(32).toString('base64url');
const binding = { accountId: 'fixture-bot', botId: 'fixture-bot', senderId: 'fixture-owner' };
const bindingFingerprint = createHash('sha256').update(JSON.stringify([randomUUID(), ownerPeerBinding(binding)])).digest('hex');

async function certificate(directory) {
  const git = 'C:/Program Files/Git/usr/bin/openssl.exe';
  const program = process.env.OPENSSL ?? (process.platform === 'win32' && existsSync(git) ? git : 'openssl');
  const privateKey = join(directory, 'local-key.pem');
  const cert = join(directory, 'local-cert.pem');
  execFileSync(program, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=dotbridge.test',
    '-addext', 'subjectAltName=DNS:dotbridge.test', '-keyout', privateKey, '-out', cert], { stdio: 'ignore' });
  return { key: await readFile(privateKey), cert: await readFile(cert) };
}

function loopback(port, cert) {
  return (path, { method = 'GET', body, headers = {} } = {}) => new Promise((resolve, reject) => {
    const req = request({ hostname: '127.0.0.1', port, path, servername: 'dotbridge.test',
      ca: cert, method, headers: { Host: 'dotbridge.test', ...headers }, agent: false }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('error', reject);
      res.on('end', () => resolve(new Response(chunks.length ? Buffer.concat(chunks) : null,
        { status: res.statusCode, headers: res.headers })));
    });
    req.on('error', reject);
    req.end(body);
  });
}

const authHeader = (token) => token ? { Authorization: 'Bearer ' + token } : {};
function post(data, token) {
  return { method: 'POST', headers: { 'Content-Type': 'application/json', ...authHeader(token) },
    body: JSON.stringify(data) };
}

async function issue(fetcher, ownerKey, scope, clientId) {
  if (!clientId) {
    const registration = await fetcher('/oauth/register', post({
      redirect_uris: [redirect], token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'],
    }));
    assert.equal(registration.status, 201);
    clientId = (await registration.json()).client_id;
  }
  const verifier = key();
  const params = { response_type: 'code', client_id: clientId, redirect_uri: redirect, resource,
    code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', state: randomUUID() };
  if (scope !== undefined) params.scope = scope;
  const consent = await fetcher('/authorize?' + new URLSearchParams(params));
  assert.equal(consent.status, 200);
  const html = await consent.text();
  const handle = html.match(/name="handle" value="([^"]+)"/u)?.[1];
  assert.ok(handle);
  const form = (path, values, headers, endpoint = fetcher) => endpoint(path, { method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...headers },
    body: new URLSearchParams(values).toString() });
  const approved = await form('/authorize', { handle, decision: 'approve', ownerKey },
    { Cookie: consent.headers.getSetCookie()[0].split(';')[0], Origin: origin });
  assert.equal(approved.status, 303);
  const code = new URL(approved.headers.get('location')).searchParams.get('code');
  const issued = await form('/oauth/token', { grant_type: 'authorization_code', code, code_verifier: verifier,
    client_id: clientId, redirect_uri: redirect, resource });
  assert.equal(issued.status, 200);
  const credentials = await issued.json();
  return { html, credentials, clientId, refresh: (endpoint, scope) => form('/oauth/token', {
    grant_type: 'refresh_token', client_id: clientId, refresh_token: credentials.refresh_token, resource,
    ...(scope === undefined ? {} : { scope }),
  }, {}, endpoint) };
}

test('DotBridge MCP requires explicit proactive OAuth, queues idempotently and honors grant revocation before dispatch', { timeout: 35_000 }, async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'dotbridge-proactive-api-'));
  const directory = join(folder, 'state');
  const config = { origin, redirect, callbackOrigin: 'https://connectors.api.openai.com', binding,
    keys: { owner: key(), peerOps: key(), adapter: key(), relay: key(), proactiveDispatch: key() } };
  const tls = await certificate(folder);
  let app;
  t.after(async () => { await app?.close(); await rm(folder, { recursive: true, force: true }); });
  async function boot(options) {
    app = await createStandalone({ config, directory, tls, allowBusiness: true, ...options });
    await new Promise((resolve, reject) => { app.server.once('error', reject); app.server.listen(0, '127.0.0.1', resolve); });
    return loopback(app.server.address().port, tls.cert);
  }

  let fetcher = await boot({ allowProactive: true });
  const metadata = () => fetcher('/.well-known/oauth-authorization-server').then((r) => r.json());
  assert.deepEqual((await metadata()).scopes_supported, oldScopes);
  assert.equal(existsSync(join(directory, 'proactive.sqlite')), false);
  const old = await issue(fetcher, config.keys.owner);
  await app.close();

  for (const invalid of [undefined, config.keys.adapter, config.keys.proactiveDispatch + '\n']) {
    const badConfig = { ...config, keys: { ...config.keys, proactiveDispatch: invalid } };
    fetcher = await boot({ allowProactive: true, proactiveBindingFingerprint: bindingFingerprint, config: badConfig });
    assert.deepEqual((await metadata()).scopes_supported, oldScopes);
    assert.equal(existsSync(join(directory, 'proactive.sqlite')), false);
    assert.equal((await fetcher('/personal/controls', { headers: authHeader(config.keys.peerOps) })).status, 200);
    await app.close();
  }
  const outboxFile = join(directory, 'proactive.sqlite');
  await writeFile(outboxFile, Buffer.alloc(512, 65), { flag: 'wx', mode: 0o600 });
  const recorded = [];
  fetcher = await boot({ allowProactive: true, proactiveBindingFingerprint: bindingFingerprint, diagnostic: (code) => recorded.push(code) });
  assert.deepEqual((await metadata()).scopes_supported, oldScopes);
  assert.equal((await fetcher('/personal/controls', { headers: authHeader(config.keys.peerOps) })).status, 200);
  assert.deepEqual(recorded, ['proactive_outbox_unavailable']);
  await app.close();
  await unlink(outboxFile);
  fetcher = await boot({ allowProactive: true, proactiveBindingFingerprint: bindingFingerprint });
  assert.deepEqual((await metadata()).scopes_supported, [...oldScopes, proactiveScope]);
  const required = await fetcher('/.well-known/oauth-protected-resource/mcp').then((r) => r.json());
  assert.deepEqual(required.scopes_supported, oldScopes);
  assert.equal((await old.refresh(fetcher, proactiveScope)).status, 400);
  const refreshed = await old.refresh(fetcher);
  assert.equal(refreshed.status, 200);
  const oldToken = (await refreshed.json()).access_token;
  const rpc = (method, params, token) => fetcher('/mcp', post({ jsonrpc: '2.0', id: 1, method, params }, token));
  const tools = async (token) => (await (await rpc('tools/list', {}, token)).json()).result.tools;
  const call = (name, args, token) => rpc('tools/call', { name, arguments: args }, token);
  const advertised = await tools(oldToken);
  assert.deepEqual(advertised.map(({ name }) => name), ['record_personal_receipt', 'queue_personal_reply', queue, status]);
  assert.deepEqual(advertised[2]._meta.securitySchemes, [{ type: 'oauth2', scopes: [proactiveScope] }]);
  const payload = { requestId: 'fixture-run-001', text: 'Synthetic scheduled task result' };
  const denied = await call(queue, payload, oldToken);
  assert.equal(denied.status, 200);
  const challenge = denied.headers.get('www-authenticate');
  assert.match(challenge ?? '', /error="insufficient_scope".*scope="personal:proactive"/u);
  const denial = (await denied.json()).result;
  assert.equal(denial.isError, true);
  assert.deepEqual(denial._meta['mcp/www_authenticate'], [challenge]);
  assert.equal((await call(queue, payload)).status, 401);
  assert.equal((await (await rpc('events/list', {}, oldToken)).json()).result.events.length, 1);

  const omitted = await issue(fetcher, config.keys.owner);
  assert.equal(omitted.credentials.scope, oldScopes.join(' '));
  assert.equal((await (await call(queue, payload, omitted.credentials.access_token)).json()).result.isError, true);
  const opted = await issue(fetcher, config.keys.owner, proactiveScope, old.clientId);
  const proactiveToken = opted.credentials.access_token;
  assert.equal(opted.credentials.scope, proactiveScope);
  assert.match(opted.html, /本人.*Bot/u);
  assert.deepEqual((await tools(proactiveToken)).map(({ name }) => name), [queue, status]);
  assert.equal((await call('queue_personal_reply', { eventId: randomUUID(), text: 'fixture' }, proactiveToken)).status, 403);
  assert.equal((await (await rpc('events/list', {}, proactiveToken)).json()).result.events.length, 0);
  assert.equal((await (await rpc('events/list', {}, oldToken)).json()).result.events.length, 1);

  const invoke = async (name, args) => (await (await call(name, args, proactiveToken)).json());
  assert.equal((await invoke(queue, { ...payload, recipient: 'elsewhere' })).error.code, -32602);
  const enqueued = await invoke(queue, payload);
  assert.deepEqual(enqueued.result.structuredContent, { requestId: payload.requestId, status: 'queued' });
  assert.deepEqual((await invoke(queue, payload)).result.structuredContent, enqueued.result.structuredContent);
  assert.equal((await invoke(queue, { ...payload, text: 'Other result' })).result.isError, true);

  const peer = (action, data, token = config.keys.proactiveDispatch, headers = {}) => {
    const options = post(data, token);
    return fetcher('/personal/proactive/' + action, { ...options, headers: { ...options.headers, ...headers } });
  };
  assert.equal((await peer('claim', { bindingFingerprint }, proactiveToken)).status, 401);
  assert.equal((await peer('claim', { bindingFingerprint }, config.keys.adapter)).status, 401);
  assert.equal((await peer('claim', { bindingFingerprint }, config.keys.peerOps)).status, 401);
  assert.equal((await peer('claim', { bindingFingerprint }, config.keys.proactiveDispatch, { Origin: origin })).status, 401);
  assert.equal((await fetcher('/personal/replies/claim', post({}, config.keys.proactiveDispatch))).status, 401);
  assert.equal((await fetcher('/personal/replies/claim', post({}, config.keys.adapter))).status, 204);
  assert.equal((await peer('claim', { bindingFingerprint: 'f'.repeat(64) })).status, 409);
  const claim = await peer('claim', { bindingFingerprint }).then((r) => r.json());
  assert.deepEqual(Object.keys(claim).sort(), ['bindingFingerprint', 'claimToken', 'expiresAt', 'requestId', 'text']);
  assert.equal(claim.text, payload.text);
  assert.equal(claim.bindingFingerprint, bindingFingerprint);
  const ref = { requestId: claim.requestId, claimToken: claim.claimToken, bindingFingerprint };
  assert.equal((await peer('check', ref)).status, 204);
  assert.equal((await peer('check', ref)).status, 409);
  assert.equal((await peer('result', { ...ref, outcome: 'pending_confirmation' })).status, 204);
  assert.deepEqual((await invoke(status, { requestId: claim.requestId })).result.structuredContent,
    { requestId: payload.requestId, status: 'pending_confirmation' });
  assert.equal((await peer('claim', { bindingFingerprint })).status, 204);

  await app.close();
  const newPairing = createHash('sha256').update(JSON.stringify([randomUUID(), ownerPeerBinding(binding)])).digest('hex');
  fetcher = await boot({ allowProactive: true, proactiveBindingFingerprint: newPairing });
  assert.equal((await invoke(queue, { ...payload, requestId: 'fixture-after-repair' })).result.isError, true);
  assert.equal((await peer('claim', { bindingFingerprint })).status, 409);
  assert.equal((await peer('claim', { bindingFingerprint: newPairing })).status, 204);
  assert.equal((await (await rpc('events/list', {}, oldToken)).json()).result.events.length, 1);
  await app.close();
  fetcher = await boot({ allowProactive: true, proactiveBindingFingerprint: bindingFingerprint });
  assert.equal((await invoke(queue, payload)).result.structuredContent.status, 'pending_confirmation');

  assert.equal((await invoke(queue, { ...payload, requestId: 'fixture-run-002' })).result.structuredContent.status, 'queued');
  const second = await peer('claim', { bindingFingerprint }).then((r) => r.json());
  const oauth = createOAuthKV(join(directory, 'oauth.sqlite'));
  try {
    const [userId, grantId] = proactiveToken.split(':');
    await oauth.delete('grant:' + userId + ':' + grantId);
  } finally { await oauth.close(); }
  assert.equal((await peer('check', { requestId: second.requestId, claimToken: second.claimToken, bindingFingerprint })).status, 409);
  assert.equal((await peer('claim', { bindingFingerprint })).status, 204);
});
