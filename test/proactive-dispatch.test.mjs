import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { openQrCredentialStore } from '../offline/ilink/credential-store.js';
import { openOwnerContext } from '../offline/ilink/owner-context.mjs';
import { credential as readCredential } from '../runtime/config.mjs';

const entry = new URL('../offline/ilink/proactive-dispatch.mjs', import.meta.url);
const dispatch = await import(entry).catch((error) => {
  if (error.code === 'ERR_MODULE_NOT_FOUND' && error.url === entry.href) return {};
  throw error;
});
const origin = 'https://dotbridge-dispatch.test';
const supplier = 'https://ilinkai.weixin.qq.com/ilink/bot/sendmessage';
const flag = 'DOTBRIDGE_ALLOW_PROACTIVE_DISPATCH';
const claim = '/personal/proactive/claim';
const check = '/personal/proactive/check';
const result = '/personal/proactive/result';
const end = () => new Response(null, { status: 204 });
const now = 1_800_000_000_000;
const day = 24 * 60 * 60 * 1000;
const secret = randomBytes(32).toString('base64url');
const credential = {
  pairingId: 'fbfdcf49-8f0a-4c03-ad17-9d71156f2831',
  scannerId: 'fixture-owner', botId: 'fixture-bot', botToken: 'fixture-bot-access',
};
const fingerprint = createHash('sha256').update(
  '["fbfdcf49-8f0a-4c03-ad17-9d71156f2831",{"routeKind":"owner-peer","accountId":"fixture-bot","botId":"fixture-bot","senderId":"fixture-owner"}]',
).digest('hex');
const permit = {
  requestId: 'scheduled.run-42', claimToken: '23f460f1-cf69-4c28-aec2-7bfe9dc90a0d', bindingFingerprint: fingerprint,
};
const message = { ...permit, text: '合成任务正文\n第二行', expiresAt: now + 60_000 };
const requestDigest = createHash('sha256').update(permit.requestId).digest('hex');
const recorded = (outcome, reason) => ({ outcome, reason, requestDigest, at: now, reported: true });

async function fixture(t, options = {}) {
  const stateParent = await realpath(await mkdtemp(join(tmpdir(), 'dotbridge-cloud-dispatch-')));
  t.after(() => rm(stateParent, { recursive: true, force: true }));
  const store = await openQrCredentialStore(stateParent);
  assert.equal(await store.create(credential), true);
  const activity = await openOwnerContext(stateParent, credential, { now: () => now });
  await activity.save({
    binding: { accountId: 'fixture-bot', botId: 'fixture-bot', senderId: 'fixture-owner' },
    chatType: 'direct', observedAt: options.observedAt ?? now - 60_000, contextToken: 'fixture-owner-context',
  });
  const requests = [];
  const request = async (url, init) => {
    const body = JSON.parse(init.body);
    const route = url.href === supplier ? 'supplier' : url.pathname;
    requests.push({ route, body });
    assert.equal(init.method, 'POST');
    assert.equal(init.redirect, 'manual');
    assert.equal(init.credentials, 'omit');
    assert.ok(init.signal instanceof AbortSignal);
    if (route === 'supplier') {
      assert.equal(init.headers.Authorization, 'Bearer ' + credential.botToken);
      return options.supplierResponse ? options.supplierResponse() : Response.json({ ret: 0 });
    }
    assert.equal(url.origin, origin);
    assert.equal(init.headers.Authorization, 'Bearer ' + secret);
    if (route === claim) return options.claimResponse ? options.claimResponse() : Response.json(message);
    if (route === check) return options.checkResponse ? options.checkResponse(stateParent) : end();
    if (route === result) return options.resultResponse ? options.resultResponse() : end();
    assert.fail('unexpected route ' + route);
  };
  return { requests, stateParent, call: (extra = {}) => dispatch.dispatchProactiveOnce({
    stateParent, origin, trustedOrigin: origin, dispatchKey: secret, request, now: () => now, ...extra,
  }) };
}

test('obtains one authorized outbound attempt with the exact task text and stored owner context', async (t) => {
  const f = await fixture(t);
  assert.deepEqual(await f.call(), recorded('submitted', 'provider_accepted'));
  assert.deepEqual(f.requests.map(({ route }) => route), [claim, check, 'supplier', result]);
  assert.deepEqual(f.requests[0].body, { bindingFingerprint: fingerprint });
  assert.deepEqual(f.requests[1].body, permit);
  const { msg } = f.requests[2].body;
  assert.equal(msg.to_user_id, 'fixture-owner');
  assert.equal(msg.context_token, 'fixture-owner-context');
  assert.deepEqual(msg.item_list, [{ type: 1, text_item: { text: message.text } }]);
  assert.equal(Object.hasOwn(msg, 'group_id'), false);
  assert.deepEqual(f.requests[3].body, { ...permit, outcome: 'submitted', reason: 'provider_accepted' });
});

test('an expired cache does not claim a job or call the supplier', async (t) => {
  const f = await fixture(t, { observedAt: now - day });
  assert.deepEqual(await f.call({ now: () => now + 1 }), { outcome: 'context_unavailable' });
  assert.deepEqual(f.requests, []);
});

test('a redirected control response cannot authorize outbound transport', async (t) => {
  const f = await fixture(t, { checkResponse: () => Response.redirect(origin + '/other') });
  assert.deepEqual(await f.call(), recorded('cancelled', 'check_unavailable'));
  assert.deepEqual(f.requests.map(({ route }) => route), [claim, check, result]);
});

test('a denied check records cancellation before contacting the provider', async (t) => {
  const f = await fixture(t, { checkResponse: () => new Response(null, { status: 409 }) });
  assert.deepEqual(await f.call(), recorded('cancelled', 'check_rejected'));
  assert.deepEqual(f.requests.map(({ route }) => route), [claim, check, result]);
});

test('a lost check response is never followed by a supplier call or a repeated check', async (t) => {
  const f = await fixture(t, { checkResponse: () => { throw new Error('fixture connection lost'); } });
  assert.deepEqual(await f.call(), recorded('cancelled', 'check_unavailable'));
  assert.deepEqual(f.requests.map(({ route }) => route), [claim, check, result]);
});

test('a new local pairing during the check prevents sending even after a successful authorization response', async (t) => {
  const f = await fixture(t, { checkResponse: async (parent) => {
    const rotated = { ...credential, pairingId: '2f5749f2-b350-41ca-8e25-f876371edc4f' };
    await writeFile(join(parent, 'dotbridge-rc5-ilink-qr', 'binding.json'), JSON.stringify(rotated), { mode: 0o600 });
    return end();
  } });
  assert.deepEqual(await f.call(), recorded('cancelled', 'local_recheck_failed'));
  assert.deepEqual(f.requests.map(({ route }) => route), [claim, check, result]);
});

test('a caller-selected recipient in the claim payload cannot influence sending', async (t) => {
  const f = await fixture(t, { claimResponse: () => Response.json({ ...message, recipient: 'someone-else' }) });
  assert.deepEqual(await f.call(), { outcome: 'claim_unavailable' });
  assert.deepEqual(f.requests.map(({ route }) => route), [claim]);
});

test('a verified native ID establishes submission and only its bound digest leaves the dispatcher', async (t) => {
  const id = '18446744073709551615';
  const providerReceiptDigest = createHash('sha256').update(JSON.stringify([fingerprint, permit.requestId, id])).digest('hex');
  for (const response of ['{"message_id":' + id + '}', '{"ret":0,"message_id":"' + id + '"}']) {
    const f = await fixture(t, { supplierResponse: () => new Response(response) });
    const reason = response.includes('ret') ? 'provider_accepted' : 'provider_status_absent';
    assert.deepEqual(await f.call(), { ...recorded('submitted', reason), providerReceiptDigest });
    assert.deepEqual(f.requests.map(({ route }) => route), [claim, check, 'supplier', result]);
    assert.deepEqual(f.requests[3].body, { ...permit, outcome: 'submitted', reason, providerReceiptDigest });
  }
});

test('only explicit provider rejection is terminal when the acknowledgement lacks acceptance evidence', async (t) => {
  for (const [body, reason] of [
    [{}, 'provider_status_absent'], [{ errmsg: '' }, 'provider_status_absent'],
    [{ message_id: '0' }, 'invalid_fields'], [{ message_id: '18446744073709551616' }, 'invalid_fields'],
    [{ message_id: '1000', status: 'ok' }, 'invalid_fields'], [{ ret: 0, success: false }, 'contradictory_status'],
    [{ ret: -1, message_id: '1000' }, 'contradictory_status'], [{ ret: -1, status: 'accepted' }, 'contradictory_status'],
    [{ ret: -1 }, 'provider_rejected'],
  ]) {
    const f = await fixture(t, { supplierResponse: () => Response.json(body) });
    const outcome = reason === 'provider_rejected' ? 'rejected' : 'pending_confirmation';
    assert.deepEqual(await f.call(), recorded(outcome, reason));
    assert.deepEqual(f.requests.map(({ route }) => route), [claim, check, 'supplier', result]);
    assert.deepEqual(f.requests[3].body, { ...permit, outcome, reason });
  }
});

test('a lost provider response remains pending with a bounded reason and no repeated transport', async (t) => {
  const f = await fixture(t, { supplierResponse: () => { throw new Error('fixture connection lost'); } });
  assert.deepEqual(await f.call(), recorded('pending_confirmation', 'network_error'));
  assert.deepEqual(f.requests.map(({ route }) => route), [claim, check, 'supplier', result]);
});

test('a lost result report preserves the occupied attempt without another supplier call', async (t) => {
  let claimed = false;
  const f = await fixture(t, {
    claimResponse: () => {
      if (claimed) return end();
      claimed = true;
      return Response.json(message);
    },
    resultResponse: () => { throw new Error('fixture reporting unavailable'); },
  });
  assert.deepEqual(await f.call(), { ...recorded('submitted', 'provider_accepted'), reported: false });
  assert.deepEqual(await f.call(), { outcome: 'idle' });
  assert.deepEqual(f.requests.map(({ route }) => route), [claim, check, 'supplier', result, claim]);
});

test('the worker configuration rejects an unpinned HTTPS origin and paths outside its own queue', async (t) => {
  const f = await fixture(t);
  assert.deepEqual(await f.call({ trustedOrigin: 'https://elsewhere.test' }), { outcome: 'configuration_unavailable' });
  assert.deepEqual(f.requests, []);
  const contacted = [];
  const control = dispatch.createProactiveDispatchRequest({ origin, trustedOrigin: origin, dispatchKey: secret,
    request: (url) => { contacted.push(url.pathname); return end(); },
  });
  await assert.rejects(control('/personal/replies/claim', {}));
  assert.deepEqual(contacted, []);
});

test('an old reply adapter key cannot stand in for the dedicated dispatch credential', async (t) => {
  const f = await fixture(t);
  assert.deepEqual(await f.call({ dispatchKey: undefined, adapterKey: secret }), { outcome: 'configuration_unavailable' });
  assert.deepEqual(f.requests, []);
});

test('systemd projections cannot substitute the old key or an unrelated unit', () => {
  const dispatchProjection = '/run/credentials/dotbridge-proactive-dispatch.service';
  const denied = { message: 'credential_directory_unavailable' };
  assert.throws(() => readCredential(dispatchProjection, 'adapter-key'), denied);
  assert.throws(() => readCredential(dispatchProjection + '/', 'adapter-key'), denied);
  assert.throws(() => readCredential('/run/credentials/some-other.service', 'proactive-dispatch-key'), denied);
});

test('the service entry never opens the binding if the explicit activation gate is closed', async () => {
  const evidence = [];
  assert.equal(await dispatch.runProactiveDispatchCli({
    args: ['--dispatch-proactive'], environment: { [flag]: '0' },
    hostAuthorized: () => assert.fail('closed dispatcher inspected host credentials'),
    emit: (entry) => evidence.push(entry),
  }), 78);
  assert.deepEqual(evidence, [{ outcome: 'closed' }]);
});
