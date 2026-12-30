import { createHash, randomUUID } from 'node:crypto';
import { resolve } from 'node:path';
import { argv, env } from 'node:process';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

import { credential, independentOrigin } from '../../runtime/config.mjs';
import { isUuid, matchesKeys, readJson } from '../../src/http.js';
import { ownerPeerBinding } from '../../wechat/scope.js';
import { openQrCredentialStore } from './credential-store.js';
import { createOneShotSender } from './once-adapter.js';
import { openOwnerContext } from './owner-context.mjs';
import { isTrustedUnit } from './proactive-host-security.mjs';
import { IlinkSendError } from './reply-diagnostics.js';
import { classifySendResult } from './send-result.js';

const unit = 'dotbridge-proactive-dispatch.service';
const credentialsDirectory = '/run/credentials/' + unit;
const claim = '/personal/proactive/claim';
const check = '/personal/proactive/check';
const result = '/personal/proactive/result';
const endpoints = new Set([claim, check, result]);
const claimKeys = ['requestId', 'claimToken', 'bindingFingerprint', 'text', 'expiresAt'];
const requestIdPattern = /^[A-Za-z0-9_.:-]{1,128}$/u;
const maxBody = 32 * 1024;
const maxTextBytes = 4096;
const requestTimeoutMs = 12_000;
const jobTimeoutMs = 5 * 60_000;
const idleMs = 3_000;
const submittedMs = 500;
const unavailableMs = 10_000;

export function createProactiveDispatchRequest({ origin, trustedOrigin, dispatchKey, request = fetch } = {}) {
  if (!independentOrigin(origin) || origin !== trustedOrigin || typeof request !== 'function' ||
      typeof dispatchKey !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(dispatchKey)) throw new Error('proactive_configuration');
  return async (path, data, signal) => {
    if (!endpoints.has(path)) throw new Error('proactive_route_unavailable');
    const url = new URL(path, origin);
    const timeout = AbortSignal.timeout(requestTimeoutMs);
    const bounded = signal ? AbortSignal.any([signal, timeout]) : timeout;
    bounded.throwIfAborted();
    const response = await request(url, {
      method: 'POST', redirect: 'manual', cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
      headers: { Authorization: 'Bearer ' + dispatchKey, 'Content-Type': 'application/json' },
      body: JSON.stringify(data), signal: bounded,
    });
    if (bounded.aborted || !response || response.redirected ||
        (response.url && response.url !== url.href) || (response.status >= 300 && response.status < 400)) {
      await response?.body?.cancel().catch(() => {});
      throw new Error('proactive_api_unavailable');
    }
    return response;
  };
}

async function currentContext(bindings, stateParent, now) {
  try {
    const qr = await bindings.load();
    const binding = ownerPeerBinding({ accountId: qr?.botId, botId: qr?.botId, senderId: qr?.scannerId });
    if (!binding) return null;
    const context = await (await openOwnerContext(stateParent, qr, { now })).load();
    if (!context) return null;
    const fingerprint = createHash('sha256').update(JSON.stringify([qr.pairingId, binding])).digest('hex');
    return { qr, context, fingerprint };
  } catch {
    return null;
  }
}

function samePairing(previous, current) {
  return current && previous.fingerprint === current.fingerprint &&
    previous.qr.pairingId === current.qr.pairingId && previous.qr.botToken === current.qr.botToken;
}

function jobTime(expiresAt, now) {
  return Number.isSafeInteger(now) && now > 0 && Number.isSafeInteger(expiresAt) &&
    expiresAt > now && expiresAt - now <= jobTimeoutMs;
}

function validClaim(job, fingerprint) {
  return matchesKeys(job, claimKeys) && typeof job.requestId === 'string' && requestIdPattern.test(job.requestId) &&
    isUuid(job.claimToken) && job.bindingFingerprint === fingerprint && Number.isSafeInteger(job.expiresAt) &&
    typeof job.text === 'string' && job.text.isWellFormed() && job.text.trim() !== '' &&
    Buffer.byteLength(job.text, 'utf8') <= maxTextBytes;
}

export async function dispatchProactiveOnce({
  stateParent, origin, trustedOrigin, dispatchKey, request = fetch, now = Date.now, signal,
} = {}) {
  if (signal?.aborted) return { outcome: 'stopped' };
  let api;
  try { api = createProactiveDispatchRequest({ origin, trustedOrigin, dispatchKey, request }); }
  catch { return { outcome: 'configuration_unavailable' }; }
  let bindings;
  try { bindings = await openQrCredentialStore(stateParent); }
  catch { return { outcome: 'context_unavailable' }; }
  const initial = await currentContext(bindings, stateParent, now);
  if (!initial) return { outcome: 'context_unavailable' };

  let job;
  try {
    const response = await api(claim, { bindingFingerprint: initial.fingerprint }, signal);
    if (response.status === 204) return { outcome: 'idle' };
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => {});
      return { outcome: 'claim_unavailable' };
    }
    job = await readJson(response, maxBody);
  } catch {
    return { outcome: 'claim_unavailable' };
  }
  if (!validClaim(job, initial.fingerprint)) return { outcome: 'claim_unavailable' };

  const { requestId, claimToken, bindingFingerprint } = job;
  const ref = { requestId, claimToken, bindingFingerprint };
  async function report(outcome, reason, providerReceiptDigest) {
    const disposition = { outcome, reason, ...(providerReceiptDigest && { providerReceiptDigest }) };
    const requestDigest = createHash('sha256').update(requestId).digest('hex');
    let reported = false;
    try {
      const response = await api(result, { ...ref, ...disposition }, signal);
      reported = response.status === 204;
      if (!reported) await response.body?.cancel().catch(() => {});
    } catch { /* A reporting failure never schedules the same attempt again. */ }
    return { ...disposition, requestDigest, at: now(), reported };
  }

  const checked = await currentContext(bindings, stateParent, now);
  if (!samePairing(initial, checked) || !jobTime(job.expiresAt, now()) || signal?.aborted) {
    return report('cancelled', 'local_recheck_failed');
  }
  try {
    const response = await api(check, ref, signal);
    if (response.status !== 204) {
      await response.body?.cancel().catch(() => {});
      return report('cancelled', 'check_rejected');
    }
  } catch {
    return report('cancelled', 'check_unavailable');
  }

  // A successful check irreversibly spends the API attempt, even if local revalidation blocks delivery.
  const live = await currentContext(bindings, stateParent, now);
  if (!samePairing(checked, live) || !jobTime(job.expiresAt, now()) || signal?.aborted) {
    return report('cancelled', 'local_recheck_failed');
  }
  const { botToken, scannerId } = live.qr;
  const { contextToken } = live.context;
  const send = createOneShotSender({ request });
  try {
    const supplied = await send({ botToken, signal, body: { msg: {
      from_user_id: '', to_user_id: scannerId, client_id: randomUUID(), message_type: 2, message_state: 2,
      context_token: contextToken, item_list: [{ type: 1, text_item: { text: job.text } }],
    } } });
    let reason;
    const classified = classifySendResult(supplied, undefined, (id) => id.includes(contextToken) || id.includes(botToken),
      (_, code) => { reason = code; });
    if (classified.outcome === 'failed') return report('rejected', reason);
    if (classified.outcome !== 'submitted') {
      return report('pending_confirmation', reason);
    }
    const receipt = classified.replyId && createHash('sha256')
      .update(JSON.stringify([bindingFingerprint, requestId, classified.replyId])).digest('hex');
    return report('submitted', reason, receipt);
  } catch (error) {
    return report('pending_confirmation', error instanceof IlinkSendError ? error.code : 'unclassified');
  }
}

export function proactivePollDelay({ outcome, reported }) {
  if (outcome === 'context_unavailable' || outcome === 'claim_unavailable') return unavailableMs;
  return outcome === 'submitted' && reported ? submittedMs : idleMs;
}

export async function runProactiveDispatchCli({
  args = argv.slice(2), environment = env, signal, request = fetch, now = Date.now, pause = delay,
  hostAuthorized = () => isTrustedUnit(unit), emit = (entry) => console.log(JSON.stringify(entry)),
} = {}) {
  if (args.length !== 1 || args[0] !== '--dispatch-proactive' ||
      environment.DOTBRIDGE_ALLOW_PROACTIVE_DISPATCH !== '1') {
    emit({ outcome: 'closed' });
    return 78;
  }
  try {
    if (!await hostAuthorized() || environment.CREDENTIALS_DIRECTORY !== credentialsDirectory ||
        environment.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw new Error('proactive_configuration');
    const options = {
      stateParent: environment.DOTBRIDGE_ILINK_STATE_PARENT, origin: environment.DOTBRIDGE_PEER_ORIGIN,
      trustedOrigin: environment.DOTBRIDGE_PUBLIC_ORIGIN,
      dispatchKey: credential(credentialsDirectory, 'proactive-dispatch-key', 64),
      signal, request, now,
    };
    createProactiveDispatchRequest(options);
    await openQrCredentialStore(options.stateParent);
    emit({ outcome: 'ready' });
    let previous;
    while (!signal?.aborted) {
      const tick = await dispatchProactiveOnce(options);
      if (tick.outcome !== 'idle' && (tick.outcome !== previous ||
          ['submitted', 'rejected', 'cancelled', 'pending_confirmation'].includes(tick.outcome))) emit(tick);
      previous = tick.outcome;
      await pause(proactivePollDelay(tick), undefined, { signal });
    }
    return 0;
  } catch {
    if (signal?.aborted) return 0;
    emit({ outcome: 'configuration_unavailable' });
    return 78;
  }
}

if (argv[1] && import.meta.url === pathToFileURL(resolve(argv[1])).href) {
  const controller = new AbortController();
  const stop = () => controller.abort();
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  try { process.exitCode = await runProactiveDispatchCli({ signal: controller.signal }); }
  finally { process.removeListener('SIGINT', stop); process.removeListener('SIGTERM', stop); }
}
