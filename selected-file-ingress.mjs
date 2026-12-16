import { createHash } from 'node:crypto';
import { matchesKeys } from './src/http.js';
import { selectedOriginalBytes, selectedHandoffBudgetMs, selectedStageIpcTimeoutMs } from './offline/ilink/attachment-limits.mjs';

const scopeKeys = ['eventId', 'fileId', 'versionId', 'bindingKey', 'grantId', 'subscriptionId'];
const permitKeys = [...scopeKeys, 'byteCount', 'sha256', 'expiresAt'];
const same = (a, b) => Boolean(a && b && permitKeys.every(key => a[key] === b[key]));
const response = (status, outcome) => Response.json({ outcome }, { status, headers: { 'cache-control': 'no-store' } });
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const select = permit => Object.freeze(Object.fromEntries(scopeKeys.map(key => [key, permit[key]])));
const DENIED = 'not_available';

// A handler for the existing trusted private listener, specified by the actual hosting service.
// It does not create a listener, issue credentials, accept an arbitrary sender, or send to WeChat.
export function createSelectedFileIngress({
  enabled = false, authenticate, stillAuthorized, stageOriginal, discardOriginal, now = Date.now, signal,
} = {}) {
  if (enabled !== true || ![authenticate, stillAuthorized, stageOriginal, discardOriginal, now].every(fn => typeof fn === 'function')) {
    return async () => response(404, DENIED);
  }
  let active = false;
  function valid(permit, at) {
    return matchesKeys(permit, permitKeys) && Number.isSafeInteger(at) &&
      Number.isSafeInteger(permit.byteCount) && permit.byteCount > 0 && permit.byteCount <= selectedOriginalBytes &&
      typeof permit.sha256 === 'string' && /^[a-f0-9]{64}$(?![\s\S])/u.test(permit.sha256) &&
      permit.versionId === 'sha256-' + permit.sha256 && Number.isSafeInteger(permit.expiresAt) &&
      permit.expiresAt > at && permit.expiresAt - at <= selectedHandoffBudgetMs(permit.byteCount);
  }
  return async request => {
    if (signal?.aborted || request?.signal?.aborted || request?.method !== 'POST' ||
        request.headers?.get('content-type') !== 'application/octet-stream' || !request.body ||
        (request.headers.has('content-encoding') && request.headers.get('content-encoding') !== 'identity')) {
      return response(404, DENIED);
    }
    // authenticate() comes from the existing private host, never from request JSON,
    // forwarded user text or an unchecked account-wide OAuth token.
    let permit;
    try {
      const authenticated = await authenticate(request);
      if (!valid(authenticated, now()) || signal?.aborted) return response(404, DENIED);
      permit = Object.freeze({ ...authenticated });
      if (await stillAuthorized(permit, request) !== true) return response(404, DENIED);
    } catch { return response(404, DENIED); }
    if (signal?.aborted) return response(404, DENIED);
    const advertised = request.headers.get('content-length');
    if (advertised !== null && advertised !== String(permit.byteCount)) return response(422, 'original_mismatch');
    if (active) return response(409, 'in_progress');
    active = true;
    const timeout = AbortSignal.timeout(Math.max(1, Math.min(selectedStageIpcTimeoutMs, permit.expiresAt - now())));
    const life = AbortSignal.any([timeout, request.signal, ...(signal ? [signal] : [])]);
    let bounded, reader, staged, accepted = false;
    const onAbort = () => { void reader?.cancel().catch(() => {}); };
    try {
      bounded = Buffer.alloc(permit.byteCount);
      reader = request.body.getReader();
      life.addEventListener('abort', onAbort, { once: true });
      let read = 0;
      while (!life.aborted) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!(value instanceof Uint8Array) || read + value.length > bounded.length) {
          return response(422, 'original_mismatch');
        }
        bounded.set(value, read);
        read += value.length;
      }
      if (life.aborted || !valid(permit, now()) || await stillAuthorized(permit, request) !== true || life.aborted) {
        return response(404, DENIED);
      }
      if (read !== bounded.length || digest(bounded) !== permit.sha256) return response(422, 'original_mismatch');
      if (!valid(permit, now())) return response(404, DENIED);
      const locator = await stageOriginal(select(permit), bounded);
      if (!matchesKeys(locator, scopeKeys) || !scopeKeys.every(key => locator[key] === permit[key])) {
        return response(409, DENIED);
      }
      staged = Object.freeze({ ...locator });
      const reaffirmed = await authenticate(request);
      if (life.aborted || !same(permit, reaffirmed) || !valid(permit, now()) ||
          await stillAuthorized(permit, request) !== true || life.aborted || !valid(permit, now())) return response(404, DENIED);
      accepted = true;
      return response(202, 'staged_not_sent');
    } catch {
      return response(404, DENIED);
    } finally {
      life.removeEventListener('abort', onAbort);
      void reader?.cancel().catch(() => {});
      bounded?.fill(0);
      if (staged && !accepted) { try { await discardOriginal(staged); } catch {} }
      active = false;
    }
  };
}

