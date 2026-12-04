import { randomUUID } from 'node:crypto';
import { isRecord, isUuid, readJson } from '../../src/http.js';

const refHeader = 'X-DotBridge-Readiness-Ref';
const workerReasons = new Set([
  'relay_unready', 'subscription_missing', 'subscription_expired', 'owner_key_mismatch',
  'callback_mismatch', 'grant_unavailable', 'subscription_changed',
]);

export function peerReadiness({ origin, opsKey, request, timeoutMs }) {
  const url = new URL('/personal/peer-readiness', origin);
  return async (signal) => {
    const nonce = randomUUID();
    const deadline = AbortSignal.timeout(timeoutMs);
    const bounded = AbortSignal.any([signal, deadline]);
    const abortFailure = () => bounded.reason?.name === 'TimeoutError' ? 'request_timeout' : 'request_aborted';
    let response;
    try {
      bounded.throwIfAborted();
      response = await request(url, {
        method: 'GET', redirect: 'manual', cache: 'no-store', credentials: 'omit', signal: bounded,
        headers: {
          Authorization: 'Bearer ' + opsKey, 'Content-Type': 'application/json', [refHeader]: nonce,
        },
      });
    } catch {
      return { failure: bounded.aborted ? abortFailure() : 'network_unavailable' };
    }

    const status = response?.status;
    const httpStatus = Number.isInteger(status) && status >= 100 && status <= 599 ? status : undefined;
    const redirected = response?.redirected || (response?.url && response.url !== url.href);
    const returnedRef = response?.headers?.get(refHeader);
    const correlation = !redirected && (httpStatus === 200 || httpStatus === 503) &&
      returnedRef !== nonce && isUuid(returnedRef) ? returnedRef : undefined;
    const evidence = { httpStatus, ref: correlation };
    if (bounded.aborted || redirected || httpStatus !== 200) {
      await response?.body?.cancel().catch(() => {});
      if (bounded.aborted) return { ...evidence, failure: abortFailure() };
      if (redirected) return { ...evidence, failure: 'redirect_rejected' };
      if (!response) return { failure: 'network_unavailable' };
      if (status === 401 || status === 403) return { ...evidence, failure: 'unauthorized' };
      return { ...evidence, failure: httpStatus === undefined ? 'invalid_response' : 'http_error' };
    }

    try {
      const state = await readJson(response, 1024);
      bounded.throwIfAborted();
      if (!isRecord(state)) return { ...evidence, failure: 'invalid_response' };
      const workerReason = correlation && workerReasons.has(state.diagnostic) ? state.diagnostic : undefined;
      return { ...evidence, state, workerReason };
    } catch {
      return { ...evidence, failure: bounded.aborted ? abortFailure() : 'invalid_response' };
    }
  };
}
