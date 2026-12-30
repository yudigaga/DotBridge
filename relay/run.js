import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { isRecord, isUuid, readJson } from '../src/http.js';
import { CallbackTransportError, createCallbackSender } from './egress.js';
import { independentOrigin } from '../runtime/config.mjs';

const defaultIdlePollMs = 400;
const workerTimeoutMs = 3_000;
const callbackTimeoutMs = 6_000;
const resultReserveMs = 1_000;
const defaultSessionMs = 10 * 60_000;
const maximumSessionMs = 15 * 60_000;
const maxClaimBytes = 16_384;
const maxVerificationBytes = 2048;
const callbackBlockCodes = new Set(['invalid_request', 'destination_blocked']);
const callbackResponseFailureCodes = new Set(['timeout', 'tls_or_network', 'network_failed', 'response_too_large', 'invalid_response']);
const callbackFailureCodes = new Set(['dns_failed', 'tls_failed', ...callbackResponseFailureCodes]);
const isHttpStatus = (status) => Number.isInteger(status) && status >= 200 && status <= 599;

class RelayError extends Error {
  constructor(code, retryable = false, status) {
    super(code);
    this.code = code;
    this.retryable = retryable;
    if (isHttpStatus(status)) this.status = status;
  }
}

function validatedWorkerOrigin(value, trustedOrigin) {
  if (!independentOrigin(value) || value !== trustedOrigin) {
    throw new RelayError('invalid_worker_origin');
  }
  return value;
}

function validRelayToken(value) {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/u.test(value) &&
    Buffer.from(value, 'base64url').toString('base64url') === value;
}

function checkWorkerStatus(response, expected) {
  if (expected.includes(response.status)) return;
  void response.body?.cancel().catch(() => {});
  const status = response.status;
  if (status === 401 || status === 403) throw new RelayError('worker_unauthorized', false, status);
  if (status >= 300 && status < 400) throw new RelayError('worker_redirect', false, status);
  if (status === 408 || status === 429 || status >= 500) throw new RelayError('worker_temporarily_unavailable', true, status);
  throw new RelayError('worker_rejected_request', false, status);
}

function validClaim(job) {
  return isRecord(job) && isUuid(job.id) && isUuid(job.claimId) &&
    (job.kind === 'verification' || job.kind === 'event') && Number.isSafeInteger(job.expiresAt) &&
    typeof job.url === 'string' && job.url.length > 0 && job.url.length <= 2048 &&
    isRecord(job.headers) && typeof job.body === 'string' && Buffer.byteLength(job.body) <= maxClaimBytes;
}

async function workerCall({ fetcher, origin, token, lifetime }, path, body, timeoutMs, handleResponse) {
  const timeout = AbortSignal.timeout(timeoutMs);
  const signal = AbortSignal.any([lifetime, timeout]);
  const headers = { Accept: 'application/json', Authorization: `Bearer ${token}` };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  try {
    const response = await fetcher(`${origin}${path}`, {
      method: 'POST',
      redirect: 'manual',
      cache: 'no-store',
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    });
    signal.throwIfAborted();
    return await handleResponse(response, signal);
  } catch (error) {
    if (error instanceof RelayError) throw error;
    throw new RelayError(timeout.aborted ? 'worker_timeout' : 'worker_unreachable', true);
  }
}

async function claimJob(client) {
  return workerCall(client, '/relay/claim', undefined, workerTimeoutMs, async (response, signal) => {
    checkWorkerStatus(response, [200, 204]);
    if (response.status === 204) return null;
    let job;
    try {
      job = await readJson(response, maxClaimBytes);
    } catch {
      signal.throwIfAborted();
      throw new RelayError('invalid_claim', false, response.status);
    }
    signal.throwIfAborted();
    if (!validClaim(job)) throw new RelayError('invalid_claim', false, response.status);
    return job;
  });
}

async function deliveryResult(deliver, job, lifetime) {
  const timeoutMs = Math.min(callbackTimeoutMs, job.expiresAt - Date.now() - resultReserveMs);
  if (timeoutMs <= 0) return { kind: 'failed', code: 'timeout' };
  const signal = AbortSignal.any([lifetime, AbortSignal.timeout(timeoutMs)]);
  try {
    signal.throwIfAborted();
    const response = await deliver(job, signal);
    signal.throwIfAborted();
    if (!isHttpStatus(response?.status)) return { kind: 'failed', code: 'invalid_response' };
    const result = { kind: 'http', status: response.status };
    if (job.kind === 'verification' && response.status < 300 && response.body !== undefined) {
      if (typeof response.body !== 'string') return { kind: 'failed', code: 'invalid_response', status: response.status };
      if (Buffer.byteLength(response.body) > maxVerificationBytes) return { kind: 'failed', code: 'response_too_large', status: response.status };
      result.body = response.body;
    }
    return result;
  } catch (error) {
    const transportCode = error instanceof CallbackTransportError ? error.code : undefined;
    if (!signal.aborted && callbackBlockCodes.has(transportCode)) return { kind: 'blocked', code: transportCode };
    const code = signal.aborted ? 'timeout' : callbackFailureCodes.has(transportCode) ? transportCode : 'unknown_transport_failure';
    const result = { kind: 'failed', code };
    if (callbackResponseFailureCodes.has(transportCode) && isHttpStatus(error.status)) result.status = error.status;
    return result;
  }
}

async function finishJob(client, job, result) {
  const timeoutMs = Math.min(workerTimeoutMs, job.expiresAt - Date.now());
  if (timeoutMs <= 0 || client.lifetime.aborted) return;
  const body = { id: job.id, claimId: job.claimId, result };
  return workerCall(client, '/relay/result', body, timeoutMs, (response) => {
    // A job can expire or be cancelled while the outbound request is in flight.
    checkWorkerStatus(response, [204, 409, 410]);
    void response.body?.cancel().catch(() => {});
    return response.status;
  });
}

export async function runRelay({
  workerOrigin, trustedOrigin, relayToken, deliver, signal, sessionMs = defaultSessionMs,
  fetcher = globalThis.fetch, logger = () => {}, diagnostics = false, idlePollMs = defaultIdlePollMs,
}) {
  const origin = validatedWorkerOrigin(workerOrigin, trustedOrigin);
  if (!validRelayToken(relayToken)) throw new RelayError('invalid_relay_token');
  if (!Number.isSafeInteger(sessionMs) || sessionMs <= 0 || sessionMs > maximumSessionMs) throw new RelayError('invalid_session');
  if (!Number.isSafeInteger(idlePollMs) || idlePollMs < 250 || idlePollMs > 4000) throw new RelayError('invalid_poll_interval');
  if (typeof deliver !== 'function') throw new RelayError('invalid_sender');
  if (fetcher === globalThis.fetch && process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw new RelayError('unsafe_tls_configuration');
  const session = AbortSignal.timeout(sessionMs);
  const lifetime = signal ? AbortSignal.any([session, signal]) : session;
  const client = { fetcher, origin, token: relayToken, lifetime };
  let retryMs = idlePollMs;
  let afterEvent = false;
  const detail = (record) => { if (diagnostics) logger(record); };

  logger({ stage: 'session', outcome: 'started' });
  while (!lifetime.aborted) {
    let waitMs = 0;
    let stage = 'claim';
    const emptyWaitMs = afterEvent ? Math.min(defaultIdlePollMs, idlePollMs) : idlePollMs;
    afterEvent = false;
    try {
      const job = await claimJob(client);
      if (!job) waitMs = emptyWaitMs;
      else if (job.expiresAt <= Date.now()) detail({ stage, outcome: 'expired', job: job.kind });
      else if (!lifetime.aborted) {
        detail({ stage, outcome: 'accepted', job: job.kind });
        stage = 'callback';
        const result = await deliveryResult(deliver, job, lifetime);
        const { kind, code, status } = result;
        detail({ stage, outcome: kind, job: job.kind, code, status });
        stage = 'result';
        const workerStatus = await finishJob(client, job, result);
        // Claim immediately. On a miss, check once after the worker's 300 ms result poll.
        afterEvent = workerStatus === 204 && job.kind === 'event' && kind === 'http' && status < 300;
        if (!lifetime.aborted) {
          const outcome = workerStatus === 204 ? 'accepted' : workerStatus === undefined ? 'expired' : 'not_active';
          detail({ stage, outcome, job: job.kind, status: workerStatus });
        }
      }
      retryMs = idlePollMs;
    } catch (error) {
      if (lifetime.aborted) break;
      if (!(error instanceof RelayError)) throw error;
      const { code, status } = error;
      detail({ stage, outcome: status === undefined ? 'failed' : 'rejected', code, status });
      if (!error.retryable) throw error;
      if (!diagnostics && retryMs === idlePollMs) logger({ stage: 'session', outcome: 'worker_unavailable' });
      retryMs = Math.min(retryMs * 2, 4_000);
      waitMs = retryMs;
    }
    if (waitMs > 0) await delay(waitMs, undefined, { signal: lifetime }).catch((error) => {
      if (!lifetime.aborted) throw error;
    });
  }
  logger({ stage: 'session', outcome: session.aborted ? 'session_finished' : 'stopped' });
}

async function main() {
  const controller = new AbortController();
  const stop = () => controller.abort();
  const logger = (record) => process.stderr.write(`DotBridge relay ${JSON.stringify(record)}\n`);
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  try {
    const session = process.env.DOTBRIDGE_RELAY_SESSION_MS;
    await runRelay({
      workerOrigin: process.env.DOTBRIDGE_WORKER_ORIGIN,
      trustedOrigin: process.env.DOTBRIDGE_PUBLIC_ORIGIN,
      relayToken: process.env.DOTBRIDGE_RELAY_TOKEN,
      deliver: createCallbackSender({ callbackOrigin: process.env.DOTBRIDGE_CALLBACK_ORIGIN }),
      sessionMs: session === undefined ? undefined : Number(session),
      signal: controller.signal,
      logger,
      diagnostics: process.env.DOTBRIDGE_PHASE_A_DIAGNOSTICS === '1',
    });
  } catch (error) {
    const knownConfigurationError = error instanceof CallbackTransportError && callbackBlockCodes.has(error.code);
    const code = error instanceof RelayError || knownConfigurationError ? error.code : 'failed_to_start_or_continue';
    logger({ stage: 'session', outcome: 'failed', code });
    process.exitCode = 1;
  } finally {
    process.removeListener('SIGINT', stop);
    process.removeListener('SIGTERM', stop);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
