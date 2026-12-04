import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isUuid } from '../src/http.js';
import { CallbackTransportError, createCallbackSender } from './egress.js';
import { runRelay } from './run.js';
import { independentOrigin } from '../runtime/config.mjs';

const sessionMs = 10 * 60_000;
const idlePollMs = 2500;
const heartbeatMs = 60_000;
const failureLimit = 3;
const retryableWorkerCodes = new Set(['worker_unreachable', 'worker_timeout', 'worker_temporarily_unavailable']);
const fatalWorkerCodes = new Set(['worker_unauthorized', 'worker_redirect', 'worker_rejected_request', 'invalid_claim']);

export async function runPersonalRelay({
  enabled, workerOrigin, trustedOrigin, callbackOrigin, relayToken, signal, logger = () => {},
  fetcher = globalThis.fetch, runner = runRelay, makeSender = createCallbackSender,
}) {
  const state = (outcome, code) => {
    const value = code ? { outcome, code } : { outcome };
    logger(value);
    return value;
  };
  if (enabled !== true) return state('paused', 'disabled');
  const origin = independentOrigin(workerOrigin);
  if (!origin || origin !== trustedOrigin) return state('paused', 'invalid_worker_origin');
  if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') return state('paused', 'unsafe_tls_configuration');
  if (typeof relayToken !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(relayToken) ||
      Buffer.from(relayToken, 'base64url').toString('base64url') !== relayToken) return state('paused', 'invalid_relay_token');
  if (signal?.aborted) return state('stopped');

  const controller = new AbortController();
  const lifetime = signal ? AbortSignal.any([controller.signal, signal]) : controller.signal;
  let fault;
  let workerFailures = 0;
  let permitFailures = 0;
  let lastHeartbeat;
  const pause = (code) => {
    if (lifetime.aborted) return;
    fault = code;
    controller.abort();
  };
  const healthy = () => {
    if (lifetime.aborted) return;
    workerFailures = 0;
    const now = performance.now();
    if (lastHeartbeat === undefined || now - lastHeartbeat >= heartbeatMs) {
      const first = lastHeartbeat === undefined;
      lastHeartbeat = now;
      state(first ? 'ready' : 'heartbeat');
    }
  };
  const trackedFetch = async (url, options) => {
    const response = await fetcher(url, options);
    if (url === `${origin}/relay/claim` && response.status === 204) healthy();
    return response;
  };
  const permitFailure = (permitSignal) => {
    if (lifetime.aborted) return false;
    if (++permitFailures >= failureLimit) pause('permit_failures');
    if (permitSignal.aborted || lifetime.aborted) return false;
    throw new CallbackTransportError('network_failed');
  };
  async function beforeWrite(job, permitSignal) {
    if (permitSignal.aborted || lifetime.aborted) return false;
    if (job.kind === 'verification') return true;
    if (job.kind !== 'event' || !isUuid(job.id) || !isUuid(job.claimId)) return false;
    let response;
    try {
      response = await fetcher(`${origin}/relay/permit`, {
        method: 'POST', redirect: 'manual', cache: 'no-store', signal: permitSignal,
        headers: { Authorization: `Bearer ${relayToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: job.id, claimId: job.claimId }),
      });
    } catch {
      return permitFailure(permitSignal);
    }
    void response.body?.cancel().catch(() => {});
    if (lifetime.aborted) return false;
    if (permitSignal.aborted) return permitFailure(permitSignal);
    const { status } = response;
    if ([204, 409, 410].includes(status)) {
      permitFailures = 0;
      return status === 204;
    }
    if (status === 401 || status === 403) pause('worker_unauthorized');
    else if (status >= 300 && status < 400) pause('worker_redirect');
    else if (status === 408 || status === 429 || status >= 500) return permitFailure(permitSignal);
    else pause('worker_rejected_request');
    return false;
  }

  let deliver;
  try { deliver = makeSender({ callbackOrigin, beforeWrite }); }
  catch { return state('paused', 'invalid_callback_origin'); }

  state('started');
  while (!lifetime.aborted) {
    let endedNormally = false;
    const onRelay = (record) => {
      if (record.stage === 'session' && record.outcome === 'session_finished') endedNormally = true;
      if (record.stage !== 'claim' && record.stage !== 'result') return;
      if (record.outcome === 'accepted' || record.outcome === 'not_active') healthy();
      else if (fatalWorkerCodes.has(record.code)) pause(record.code);
      else if (retryableWorkerCodes.has(record.code) && ++workerFailures >= failureLimit) pause('worker_failures');
    };
    try {
      await runner({ workerOrigin: origin, trustedOrigin, relayToken, deliver, fetcher: trackedFetch, signal: lifetime, sessionMs, idlePollMs, logger: onRelay, diagnostics: true });
      if (!endedNormally && !lifetime.aborted) pause('session_ended_early');
    } catch {
      if (!lifetime.aborted) pause('runtime_fault');
    }
  }
  return fault ? state('paused', fault) : state('stopped');
}

async function main() {
  const controller = new AbortController();
  const stop = () => controller.abort();
  const logger = (record) => process.stderr.write(`DotBridge personal relay ${JSON.stringify(record)}\n`);
  const enabled = process.env.DOTBRIDGE_PERSONAL_RELAY_ENABLED === '1';
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  try {
    const directory = process.env.CREDENTIALS_DIRECTORY;
    const relayToken = enabled && directory ? (await readFile(join(directory, 'relay-token'), 'utf8')).trim() : process.env.DOTBRIDGE_RELAY_TOKEN;
    const result = await runPersonalRelay({
      enabled,
      workerOrigin: process.env.DOTBRIDGE_WORKER_ORIGIN,
      trustedOrigin: process.env.DOTBRIDGE_PUBLIC_ORIGIN,
      callbackOrigin: process.env.DOTBRIDGE_CALLBACK_ORIGIN,
      relayToken,
      signal: controller.signal,
      logger,
    });
    if (result.outcome === 'paused') process.exitCode = 1;
  } catch {
    logger({ outcome: 'paused', code: 'startup_failed' });
    process.exitCode = 1;
  } finally {
    process.removeListener('SIGINT', stop);
    process.removeListener('SIGTERM', stop);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
