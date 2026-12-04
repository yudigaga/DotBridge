import { createHash } from 'node:crypto';
import { argv, env } from 'node:process';
import { resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

import { isRecord, readJson } from '../../src/http.js';
import { ownerPeerBinding } from '../../wechat/scope.js';
import { createIlinkAdapter } from './adapter.js';
import { openQrCredentialStore } from './credential-store.js';
import { createOneShotSender, createOneShotWorkerRequest } from './once-adapter.js';
import { openOwnerContext, ownerContextRecorder } from './owner-context.mjs';
import { openPeerPollState } from './peer-poll-state.js';
import { peerReadiness } from './peer-readiness.js';
import { createIlinkUpdateClient } from './update-client.js';

const maxTrialMs = 60 * 60_000;
const accountCooldownMs = 60 * 60_000;
const readinessIntervalMs = 5000;
const pollBackoffMs = [1000, 2000];
const ignoredInbound = new Set(['source_rejected', 'context_unavailable', 'pairing_message', 'duplicate', 'project_rejected']);
const isKey = (value) => typeof value === 'string' && value.length === 43 && /^[A-Za-z0-9_-]+$/.test(value);
const isToken = (value) => typeof value === 'string' && value.length > 0 && value.length <= 4096 && !/[^\x21-\x7e]/u.test(value);

function fromBoundPrivatePeer(message, binding, startedAt) {
  return isRecord(message) && message.from_user_id === binding.senderId && message.to_user_id === binding.botId &&
    (message.group_id === undefined || message.group_id === '') && message.message_type === 1 &&
    Number.isSafeInteger(message.create_time_ms) && message.create_time_ms > startedAt;
}

async function runPeer({
  qrBinding, personalDmConfirmed, expiresAt, signal, readControls, pauseWorker, readUpdates, workerRequest, sendText,
  pollState, readReadiness, rememberOwnerContext, now = Date.now, pause = delay, log = () => {},
}) {
  const startedAt = now();
  const binding = ownerPeerBinding({ accountId: qrBinding?.botId, botId: qrBinding?.botId, senderId: qrBinding?.scannerId });
  const service = Boolean(readReadiness);
  const invalidTrial = !Number.isSafeInteger(expiresAt) || expiresAt <= startedAt || expiresAt - startedAt > maxTrialMs;
  if (personalDmConfirmed !== true || !binding || !isToken(qrBinding?.botToken) || signal?.aborted ||
      (!service && invalidTrial)) return { outcome: 'closed' };

  const stop = new AbortController();
  const lifetime = AbortSignal.any([
    stop.signal, ...(service ? [] : [AbortSignal.timeout(expiresAt - startedAt)]), ...(signal ? [signal] : []),
  ]);
  const attested = new WeakSet();
  let deadline = service ? Infinity : expiresAt;
  let acceptAfter = startedAt;
  let poll = { cursor: '', cooldownUntil: 0 };
  let fault;
  let accepting = false;
  let received = false;
  let subscriptionId;
  let bindingMatches;
  let firstReadinessFailure = false;
  const ended = () => {
    if (lifetime.aborted) return true;
    if (now() < deadline) return false;
    if (service) {
      fault = 'subscription_expired';
      stop.abort();
    }
    return true;
  };
  const fail = (code) => {
    if (!ended()) {
      fault = code;
      stop.abort();
    }
  };
  const adapter = createIlinkAdapter({
    async verifyDirect(evidence) {
      return attested.delete(evidence) ? evidence : null;
    },
    credentialStore: { async load() { return { binding, botToken: qrBinding.botToken }; } },
    workerRequest(path, data) {
      if (service && ended()) throw new Error('subscription_closed');
      return workerRequest(path, data, lifetime);
    },
    sendText(data) {
      if (service && ended()) throw new Error('subscription_closed');
      return sendText({ ...data, signal: data.signal ? AbortSignal.any([lifetime, data.signal]) : lifetime });
    },
    replyDiagnostic: log,
    rememberOwnerContext,
    verifyUnknownReplyIsolation: service ? verifyIsolationReadiness : undefined,
    now,
  });

  const expectedFingerprint = service ? createHash('sha256').update(JSON.stringify(binding)).digest('hex') : undefined;
  function bindingFailure({ state, failure }) {
    if (failure) return failure;
    if (typeof state?.bindingFingerprint !== 'string') return 'invalid_response';
    bindingMatches = state.bindingFingerprint === expectedFingerprint;
    return bindingMatches ? null : 'binding_mismatch';
  }
  function controlFailure(state) {
    if (!['off', 'manual', 'auto'].includes(state.mode) || typeof state.repliesEnabled !== 'boolean') {
      return 'invalid_response';
    }
    return state.mode === 'auto' && state.repliesEnabled === true ? null : 'controls_unready';
  }
  function updateLease(state) {
    const controlsFailure = controlFailure(state);
    if (controlsFailure) return controlsFailure;
    const { subscription: sub } = state;
    if (sub === null) return 'subscription_missing';
    if (typeof sub?.id !== 'string' || !/^sub_[a-f0-9]{64}$/.test(sub.id) ||
        !Number.isSafeInteger(sub.expiresAt)) return 'invalid_response';
    if (subscriptionId && sub.id !== subscriptionId) return 'subscription_changed';
    if (sub.expiresAt <= now()) return 'subscription_expired';
    subscriptionId = sub.id;
    deadline = sub.expiresAt;
    return null;
  }
  function reportReadinessFailure(phase, code, { httpStatus, ref, workerReason }) {
    if (firstReadinessFailure) return;
    firstReadinessFailure = true;
    log({
      stage: 'readiness', outcome: 'failed', phase, code,
      ...(httpStatus === undefined ? {} : { httpStatus }),
      ...(ref ? { ref } : {}),
      ...(workerReason ? { workerReason } : {}),
    });
  }

  async function verifyIsolationReadiness() {
    if (ended()) return false;
    const cutoff = AbortSignal.timeout(Math.min(readinessIntervalMs, Math.max(1, deadline - now())));
    const reading = await readReadiness(AbortSignal.any([lifetime, cutoff]));
    if (ended()) return false;
    const failure = bindingFailure(reading) ?? updateLease(reading.state);
    if (failure) reportReadinessFailure('monitor', failure, reading);
    return failure === null;
  }

  if (!service) {
    try {
      const controls = await readControls(lifetime);
      if (controls?.mode !== 'auto' || controls.repliesEnabled !== true) return { outcome: 'not_ready' };
    } catch { return { outcome: 'not_ready' }; }
  }

  async function monitorLease() {
    while (!ended()) {
      await pause(Math.min(readinessIntervalMs, deadline - now()), undefined, { signal: lifetime });
      if (ended()) return;
      const deadlineSignal = AbortSignal.timeout(Math.min(readinessIntervalMs, Math.max(1, deadline - now())));
      const reading = await readReadiness(AbortSignal.any([lifetime, deadlineSignal]));
      // A lease that already expired cannot be revived by a late readiness response.
      if (ended()) {
        if (fault === 'subscription_expired') {
          reportReadinessFailure('monitor', reading.failure ?? 'subscription_expired', reading);
        }
        return;
      }
      const failure = bindingFailure(reading) ?? updateLease(reading.state);
      if (failure) {
        reportReadinessFailure('monitor', failure, reading);
        return fail('subscription_unready');
      }
    }
  }

  async function savePoll(value) {
    try {
      await pollState?.save(value);
      poll = value;
      return true;
    } catch {
      fault = 'poll_state_unavailable';
      stop.abort();
      return false;
    }
  }

  async function receive() {
    let failures = 0;
    while (!ended()) {
      let batch;
      try {
        batch = await readUpdates({ botToken: qrBinding.botToken, cursor: poll.cursor, signal: lifetime });
        failures = 0;
      } catch (error) {
        if (error?.code === 'account_cooldown') {
          fault = 'account_cooldown';
          stop.abort();
          await savePoll({ cursor: poll.cursor, cooldownUntil: now() + accountCooldownMs });
          return;
        }
        if (ended()) return;
        const backoff = pollBackoffMs[failures++];
        if (backoff === undefined) return fail('source_unavailable');
        await pause(backoff, undefined, { signal: lifetime });
        continue;
      }
      if (ended()) return;
      if (!Array.isArray(batch?.messages) || typeof batch.cursor !== 'string') return fail('source_unavailable');
      for (const message of batch.messages) {
        if (ended()) return;
        // This gate lives in the one confirmed personal QR transport. An empty group field
        // supplies no authority by itself. IDs must match the verified scanner and bot.
        if (!fromBoundPrivatePeer(message, binding, acceptAfter)) continue;
        const envelope = { kind: 'live', chatType: 'direct', ...binding, message };
        attested.add(envelope);
        accepting = true;
        try {
          const outcome = await adapter.acceptInbound(envelope);
          if (outcome.ok) {
            received = true;
            log({ stage: 'inbound', outcome: 'accepted' });
          } else if (!ignoredInbound.has(outcome.code)) {
            return fail(outcome.code === 'intake_unavailable' ? 'intake_unavailable' : 'intake_rejected');
          }
        } finally { accepting = false; }
      }
      if (ended()) return;
      if (batch.cursor && batch.cursor !== poll.cursor &&
          !await savePoll({ cursor: batch.cursor, cooldownUntil: 0 })) return;
      if (!batch.messages.length) await pause(500, undefined, { signal: lifetime });
    }
  }

  async function reply() {
    while (!ended()) {
      if (received && !accepting) {
        const result = await adapter.replyOnce();
        if (result.outcome === 'submitted' && result.reported) log({ stage: 'reply', outcome: 'submitted' });
        else if (result.outcome === 'unknown' && result.isolated === true && result.reported) log({ stage: 'reply', outcome: 'unknown_isolated' });
        else if (result.outcome === 'unknown' && result.circuitOpen === true && result.reported) return fail('reply_circuit_open');
        else if (result.outcome !== 'idle') {
          const reason = result.outcome === 'unknown' ? 'reply_unknown' : 'reply_unavailable';
          return fail(reason);
        }
      }
      await pause(1500, undefined, { signal: lifetime });
    }
  }

  const run = async (action, failure) => {
    try { await action(); } catch { fail(failure); }
    finally { stop.abort(); }
  };
  let workerPaused = false;
  let shouldPause = !service;
  try {
    if (service) {
      const reading = await readReadiness(lifetime);
      const scopeFailure = bindingFailure(reading);
      if (scopeFailure) {
        reportReadinessFailure('startup', scopeFailure, reading);
        return { outcome: 'not_ready' };
      }
      const { state } = reading;
      if (state.mode === 'off' && state.repliesEnabled === false) return { outcome: 'off' };
      if (state.mode !== 'auto') {
        reportReadinessFailure('startup', controlFailure(state), reading);
        return { outcome: 'not_ready' };
      }
      shouldPause = true;
      const failure = updateLease(state);
      if (failure) {
        reportReadinessFailure('startup', failure, reading);
        fail('subscription_unready');
      }
    }
    if (!ended()) {
      try {
        if (pollState) poll = await pollState.load();
        if (typeof poll?.cursor !== 'string' || !Number.isSafeInteger(poll.cooldownUntil) || poll.cooldownUntil < 0) {
          throw new Error('invalid_poll_state');
        }
      } catch { fail('poll_state_unavailable'); }
      if (!ended() && poll.cooldownUntil > now()) fail('account_cooldown');
    }
    if (!ended()) {
      if (service) acceptAfter = now();
      log({ stage: service ? 'service' : 'trial', outcome: 'ready' });
      await Promise.all([
        run(receive, 'source_unavailable'), run(reply, 'reply_unavailable'),
        ...(service ? [run(monitorLease, 'subscription_unready')] : []),
      ]);
    }
  } finally {
    if (shouldPause && bindingMatches !== false) {
      try { workerPaused = await pauseWorker() === true; } catch { /* Report the unverified pause. */ }
    }
  }
  return { outcome: fault ? 'paused' : 'stopped', ...(fault ? { code: fault } : {}), workerPaused };
}

export function runPeerTrial(options) {
  return runPeer({ ...options, readReadiness: undefined });
}

function peerOps({ origin, opsKey, request, path = '/personal/controls', timeoutMs = 8000 }) {
  const url = new URL(path, origin);
  return async (signal, off = false) => {
    const deadline = AbortSignal.timeout(timeoutMs);
    const bounded = signal ? AbortSignal.any([signal, deadline]) : deadline;
    bounded.throwIfAborted();
    const response = await request(url, {
      method: off ? 'POST' : 'GET', redirect: 'manual', cache: 'no-store', credentials: 'omit', signal: bounded,
      headers: { Authorization: 'Bearer ' + opsKey, 'Content-Type': 'application/json' },
      ...(off ? { body: JSON.stringify({ mode: 'off', repliesEnabled: false }) } : {}),
    });
    if (bounded.aborted || response.status !== 200 || response.redirected || (response.url && response.url !== url.href)) {
      await response.body?.cancel().catch(() => {});
      return null;
    }
    const state = await readJson(response, 1024);
    bounded.throwIfAborted();
    return state;
  };
}

export async function runPeerCli({
  args = argv.slice(2), environment = env, signal, emit = (row) => console.log(JSON.stringify(row)),
  openStore = openQrCredentialStore, openPollState = openPeerPollState, request = fetch, now = Date.now, pause = delay,
} = {}) {
  const service = args[0] === 'service';
  if (args.length !== 1 || (!service && args[0] !== 'trial') || environment.DOTBRIDGE_PEER_DM_CONFIRMED !== '1') {
    emit({ outcome: 'closed' });
    return 1;
  }
  try {
    const expiresAt = Number(environment.DOTBRIDGE_PEER_EXPIRES_AT);
    const remaining = expiresAt - now();
    const origin = environment.DOTBRIDGE_PEER_ORIGIN;
    const adapterKey = environment.DOTBRIDGE_PEER_ADAPTER_KEY;
    const opsKey = environment.DOTBRIDGE_PEER_OPS_KEY;
    if ((!service && (!/^[0-9]{13}$/.test(environment.DOTBRIDGE_PEER_EXPIRES_AT ?? '') ||
        remaining <= 0 || remaining > maxTrialMs)) || !isKey(opsKey) || !isKey(adapterKey) || opsKey === adapterKey ||
        environment.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw new Error('configuration_unavailable');
    const workerRequest = createOneShotWorkerRequest({ origin, trustedOrigin: environment.DOTBRIDGE_PUBLIC_ORIGIN,
      adapterKey, request, allowReplyIsolation: service });
    const controls = peerOps({ origin, opsKey, request });
    const readReadiness = service ? peerReadiness({
      origin, opsKey, request, timeoutMs: readinessIntervalMs,
    }) : undefined;
    const stateParent = environment.DOTBRIDGE_ILINK_STATE_PARENT;
    const qrBinding = await (await openStore(stateParent)).load();
    const rememberOwnerContext = service && environment.DOTBRIDGE_PEER_CONTEXT_CACHE === '1'
      ? ownerContextRecorder(() => openOwnerContext(stateParent, qrBinding, { now }))
      : undefined;
    let accountState;
    const outcome = await runPeer({
      qrBinding, personalDmConfirmed: true, expiresAt, signal, log: emit, workerRequest, readReadiness, rememberOwnerContext, now, pause,
      readUpdates: createIlinkUpdateClient({ request, timeoutMs: 45_000 }).read,
      sendText: createOneShotSender({ request }),
      readControls: controls,
      pollState: {
        async load() {
          accountState = await openPollState(stateParent, qrBinding);
          return accountState.load();
        },
        async save(value) { await accountState.save(value); },
      },
      async pauseWorker() {
        if (!await controls(undefined, true)) return false;
        const state = await controls();
        return state?.mode === 'off' && state.repliesEnabled === false;
      },
    });
    emit(outcome);
    return outcome.outcome === 'off' || (outcome.outcome === 'stopped' && outcome.workerPaused) ? 0 : 1;
  } catch {
    emit({ outcome: 'configuration_unavailable' });
    return 1;
  }
}

if (argv[1] && import.meta.url === pathToFileURL(resolve(argv[1])).href) {
  const controller = new AbortController();
  const stop = () => controller.abort();
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  try { process.exitCode = await runPeerCli({ signal: controller.signal }); }
  finally { process.removeListener('SIGINT', stop); process.removeListener('SIGTERM', stop); }
}
