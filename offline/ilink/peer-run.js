import { createHash } from 'node:crypto';
import { argv, env } from 'node:process';
import { resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

import { isRecord, readJson } from '../../src/http.js';
import { ownerPeerBinding } from '../../wechat/scope.js';
import { createIlinkAdapter } from './adapter.js';
import { createTypingIndicator } from './typing.js';
import { openQrCredentialStore } from './credential-store.js';
import { createOneShotSender, createOneShotWorkerRequest } from './once-adapter.js';
import { openOwnerContext, ownerContextRecorder } from './owner-context.mjs';
import { openAttachmentGray } from './attachment-gray.mjs';
import { ownerAttachmentBindingKey } from './personal-file-bridge.mjs';
import { createPeerAttachmentEgress } from './peer-attachment-egress.mjs';
import { createNativeAttachmentService, loadNativeAttachmentProvider } from '../../host/private-attachment-service.mjs';
import { loadSelectedResultAuthority } from '../../host/selected-result-runtime.mjs';
import { openSeoulSelectedFilePeer } from '../../selected-file-ipc.mjs';
import { createPeerBuildAttestor } from './peer-build-source.mjs';
import { loadPeerBuildDelivery } from './build-delivery-peer-runtime.mjs';
import { openPeerPollState } from './peer-poll-state.js';
import { peerReadiness } from './peer-readiness.js';
import { createOwnerIngressDiagnostic, ownerIngressShape } from './peer-ingress-diagnostics.js';
import { openPrivateFileStore } from './private-file-store.mjs';
import { createIlinkUpdateClient } from './update-client.js';
import { emitReplyDiagnostic } from './reply-diagnostics.js';

const maxTrialMs = 60 * 60_000;
const accountCooldownMs = 60 * 60_000;
const readinessIntervalMs = 5000;
const pollBackoffMs = [1000, 2000];
const ignoredInbound = new Set(['source_rejected', 'context_unavailable', 'pairing_message', 'duplicate', 'project_rejected']);
const isKey = (value) => typeof value === 'string' && value.length === 43 && /^[A-Za-z0-9_-]+$/.test(value);
const isToken = (value) => typeof value === 'string' && value.length > 0 && value.length <= 4096 && !/[^\x21-\x7e]/u.test(value);

function fromBoundPrivatePeer(message, binding) {
  return isRecord(message) && message.from_user_id === binding.senderId && message.to_user_id === binding.botId &&
    (message.group_id === undefined || message.group_id === '') && message.message_type === 1;
}

async function runPeer({
  qrBinding, personalDmConfirmed, expiresAt, signal, readControls, pauseWorker, readUpdates, workerRequest, sendText,
  pollState, readReadiness, rememberOwnerContext, receiveOwnerFile, observeAttachment, startAttachmentEgress, attestBuildSource,
  requireBuildEgress, resolveAttachmentReference, traceAttachmentReferences, ingressDiagnostic, request,
  now = Date.now, pause = delay, log = () => {},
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
  let attachmentEgress;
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
    allowVoice: service,
    typing: service ? createTypingIndicator({ request, signal: lifetime, ended, log,
      botToken: qrBinding.botToken, senderId: binding.senderId }) : undefined,
    async verifyDirect(evidence) {
      return attested.delete(evidence) ? evidence : null;
    },
    credentialStore: { async load() { return { binding, botToken: qrBinding.botToken }; } },
    workerRequest(path, data, proof) {
      if (service && ended()) throw new Error('subscription_closed');
      return workerRequest(path, data, lifetime, proof);
    },
    attestBuildSource: service && attestBuildSource ? async (envelope, delivery) => {
      if (requireBuildEgress && !attachmentEgress) return null;
      const live = await readActiveAttachmentSubscription(lifetime);
      if (!live || ended()) return null;
      return attestBuildSource({ envelope, delivery, subscriptionId: live, readyAt: acceptAfter });
    } : undefined,
    resolveAttachmentReference: service && resolveAttachmentReference ? async (reference) => {
      const expected = subscriptionId;
      if (!expected || ended()) return null;
      const attachmentId = await resolveAttachmentReference({ ...reference, subscriptionId: expected });
      if (!attachmentId || ended()) return null;
      return await readActiveAttachmentSubscription(lifetime) === expected && !ended() ? attachmentId : null;
    } : undefined,
    sendText(data) {
      if (service && ended()) throw new Error('subscription_closed');
      return sendText({ ...data, signal: data.signal ? AbortSignal.any([lifetime, data.signal]) : lifetime });
    },
    replyDiagnostic: log,
    attachmentReferenceDiagnostic: service && traceAttachmentReferences ? log : undefined,
    rememberOwnerContext,
    rememberAttachmentContext: service && startAttachmentEgress
      ? (evidence) => attachmentEgress?.rememberReplyContext({ ...evidence, subscriptionId }) : undefined,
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

  async function readActiveAttachmentSubscription(signal) {
    const remaining = deadline - now();
    const expectedId = subscriptionId;
    if (!expectedId || remaining <= 0 || lifetime.aborted || signal?.aborted) return null;
    const timeout = AbortSignal.timeout(Math.min(readinessIntervalMs, remaining));
    const check = AbortSignal.any([lifetime, timeout, ...(signal ? [signal] : [])]);
    const reading = await readReadiness(check);
    const state = reading?.state;
    const sub = state?.subscription;
    return !check.aborted && !reading?.failure && state?.bindingFingerprint === expectedFingerprint &&
      controlFailure(state) === null && expectedId === subscriptionId && sub?.id === expectedId &&
      Number.isSafeInteger(sub.expiresAt) && now() < Math.min(deadline, sub.expiresAt) ? expectedId : null;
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
        if (!lifetime.aborted) observeAttachment?.('poll_failed');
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
      if (!Array.isArray(batch?.messages) || typeof batch.cursor !== 'string') {
        observeAttachment?.('poll_failed');
        return fail('source_unavailable');
      }
      observeAttachment?.('poll_ok');
      for (const message of batch.messages) {
        if (ended()) return;
        // This gate lives in the one confirmed personal QR transport. An empty group field
        // supplies no authority by itself. IDs must match the verified scanner and bot.
        if (!fromBoundPrivatePeer(message, binding)) {
          if (ingressDiagnostic && message?.from_user_id === binding.senderId && message.to_user_id === binding.botId) {
            const report = ingressDiagnostic.beginMedia
              ? ingressDiagnostic.beginMedia(ownerIngressShape(message.item_list)) : ingressDiagnostic;
            report?.('owner', 'route_rejected');
          }
          continue;
        }
        const items = message.item_list;
        const shape = ingressDiagnostic && ownerIngressShape(items);
        const ownerReport = ingressDiagnostic?.beginMedia ? ingressDiagnostic.beginMedia(shape) : ingressDiagnostic;
        ownerReport?.('shape', shape);
        const outsideTextShape = !Array.isArray(items) || items.length !== 1 ||
          !(items[0]?.type === 1 || (service && items[0]?.type === 3));
        if (!Number.isSafeInteger(message.create_time_ms) || message.create_time_ms <= acceptAfter) {
          if (outsideTextShape) observeAttachment?.('envelope_time_rejected');
          ownerReport?.('owner', 'envelope_time_rejected');
          continue;
        }
        if (receiveOwnerFile && Array.isArray(items) && items.length === 1 && [2, 4, 5].includes(items[0]?.type)) {
          try { await receiveOwnerFile(message, { startedAt: acceptAfter, pairingId: qrBinding.pairingId,
            readActiveSubscription: readActiveAttachmentSubscription, signal: lifetime,
            ...(ownerReport ? { ingressDiagnostic: ownerReport } : {}) }); }
          catch {
            ownerReport?.('attachment', 'intake_unavailable');
            log({ stage: 'attachment', outcome: 'intake_unavailable' });
          }
          continue;
        }
        if (outsideTextShape) observeAttachment?.('unsupported_envelope');
        const envelope = { kind: 'live', chatType: 'direct', ...binding, message };
        attested.add(envelope);
        accepting = true;
        try {
          const outcome = await adapter.acceptInbound(envelope);
          if (!outsideTextShape) {
            ownerReport?.('text', outcome.ok ? 'accepted' :
              ignoredInbound.has(outcome.code) || outcome.code === 'intake_unavailable' ? outcome.code : 'intake_rejected');
          }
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
      let waitMs = 1500;
      if (received && !accepting) {
        const result = await adapter.replyOnce();
        if (result.outcome === 'submitted' && result.reported) {
          log({ stage: 'reply', outcome: 'submitted' });
          waitMs = 500;
        } else if (result.outcome === 'unknown' && result.isolated === true && result.reported) log({ stage: 'reply', outcome: 'unknown_isolated' });
        else if (result.outcome === 'unknown' && result.circuitOpen === true && result.reported) return fail('reply_circuit_open');
        else if (result.outcome !== 'idle') {
          const reason = result.outcome === 'unknown' ? 'reply_unknown' : 'reply_unavailable';
          return fail(reason);
        }
      }
      await pause(waitMs, undefined, { signal: lifetime });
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
      ingressDiagnostic?.('probe', 'ready');
      if (service && startAttachmentEgress) {
        attachmentEgress = await startAttachmentEgress({ signal: lifetime, readActiveSubscription: readActiveAttachmentSubscription });
      }
      await Promise.all([
        run(receive, 'source_unavailable'), run(reply, 'reply_unavailable'),
        ...(service ? [run(monitorLease, 'subscription_unready')] : []),
      ]);
    }
  } finally {
    const closingEgress = attachmentEgress?.close();
    if (shouldPause && bindingMatches !== false) {
      try { workerPaused = await pauseWorker() === true; } catch { /* Report the unverified pause. */ }
    }
    await closingEgress;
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

export async function mountAttachmentEgress({
  configuration, directory, loadPairing, loadOwnerContext, readActiveSubscription, request, now, signal, pairingKey,
  openSelectedPeer = openSeoulSelectedFilePeer, diagnostic,
}) {
  let store;
  let egress;
  let unregister;
  let pendingBuilds;
  let selectedPeer;
  async function close() {
    try {
      const stopped = egress?.close();
      try { void Promise.resolve(unregister?.()).catch(() => {}); }
      catch { /* The attachment lifetime is already closed. */ }
      await stopped;
      await selectedPeer?.close();
      await pendingBuilds;
    } catch { /* Attachment cleanup does not change the Peer outcome. */ }
    finally {
      try { store?.close(); } catch { /* The optional handle is no longer used. */ }
      try { configuration.selectedResultAuthority?.close(); } catch { /* Upload state is no longer used. */ }
    }
  }
  try {
    store = openPrivateFileStore(directory, { now, eventArtifacts: true });
    if (configuration.createProvider) {
      const native = createNativeAttachmentService({ createProvider: configuration.createProvider, store,
        loadPairing, readActiveSubscription, now, signal, bindingKey: pairingKey });
      configuration = { ...configuration, ...native };
    }
    const selected = configuration.selectedResultAuthority;
    if (selected) {
      if (configuration.xiaozhiReturn) throw new Error('selected_result_configuration_conflict');
      const readApprovedIntent = async scope => {
        if (scope.bindingKey !== pairingKey || !await loadPairing() ||
            await readActiveSubscription(signal) !== scope.subscriptionId) return null;
        return selected.readApprovedIntent(scope);
      };
      const current = async scope => selected.inFlight(scope) && Boolean(await readApprovedIntent(scope)) &&
        selected.inFlight(scope) && !signal.aborted;
      const submitOnce = async (scope, send) => {
        const intent = await readApprovedIntent(scope);
        if (!intent || !await current(scope)) return { outcome: 'rejected' };
        return send(intent, { stillAuthorized: () => current(scope) });
      };
      const submitEventAttachment = async (scope, options) => {
        const trace = typeof diagnostic === 'function' && typeof scope.eventId === 'string' &&
          typeof scope.fileId === 'string' && createHash('sha256')
            .update(JSON.stringify(['attachment-send-diagnostic/v1', scope.eventId, scope.fileId]))
            .digest('hex').slice(0, 16);
        const log = trace ? row => diagnostic({ ...row, trace }) : undefined;
        const paired = await loadPairing();
        if (!paired || !egress?.sendEventAttachment || !await current(scope)) {
          emitReplyDiagnostic(log, 'attachment_peer', 'rejected', 'authorization_rejected');
          return { outcome: 'rejected' };
        }
        const binding = ownerPeerBinding({ accountId: paired.botId, botId: paired.botId, senderId: paired.scannerId });
        const result = await egress.sendEventAttachment({ eventId: scope.eventId, fileId: scope.fileId, versionId: scope.versionId,
          binding, grantId: scope.grantId, subscriptionId: scope.subscriptionId, stillAuthorized: () => current(scope) },
        { ...options, diagnostic: log });
        if (result?.outcome === 'rejected') emitReplyDiagnostic(log, 'attachment_peer', 'rejected', 'peer_rejected');
        return result;
      };
      selectedPeer = await openSelectedPeer({ enabled: true, directory, signal, now, readApprovedIntent, checkpoint: selected.checkpoint,
        ...(selected.submitEnabled && { submitOnce, submitEventAttachment,
          hasContext: scope => egress?.hasContext(scope) ?? false }) });
      configuration = { ...configuration,
        existingApk: configuration.existingApk ?? (selected.verification ? { verification: selected.verification } : undefined),
        xiaozhiReturn: { ...selectedPeer.xiaozhiReturn, isReserved: selected.isReserved } };
    }
    egress = createPeerAttachmentEgress({
      request, store, loadPairing, loadOwnerContext, readActiveSubscription,
      ...(selected?.submitEnabled && { selectedResultLifetimeMs: 2 * 60 * 60_000 }),
      existingApk: configuration.existingApk, generatedResult: configuration.generatedResult,
      builtResult: configuration.builtResult, xiaozhiReturn: configuration.xiaozhiReturn,
      now, signal,
    });
    const registered = configuration.register?.(Object.freeze({
      sendExistingApk: egress.sendExistingApk,
      sendGeneratedResult: egress.sendGeneratedResult,
      ...(egress.sendEventAttachment && { sendEventAttachment: egress.sendEventAttachment }),
      ...(configuration.builtResult ? { sendBuiltResult: egress.sendBuiltResult } : {}),
    }));
    if (registered !== undefined && typeof registered !== 'function') {
      void Promise.resolve(registered).catch(() => {});
      throw new TypeError('Attachment registration must be synchronous');
    }
    unregister = registered;
    if (configuration.builtResult?.pollPending === true) {
      pendingBuilds = (async () => {
        while (!signal.aborted) {
          await delay(4000, undefined, { signal });
          await egress.flushPendingBuild();
        }
      })().catch(() => {});
    }
    return { rememberReplyContext: egress.rememberReplyContext, close };
  } catch {
    void close();
    return null;
  }
}

export async function runPeerCli({
  args = argv.slice(2), environment = env, signal, emit = (row) => console.log(JSON.stringify(row)),
  openStore = openQrCredentialStore, openPollState = openPeerPollState, request = fetch, now = Date.now, pause = delay,
  ownerFileBridge, attachmentEgress, peerBuildSource, loadBuildPrivateKey,
} = {}) {
  const service = args[0] === 'service';
  if (args.length !== 1 || (!service && args[0] !== 'trial') || environment.DOTBRIDGE_PEER_DM_CONFIRMED !== '1') {
    emit({ outcome: 'closed' });
    return 1;
  }
  let gray;
  try {
    const expiresAt = Number(environment.DOTBRIDGE_PEER_EXPIRES_AT);
    const remaining = expiresAt - now();
    const origin = environment.DOTBRIDGE_PEER_ORIGIN;
    const adapterKey = environment.DOTBRIDGE_PEER_ADAPTER_KEY;
    const opsKey = environment.DOTBRIDGE_PEER_OPS_KEY;
    if ((!service && (!/^[0-9]{13}$/.test(environment.DOTBRIDGE_PEER_EXPIRES_AT ?? '') ||
        remaining <= 0 || remaining > maxTrialMs)) || !isKey(opsKey) || !isKey(adapterKey) || opsKey === adapterKey ||
        environment.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw new Error('configuration_unavailable');
    const stateParent = environment.DOTBRIDGE_ILINK_STATE_PARENT;
    const qrStore = await openStore(stateParent);
    const qrBinding = await qrStore.load();
    let createProvider;
    if (service) {
      try { createProvider = await loadNativeAttachmentProvider(environment); }
      catch { emit({ stage: 'native_attachments', outcome: 'unavailable' }); }
    }
    if (createProvider) {
      if (attachmentEgress?.existingApk || attachmentEgress?.generatedResult || attachmentEgress?.xiaozhiReturn || attachmentEgress?.register) {
        throw new Error('native_attachment_configuration_conflict');
      }
      attachmentEgress = { ...attachmentEgress, createProvider };
    }
    if (service && environment.DOTBRIDGE_ATTACHMENT_GRAY_DIR) {
      try {
        const selectedResultAuthority = loadSelectedResultAuthority(environment,
          { role: 'peer', bindingKey: ownerAttachmentBindingKey(qrBinding), signal });
        if (selectedResultAuthority) attachmentEgress = { ...attachmentEgress, selectedResultAuthority };
      } catch { emit({ stage: 'selected_result', outcome: 'unavailable' }); }
    }
    const buildDelivery = service && loadPeerBuildDelivery({ environment, qrBinding, now, loadPrivateKey: loadBuildPrivateKey });
    if (buildDelivery) {
      if (peerBuildSource !== undefined || attachmentEgress?.builtResult !== undefined) {
        throw new Error('peer_build_configuration_conflict');
      }
      peerBuildSource = buildDelivery.source;
      attachmentEgress = { ...attachmentEgress, builtResult: buildDelivery.builtResult };
    }
    const workerRequest = createOneShotWorkerRequest({ origin, trustedOrigin: environment.DOTBRIDGE_PUBLIC_ORIGIN,
      adapterKey, request, allowReplyIsolation: service, allowPeerBuildSource: service && peerBuildSource !== undefined });
    const controls = peerOps({ origin, opsKey, request });
    const readReadiness = service ? peerReadiness({
      origin, opsKey, request, timeoutMs: readinessIntervalMs,
    }) : undefined;
    let attestBuildSource;
    if (service && peerBuildSource !== undefined) {
      let sign;
      try { sign = createPeerBuildAttestor({ ...peerBuildSource, origin }); }
      catch { /* An unavailable signing identity only closes the fixed build command. */ }
      const bindingKey = ownerAttachmentBindingKey(qrBinding);
      attestBuildSource = async (source) => {
        if (!sign || !bindingKey) return null;
        const current = await qrStore.load();
        if (ownerAttachmentBindingKey(current) !== bindingKey || current.botToken !== qrBinding.botToken) return null;
        return sign({ ...source, bindingKey, now: now() });
      };
    }
    if (service && !ownerFileBridge && environment.DOTBRIDGE_ATTACHMENT_GRAY_DIR) {
      gray = await openAttachmentGray({ directory: environment.DOTBRIDGE_ATTACHMENT_GRAY_DIR, loadBinding: () => qrStore.load(), now,
        largeInbound: environment.DOTBRIDGE_ATTACHMENT_HANDOFF_V2 === '1' });
    }
    let fileBridge = ownerFileBridge;
    if (gray) {
      const attachmentRequest = createOneShotWorkerRequest({ origin, trustedOrigin: environment.DOTBRIDGE_PUBLIC_ORIGIN,
        adapterKey, request, allowAttachmentIntake: true });
      fileBridge = gray.createIntake({
        request, emit, pairingKey: ownerAttachmentBindingKey(qrBinding),
        classifyAttachment: environment.DOTBRIDGE_ATTACHMENT_HANDOFF === '1',
        async publish(data, signal) {
          const response = await attachmentRequest('/personal/attachments/inbound', data, signal);
          await response.body?.cancel();
          return response.status === 202;
        },
      });
    }
    const rememberOwnerContext = service && environment.DOTBRIDGE_PEER_CONTEXT_CACHE === '1'
      ? ownerContextRecorder(() => openOwnerContext(stateParent, qrBinding, { now }))
      : undefined;
    const startAttachmentEgress = service &&
      (attachmentEgress?.selectedResultAuthority || attachmentEgress?.createProvider || ((typeof attachmentEgress?.register === 'function' ||
      attachmentEgress?.builtResult?.pollPending === true) &&
      (attachmentEgress.existingApk || attachmentEgress.generatedResult || attachmentEgress.builtResult || attachmentEgress.xiaozhiReturn))) &&
      environment.DOTBRIDGE_ATTACHMENT_GRAY_DIR
      ? async ({ signal, readActiveSubscription }) => {
        const pairingKey = ownerAttachmentBindingKey(qrBinding);
        if (!pairingKey) return null;
        const loadPairing = async () => {
          const current = await qrStore.load();
          return ownerAttachmentBindingKey(current) === pairingKey && current.botToken === qrBinding.botToken ? current : null;
        };
        let ownerContext;
        const loadOwnerContext = async () => {
          if (!rememberOwnerContext || !(await loadPairing())) return null;
          ownerContext ??= await openOwnerContext(stateParent, qrBinding, { now });
          return ownerContext.load();
        };
        const mounted = await mountAttachmentEgress({
          configuration: attachmentEgress, directory: environment.DOTBRIDGE_ATTACHMENT_GRAY_DIR,
          request, loadPairing, loadOwnerContext, readActiveSubscription, now, signal, pairingKey, diagnostic: emit,
        });
        if (attachmentEgress.createProvider) emit({ stage: 'native_attachments', outcome: mounted ? 'mounted' : 'unavailable' });
        if (attachmentEgress.selectedResultAuthority) emit({ stage: 'selected_result', outcome: mounted ? 'mounted' : 'unavailable' });
        return mounted;
      } : undefined;
    const receiveOwnerFile = service && typeof fileBridge?.receive === 'function'
      ? (message, options) => fileBridge.receive(message, options)
      : undefined;
    const observeAttachment = service && typeof fileBridge?.observe === 'function'
      ? (outcome) => fileBridge.observe(outcome)
      : undefined;
    const ingressDiagnostic = service ? createOwnerIngressDiagnostic({
      until: environment.DOTBRIDGE_OWNER_INGRESS_DIAGNOSTIC_UNTIL_MS,
      mediaEvents: environment.DOTBRIDGE_OWNER_INGRESS_DIAGNOSTIC_MEDIA_EVENTS, emit, now,
    }) : undefined;
    let accountState;
    const outcome = await runPeer({
      qrBinding, personalDmConfirmed: true, expiresAt, signal, log: emit, workerRequest, readReadiness, rememberOwnerContext, request,
      receiveOwnerFile, observeAttachment, startAttachmentEgress, attestBuildSource, requireBuildEgress: Boolean(buildDelivery),
      ingressDiagnostic,
      resolveAttachmentReference: environment.DOTBRIDGE_ATTACHMENT_HANDOFF === '1' ? gray?.resolveAttachmentReference : undefined,
      traceAttachmentReferences: environment.DOTBRIDGE_ATTACHMENT_HANDOFF === '1',
      now, pause,
      readUpdates: createIlinkUpdateClient({ request, timeoutMs: 45_000, diagnostic: ingressDiagnostic }).read,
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
  } finally {
    gray?.close();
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
