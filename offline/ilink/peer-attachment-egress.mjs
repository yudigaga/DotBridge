import { createHash } from 'node:crypto';
import { isUuid, matchesKeys } from '../../src/http.js';
import { ownerPeerBinding } from '../../wechat/scope.js';
import { inlineAttachmentBytes, selectedOriginalBytes, selectedHandoffBudgetMs } from './attachment-limits.mjs';
import { createEventAttachments } from './event-attachments.mjs';
import { createIlinkFileTransport } from './file-transport.mjs';
import { createOwnerAttachmentSender } from './owner-attachment-sender.mjs';
import { createPersonalFileBridge, ownerAttachmentBindingKey } from './personal-file-bridge.mjs';
import { isAttachmentName } from './private-file-store.mjs';
import { createPinnedArchiveVerifier } from './verify-archive.mjs';
import { emitReplyDiagnostic } from './reply-diagnostics.js';

const apkAction = 'send-existing-signed-apk-to-bound-owner';
const resultKinds = new Set(['image-reply', 'document-reply']);
const leaseId = /^sub_[a-f0-9]{64}$(?![\s\S])/u;
const eventContextMs = 10 * 60_000;
const buildContextMs = 2 * 60 * 60_000;
const artifactFields = ['eventId', 'projectId', 'threadId', 'runId', 'fileId', 'versionId'];
const maxEventContexts = 64;
const opaque = (value, limit = 128) => typeof value === 'string' && value.length > 0 &&
  value.length <= limit && !/[^\x21-\x7e]/u.test(value);
const eventIdValid = value => isUuid(value) && value.length === 36;
const returnFields = ['eventId', 'fileId', 'versionId', 'binding', 'grantId', 'subscriptionId', 'stillAuthorized'];
const approvalFields = ['eventId', 'fileId', 'versionId', 'bindingKey', 'grantId', 'subscriptionId',
  'sourceId', 'approvalId', 'name', 'sha256', 'byteCount', 'expiresAt'];
const sameFields = (a, b, fields) => fields.every(field => a[field] === b[field]);
const rejected = () => ({ outcome: 'rejected' });

function identity(qr) {
  const bindingKey = ownerAttachmentBindingKey(qr);
  if (!bindingKey) return null;
  const binding = ownerPeerBinding({ accountId: qr.botId, botId: qr.botId, senderId: qr.scannerId });
  const key = createHash('sha256').update(JSON.stringify([bindingKey, qr.botToken])).digest('hex');
  return { binding, key };
}

export function createPeerAttachmentEgress({
  request, store, loadPairing, loadOwnerContext, readActiveSubscription, existingApk, generatedResult, builtResult, xiaozhiReturn,
  trustedSelectedResult = false, selectedResultLifetimeMs = eventContextMs, now = Date.now, signal,
} = {}) {
  if (![request, loadPairing, readActiveSubscription, now, store?.has, store?.park, store?.consumeOutbound]
    .every(dependency => typeof dependency === 'function')) {
    throw new TypeError('Private attachment egress unavailable');
  }

  if (!Number.isSafeInteger(selectedResultLifetimeMs) ||
      selectedResultLifetimeMs < eventContextMs || selectedResultLifetimeMs > buildContextMs) {
    throw new TypeError('Invalid selected result lifetime');
  }
  const native = createIlinkFileTransport({ request, eventArtifacts: true, selectedOriginals: true });
  const stop = new AbortController();
  const lifetime = signal ? AbortSignal.any([stop.signal, signal]) : stop.signal;
  const contexts = new Map();
  const apkReady = [loadOwnerContext, existingApk?.readAuthorizedInstruction,
    existingApk?.readCaller, existingApk?.readOriginalVersion].every(dependency => typeof dependency === 'function') &&
    Boolean(existingApk.target && existingApk.verification);
  const resultReady = [generatedResult?.readExecution, generatedResult?.readCaller, generatedResult?.readResult]
    .every(dependency => typeof dependency === 'function');
  const returnReady = [xiaozhiReturn?.readIntent, xiaozhiReturn?.readOriginal, xiaozhiReturn?.submitOnce]
    .every(dependency => typeof dependency === 'function');
  const buildReady = [builtResult?.readExecution, builtResult?.verifyArtifactReceipt,
    builtResult?.readCompletedArtifactIdentifiers, builtResult?.readResult]
    .every(dependency => typeof dependency === 'function') && opaque(builtResult.target?.projectId) &&
    opaque(builtResult.target?.threadId) && Boolean(builtResult.verification);

  function expireContexts(at) {
    for (const [id, context] of contexts) {
      const age = at - context.observedAt;
      if (age < (context.peerBuild ? buildContextMs : eventContextMs)) continue;
      if (returnReady && age < selectedResultLifetimeMs) {
        try {
          const { sourceId, subscriptionId } = context;
          if (xiaozhiReturn.isReserved?.(id, { sourceId, subscriptionId }) === true) continue;
        } catch { /* An unavailable reservation cannot extend the original context. */ }
      }
      contexts.delete(id);
    }
  }

  async function rememberReplyContext({ binding, eventId, sourceId, contextToken, observedAt, subscriptionId,
    peerBuild = false, nativeVideo = false } = {}) {
    if ((peerBuild ? peerBuild !== true || !buildReady : !resultReady && !returnReady) || lifetime.aborted ||
        !eventIdValid(eventId) || !opaque(sourceId) || !opaque(contextToken, 4096) ||
        !Number.isSafeInteger(observedAt) || observedAt <= 0) return false;
    try {
      const observedLease = await readActiveSubscription(lifetime);
      const pair = identity(await loadPairing());
      const at = now();
      if (typeof observedLease !== 'string' || !leaseId.test(observedLease) ||
          (subscriptionId !== undefined && subscriptionId !== observedLease) || !pair || lifetime.aborted ||
          !Number.isSafeInteger(at) || observedAt > at || at - observedAt >= eventContextMs ||
          (binding?.routeKind !== undefined && binding.routeKind !== 'owner-peer') ||
          !['accountId', 'botId', 'senderId'].every(key => binding?.[key] === pair.binding[key])) return false;
      expireContexts(at);
      if (contexts.has(eventId) || contexts.size >= maxEventContexts) return false;
      const { accountId, botId, senderId } = pair.binding;
      contexts.set(eventId, { eventId, sourceId, observedAt, contextToken, peerBuild, pairingKey: pair.key,
        nativeVideo: nativeVideo === true && !peerBuild,
        binding: { accountId, botId, senderId }, chatType: 'direct', subscriptionId: observedLease });
      return true;
    } catch { return false; }
  }

  async function loadReplyContext({ eventId, sourceId }, subscriptionId, peerBuild = false,
    maxAge = peerBuild ? buildContextMs : eventContextMs) {
    const pair = identity(await loadPairing());
    const at = now();
    expireContexts(at);
    const context = contexts.get(eventId);
    if (lifetime.aborted || !pair || context?.pairingKey !== pair.key || context.sourceId !== sourceId ||
        context.subscriptionId !== subscriptionId || context.peerBuild !== peerBuild ||
        at < context.observedAt || at - context.observedAt >= maxAge) return null;
    const { binding, chatType, observedAt, contextToken } = context;
    return { eventId, sourceId, binding: { ...binding }, chatType, observedAt, contextToken };
  }

  async function execute(options, send) {
    const unavailable = () => {
      emitReplyDiagnostic(options?.diagnostic, 'attachment_peer', 'rejected', 'subscription_unavailable');
      return rejected();
    };
    try {
      const activeSignal = options?.signal ? AbortSignal.any([lifetime, options.signal]) : lifetime;
      if (activeSignal.aborted) return unavailable();
      let subscriptionId;
      try { subscriptionId = await readActiveSubscription(activeSignal); }
      catch { return unavailable(); }
      if (typeof subscriptionId !== 'string' || !leaseId.test(subscriptionId) || activeSignal.aborted) return unavailable();
      const live = async () => !activeSignal.aborted &&
        await readActiveSubscription(activeSignal) === subscriptionId && !activeSignal.aborted;
      const activeStore = {
        has(ref) { return !activeSignal.aborted && store.has(ref); },
        park(attachment) { return activeSignal.aborted ? null : store.park(attachment); },
        consumeOutbound(ref) { return activeSignal.aborted ? null : store.consumeOutbound(ref); },
        claimSelected(file) { return activeSignal.aborted ? null : store.claimSelected(file); },
      };
      function guarded(method) {
        return delivery => native[method]({
          ...delivery,
          signal: delivery.signal ? AbortSignal.any([activeSignal, delivery.signal]) : activeSignal,
          stillAuthorized: async () => !activeSignal.aborted && await delivery.stillAuthorized() === true && await live(),
        });
      }
      const transport = { sendFile: guarded('sendFile'), sendImage: guarded('sendImage'), sendVideo: guarded('sendVideo') };
      return await send({ live, transport, store: activeStore, subscriptionId, signal: activeSignal });
    } catch { return rejected(); }
  }

  const egress = Object.freeze({
    ...(returnReady && {
      sendEventAttachment(input, options) {
        if (!matchesKeys(input, returnFields) || !eventIdValid(input.eventId) ||
            typeof input.fileId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$(?![\s\S])/u.test(input.fileId) ||
            typeof input.versionId !== 'string' || !/^sha256-[a-f0-9]{64}$(?![\s\S])/u.test(input.versionId) ||
            !opaque(input.grantId) || typeof input.stillAuthorized !== 'function') return Promise.resolve(rejected());
        const { eventId, fileId, versionId, binding, grantId, stillAuthorized } = input;
        const diagnostic = options?.diagnostic;
        const reject = (code, result = rejected()) => {
          emitReplyDiagnostic(diagnostic, 'attachment_peer', 'rejected', code);
          return result;
        };
        return execute(options, async ({ live, transport, store, subscriptionId, signal: activeSignal }) => {
          if (input.subscriptionId !== subscriptionId) return reject('subscription_unavailable');
          const pairing = await loadPairing();
          const bindingKey = ownerAttachmentBindingKey(pairing);
          const caller = ownerPeerBinding({ accountId: binding?.accountId, botId: binding?.botId, senderId: binding?.senderId });
          if (!bindingKey || binding?.routeKind !== 'owner-peer' || !caller ||
              caller.botId !== pairing.botId || caller.senderId !== pairing.scannerId) return reject('binding_mismatch');
          const selected = Object.freeze({ eventId, fileId, versionId, bindingKey, grantId, subscriptionId });
          const apkVerification = existingApk?.verification;
          const stillLive = async () => await live() && await stillAuthorized() === true &&
            ownerAttachmentBindingKey(await loadPairing()) === bindingKey;
          const read = async () => {
            if (!await stillLive()) return null;
            const record = await xiaozhiReturn.readIntent(selected);
            if (!matchesKeys(record, approvalFields) || !sameFields(record, selected, Object.keys(selected)) ||
                !isAttachmentName(record.name, { allowApk: true, allowMp4: true })) return null;
            if (/\.apk$/iu.test(record.name) && !apkVerification && trustedSelectedResult !== true) {
              return reject('apk_verifier_unavailable', null);
            }
            return record.versionId === 'sha256-' + record.sha256 &&
              opaque(record.sourceId) && opaque(record.approvalId) && Number.isSafeInteger(record.byteCount) &&
              record.byteCount > 0 && record.byteCount <= (/\.(?:png|jpe?g)$/iu.test(record.name) ? inlineAttachmentBytes : selectedOriginalBytes) &&
              Number.isSafeInteger(record.expiresAt) && record.expiresAt > now() &&
              record.expiresAt - now() <= selectedHandoffBudgetMs(record.byteCount)
              ? Object.freeze({ ...record }) : null;
          };
          let approval;
          try { approval = await read(); }
          catch { return reject('intent_unavailable'); }
          if (!approval) return reject('intent_unavailable');
          let verifyApk;
          if (/\.apk$/iu.test(approval.name) && trustedSelectedResult !== true) {
            try { verifyApk = createPinnedArchiveVerifier(apkVerification); }
            catch { return reject('apk_verifier_unavailable'); }
          }
          const peerBuild = contexts.get(eventId)?.peerBuild === true;
          const context = () => loadReplyContext({ eventId, sourceId: approval.sourceId }, subscriptionId,
            peerBuild, peerBuild ? buildContextMs : selectedResultLifetimeMs);
          if (!await context()) {
            emitReplyDiagnostic(diagnostic, 'attachment_peer', 'rejected', 'owner_context_rejected');
            return rejected();
          }
          emitReplyDiagnostic(diagnostic, 'attachment_peer', 'ready', 'owner_context_checked');
          let activePermit;
          const stillPinned = async () => {
            if (activePermit) return await activePermit() && await stillLive() && Boolean(await context());
            const latest = await read();
            return Boolean(latest && sameFields(latest, approval, approvalFields) && await context());
          };
          const id = createHash('sha256').update(JSON.stringify(['xiaozhi-event-attachment/v1', eventId, fileId, versionId])).digest('hex');
          if (store.has({ bindingKey, direction: 'outbound', id })) return { outcome: 'duplicate' };
          const nativeVideo = contexts.get(eventId)?.nativeVideo === true;
          if (nativeVideo && !/\.mp4$/iu.test(approval.name)) return reject('original_mismatch');
          const sendOriginal = nativeVideo ? transport.sendVideo :
            /\.(?:png|jpe?g)$/iu.test(approval.name) ? transport.sendImage : transport.sendFile;
          const returnTransport = {
            sendFile: delivery => xiaozhiReturn.submitOnce(selected, async (permit, { stillAuthorized: inFlight }) => {
              if (!matchesKeys(permit, approvalFields) || !sameFields(permit, approval, approvalFields) ||
                  typeof inFlight !== 'function' || !await inFlight() || !await stillLive() || !await context()) {
                emitReplyDiagnostic(diagnostic, 'attachment_peer', 'rejected', 'authorization_rejected');
                return rejected();
              }
              activePermit = inFlight;
              emitReplyDiagnostic(diagnostic, 'attachment_peer', 'ready', 'transport_ready');
              try { return await sendOriginal({ ...delivery, diagnostic }); }
              finally { activePermit = undefined; }
            }),
          };
          const bridge = createPersonalFileBridge({ loadPairing, loadContext: context, store, transport: returnTransport,
            now, eventArtifacts: true, selectedOriginals: true,
            async readApprovedFile() {
              if (!await stillPinned()) return reject('authorization_rejected', null);
              let file;
              try { file = await xiaozhiReturn.readOriginal(approval, { signal: activeSignal }); }
              catch { return reject('original_unavailable', null); }
              if (!file) return reject('original_unavailable', null);
              if (!matchesKeys(file, ['fileId', 'versionId', 'bytes']) || file.fileId !== fileId || file.versionId !== versionId ||
                  !Buffer.isBuffer(file.bytes) || file.bytes.length !== approval.byteCount) return reject('original_mismatch', null);
              if (verifyApk) {
                try {
                  if (await verifyApk(file.bytes) !== true) return reject('apk_verification_rejected', null);
                } catch { return reject('apk_verifier_unavailable', null); }
              }
              if (!await stillPinned()) return reject('authorization_rejected', null);
              return { id, kind: 'owner-native-file', bindingKey, name: approval.name, sha256: approval.sha256,
                expiresAt: approval.expiresAt, bytes: file.bytes };
            },
          });
          return bridge.sendApproved(id, { signal: activeSignal, stillAuthorized: stillPinned, diagnostic,
            expectedAttachment: { name: approval.name, sha256: approval.sha256 } });
        });
      },
    }),
    async flushPendingBuild() {
      if (!buildReady || builtResult.pollPending !== true || lifetime.aborted) return null;
      const at = now();
      expireContexts(at);
      const next = [...contexts.values()].filter(context => context.peerBuild && !context.dispatched && (context.checkAt ?? 0) <= at)
        .sort((left, right) => (left.checkAt ?? 0) - (right.checkAt ?? 0))[0];
      if (!next) return null;
      next.checkAt = at + 5000;
      if (!await builtResult.readExecution(next.eventId, lifetime) || next.dispatched || lifetime.aborted) return null;
      next.dispatched = true;
      return egress.sendBuiltResult({ eventId: next.eventId });
    },

    sendBuiltResult(input, options) {
      if (!buildReady || !matchesKeys(input, ['eventId']) || !eventIdValid(input.eventId)) return Promise.resolve(rejected());
      const { eventId } = input;
      return execute(options, async ({ live, transport, store, subscriptionId, signal: activeSignal }) => {
        const context = contexts.get(eventId);
        if (!context?.peerBuild || !await loadReplyContext(context, subscriptionId, true)) return rejected();
        const execution = await builtResult.readExecution(eventId, activeSignal);
        if (execution?.eventId !== eventId || execution.kind !== 'project-build' || !opaque(execution.runId) ||
            execution.projectId !== builtResult.target.projectId || execution.threadId !== builtResult.target.threadId ||
            execution.subscriptionId !== subscriptionId || execution.sourceId !== context.sourceId) return rejected();
        const { projectId, threadId, runId } = execution;
        const selection = Object.freeze({ eventId, projectId, threadId, runId });
        async function currentReceipt() {
          if (!await live() || !await loadReplyContext(context, subscriptionId, true)) return null;
          const receipt = await builtResult.verifyArtifactReceipt(selection, activeSignal);
          if (!matchesKeys(receipt, artifactFields) || !Object.keys(selection).every(key => receipt[key] === selection[key]) ||
              !/^[A-Za-z0-9_-]{1,128}$(?![\s\S])/u.test(typeof receipt.fileId === 'string' ? receipt.fileId : '') ||
              !/^sha256-[a-f0-9]{64}$(?![\s\S])/u.test(typeof receipt.versionId === 'string' ? receipt.versionId : '')) return null;
          const pinned = { ...receipt };
          const producer = await builtResult.readCompletedArtifactIdentifiers(selection, activeSignal);
          return matchesKeys(producer, artifactFields) && artifactFields.every(key => pinned[key] === producer[key]) ? pinned : null;
        }
        const original = await currentReceipt();
        if (!original) return rejected();
        const stillPinned = async () => {
          const latest = await currentReceipt();
          return latest && artifactFields.every(key => latest[key] === original[key]);
        };
        const replies = createEventAttachments({
          loadPairing, loadReplyContext: reference => loadReplyContext(reference, subscriptionId, true), store, transport, now,
          readCaller: async () => ({ projectId, threadId, runId }),
          readExecution: async () => {
            if (!await stillPinned()) return null;
            const record = await builtResult.readExecution(eventId, activeSignal);
            return record?.kind === 'project-build' && record.sourceId === context.sourceId &&
              record.subscriptionId === subscriptionId && Object.keys(selection).every(key => record[key] === selection[key]) ? record : null;
          },
          async readResult(input) {
            if (input.eventId !== eventId || input.runId !== runId || !await stillPinned()) return null;
            const file = await builtResult.readResult(input, activeSignal);
            return file && original.versionId === 'sha256-' + file.sha256 && await stillPinned() ? file : null;
          },
          verifySignedApk: createPinnedArchiveVerifier(builtResult.verification),
        });
        return replies.sendResult(eventId, { signal: activeSignal });
      });
    },

    sendExistingApk(input, options) {
      if (!apkReady || !matchesKeys(input, ['instructionId']) || !opaque(input.instructionId)) return Promise.resolve(rejected());
      const { instructionId } = input;
      return execute(options, async ({ live, transport, store, subscriptionId, signal: activeSignal }) => {
        const sender = createOwnerAttachmentSender({
          enabled: true, loadPairing, store, transport, now,
          existingApk: {
            ...existingApk,
            async readOriginalVersion(selection) {
              if (activeSignal.aborted) return null;
              const original = await existingApk.readOriginalVersion(selection, { subscriptionId });
              return activeSignal.aborted ? null : original;
            },
          },
          loadContext: async () => await live() ? loadOwnerContext() : null,
          readOriginalFile: async () => null,
          async readAuthorizedInstruction(selection) {
            if (activeSignal.aborted) return null;
            const approved = { ...await existingApk.readAuthorizedInstruction({ ...selection, subscriptionId }) };
            return approved.action === apkAction && await live() ? approved : null;
          },
        });
        const prepared = await sender.prepare({ instructionId });
        return prepared && !activeSignal.aborted && await live() ? prepared.send() : rejected();
      });
    },

    sendGeneratedResult(input, options) {
      if (!resultReady || !matchesKeys(input, ['eventId']) || !eventIdValid(input.eventId)) return Promise.resolve(rejected());
      const { eventId } = input;
      return execute(options, ({ live, transport, store, subscriptionId, signal: activeSignal }) => {
        const replies = createEventAttachments({
          loadPairing, loadReplyContext: reference => loadReplyContext(reference, subscriptionId), store, transport, now,
          readCaller: generatedResult.readCaller,
          async readResult(selection) {
            if (!await live()) return null;
            const original = await generatedResult.readResult(selection, { subscriptionId });
            return await live() ? original : null;
          },
          async readExecution(eventId) {
            if (activeSignal.aborted) return null;
            const record = { ...await generatedResult.readExecution(eventId) };
            if (record.eventId !== eventId || record.subscriptionId !== subscriptionId || !resultKinds.has(record.kind) ||
                !await loadReplyContext({ eventId, sourceId: record.sourceId }, subscriptionId) || !await live()) return null;
            return record;
          },
        });
        return replies.sendResult(eventId, { signal: activeSignal });
      });
    },

    rememberReplyContext,
    async hasContext({ eventId, sourceId, subscriptionId }) {
      if (!returnReady || lifetime.aborted || !contexts.has(eventId)) return false;
      try {
        if (await readActiveSubscription(lifetime) !== subscriptionId) return false;
        return Boolean(await loadReplyContext({ eventId, sourceId }, subscriptionId, false, selectedResultLifetimeMs));
      } catch { return false; }
    },
    close() {
      stop.abort();
      contexts.clear();
    },
  });
  return egress;
}
