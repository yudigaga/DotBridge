import { matchesKeys } from '../src/http.js';
import { createAttachmentSelectionReader, isAttachmentLookup, sameAttachmentSelection } from './personal-attachment-original.mjs';
import { mountPersonalAttachmentOriginalHost } from './personal-attachment-original-runtime.mjs';
import { isReadOnlyNativeCompletion } from './read-native-attachment-completion.mjs';

const eventName = 'dotbridge.personal_message.created';
const contextFields = ['taskId', 'bindingKey', 'subscriptionId', 'grantId', 'event'];
const eventFields = ['eventId', 'name', 'timestamp', 'data', 'cursor'];
const route = ['projectId', 'threadId', 'runId'];
const proofFields = ['receiptId', 'threadId', 'runId', 'nativeItemId', 'byteCount', 'sha256'];
const claimFields = [...proofFields, 'projectId', 'versionId'];
const nativeLookupFields = [...route, 'receiptId', 'nativeItemId'];
const identifier = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const same = (a, b, fields) => Boolean(a && b && fields.every(field => a[field] === b[field]));

function lookupFromDelivery(delivery, taskId) {
  if (!matchesKeys(delivery, contextFields) || delivery.taskId !== taskId ||
      typeof delivery.bindingKey !== 'string' || !/^[a-f0-9]{64}$(?![\s\S])/u.test(delivery.bindingKey) ||
      typeof delivery.subscriptionId !== 'string' || !/^sub_[a-f0-9]{64}$(?![\s\S])/u.test(delivery.subscriptionId) ||
      !identifier(delivery.grantId)) return null;
  const event = delivery.event;
  if (!matchesKeys(event, eventFields) || event.name !== eventName || event.cursor !== null ||
      typeof event.timestamp !== 'string' || !Number.isFinite(Date.parse(event.timestamp)) ||
      !isAttachmentLookup(event.data) || event.eventId !== event.data.eventId) return null;
  return Object.freeze({ eventId: event.eventId, attachmentId: event.data.attachmentId });
}

function originalItem(notification, method, claim) {
  const { params } = notification ?? {};
  return notification?.method === method && params?.threadId === claim.threadId &&
    params.turnId === claim.runId && params.item?.id === claim.nativeItemId ? params.item : null;
}

export function verifyNativeAttachmentCompletion(expected, observation) {
  const { claimed, started, completed, turn } = observation ?? {};
  if (!matchesKeys(expected, claimFields) || !matchesKeys(claimed, claimFields) ||
      !same(claimed, expected, claimFields) || typeof expected.sha256 !== 'string' ||
      !/^[a-f0-9]{64}$(?![\s\S])/u.test(expected.sha256) || expected.versionId !== 'sha256-' + expected.sha256 ||
      !Number.isSafeInteger(expected.byteCount) || expected.byteCount <= 0 ||
      ![...route, 'receiptId', 'nativeItemId'].every(field => identifier(expected[field]))) return false;
  if (isReadOnlyNativeCompletion(observation)) return true;
  const start = originalItem(started, 'item/started', expected);
  const finish = originalItem(completed, 'item/completed', expected);
  if (!start || !finish || start.type !== finish.type || start.status !== 'inProgress' || finish.status !== 'completed') return false;
  const ok = finish.type === 'commandExecution' ? finish.exitCode === 0
    : finish.type === 'dynamicToolCall' ? finish.success === true
      : finish.type === 'mcpToolCall' && finish.error == null && finish.result != null && finish.result.isError !== true;
  return ok && turn?.method === 'turn/completed' && turn.params?.threadId === expected.threadId &&
    turn.params.turn?.id === expected.runId && turn.params.turn.status === 'completed' && turn.params.turn.error == null;
}

export function registerVerifiedAttachmentIntake({
  delivery, readSelection, readCaller, readNativeCompletion, acceptOriginal, canReceiveOriginal,
  store, callXiaozhiTool, xiaozhiAppServer, now = Date.now, signal,
} = {}) {
  if (delivery === undefined) return undefined;
  if (!identifier(delivery?.taskId) || ![delivery.subscribeVerified, readNativeCompletion, acceptOriginal, canReceiveOriginal]
    .every(fn => typeof fn === 'function')) throw new TypeError('Verified original attachment host unavailable');
  const readCurrent = createAttachmentSelectionReader({ readSelection, readCaller, now });
  const active = new Set();
  const stop = new AbortController();
  const lifetime = signal ? AbortSignal.any([signal, stop.signal]) : stop.signal;
  const { taskId } = delivery;

  async function receive(envelope) {
    const lookup = lookupFromDelivery(envelope, taskId);
    if (lifetime.aborted || !lookup || active.has(lookup.eventId)) return null;
    const connectionScope = Object.freeze(Object.fromEntries(
      ['bindingKey', 'subscriptionId', 'grantId'].map(field => [field, envelope[field]])));
    active.add(lookup.eventId);
    try {
      const scope = await readCurrent(lookup);
      if (lifetime.aborted || !scope || !same(scope, connectionScope, Object.keys(connectionScope)) ||
          await canReceiveOriginal(scope) !== true) return null;
      let verifiedItemId;
      const inbox = mountPersonalAttachmentOriginalHost({
        enabled: true, store, now, callXiaozhiTool, xiaozhiAppServer, readCaller, canReceiveOriginal,
        async readSelection(input) {
          if (lifetime.aborted || !same(input, lookup, ['eventId', 'attachmentId'])) return null;
          const selection = await readCurrent(input);
          return !lifetime.aborted && sameAttachmentSelection(selection, scope) ? selection : null;
        },
        async acceptOriginal(selected, frozen, guards) {
          if (lifetime.aborted) return null;
          const proof = await acceptOriginal(selected, frozen, guards);
          const { receipt } = frozen;
          if (lifetime.aborted || !matchesKeys(proof, proofFields) ||
              !same(proof, selected, ['threadId', 'runId']) ||
              !same(proof, receipt, ['receiptId', 'byteCount', 'sha256']) || !identifier(proof.nativeItemId)) return null;
          const claim = Object.freeze({ ...proof, projectId: selected.projectId, versionId: 'sha256-' + receipt.sha256 });
          if (!await guards.stillAuthorized()) return null;
          const nativeLookup = Object.freeze(Object.fromEntries(nativeLookupFields.map(field => [field, claim[field]])));
          const observed = await readNativeCompletion(nativeLookup, {
            signal: lifetime, readClaimedReceipt: guards.readClaimedReceipt,
          });
          if (lifetime.aborted || !verifyNativeAttachmentCompletion(claim, observed) ||
              !await guards.stillAuthorized()) return null;
          verifiedItemId = proof.nativeItemId;
          return proof;
        },
      });
      const staged = await inbox.stageOriginal(lookup, { signal: lifetime });
      if (lifetime.aborted || staged?.state !== 'staged') return null;
      const receipt = await inbox.receiveOriginal(lookup);
      return !lifetime.aborted && receipt?.state === 'received' && receipt.nativeItemId === verifiedItemId ? receipt : null;
    } catch { return null; }
    finally { active.delete(lookup.eventId); }
  }

  let unsubscribe;
  try {
    unsubscribe = delivery.subscribeVerified(receive);
    if (typeof unsubscribe !== 'function') throw new TypeError('Verified attachment listener cleanup unavailable');
  } catch (error) {
    stop.abort();
    throw error;
  }
  return () => { stop.abort(); unsubscribe(); };
}
