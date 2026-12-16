import { createHash } from 'node:crypto';
import { isUuid, matchesKeys } from '../../src/http.js';
import { eventArtifactBytes, inlineAttachmentBytes } from './attachment-limits.mjs';
import { createPersonalFileBridge, ownerAttachmentBindingKey } from './personal-file-bridge.mjs';
import { isAttachmentName } from './private-file-store.mjs';

const maxRunAgeMs = 2 * 60 * 60_000;
const sendWindowMs = 10 * 60_000;
const route = ['projectId', 'threadId', 'runId'];
const metadata = ['name', 'byteCount', 'sha256'];
const executionFields = ['eventId', 'kind', 'bindingKey', 'subscriptionId', 'grantId', 'sourceId',
  ...route, 'acceptedAt', 'startedAt', 'expiresAt', 'input'];
const results = { 'project-build': ['.apk'], 'document-reply': ['.pdf', '.docx'], 'image-reply': ['.png', '.jpg', '.jpeg'] };
const rejected = () => ({ outcome: 'rejected' });
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
const opaque = (value) => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/u.test(value);
const time = (value) => Number.isSafeInteger(value) && value > 0;
const sameFile = (file, expected) => file && metadata.every((key) => file[key] === expected[key]);

function logReference(record) {
  return { id: record.eventId, scopeKey: digest(JSON.stringify(
    [record.bindingKey, record.subscriptionId, record.grantId, record.sourceId, ...route.map((key) => record[key])],
  )) };
}

function validFile(file, extensions) {
  return isAttachmentName(file?.name, { allowApk: extensions.includes('.apk') }) &&
    extensions.some((extension) => file.name.toLowerCase().endsWith(extension)) &&
    Number.isSafeInteger(file.byteCount) && file.byteCount > 0 && file.byteCount <= eventArtifactBytes &&
    typeof file.sha256 === 'string' && /^[0-9a-f]{64}$/u.test(file.sha256);
}

// The host supplies authenticated runner identity and a live execution record
// derived from the same signed owner event and its assigned existing chat.
export function createEventAttachments({
  loadPairing, readExecution, readCaller, loadReplyContext, readResult, verifySignedApk,
  store, transport, now = Date.now,
} = {}) {
  const ready = [loadPairing, readExecution, readCaller, now].every((fn) => typeof fn === 'function');
  const inFlight = createPersonalFileBridge({ store, transport, loadPairing, now, eventArtifacts: true });

  async function current(id) {
    if (!ready || !isUuid(id)) return null;
    const [record, caller, pairing] = await Promise.all([readExecution(id), readCaller(), loadPairing()]);
    const at = now();
    const bindingKey = ownerAttachmentBindingKey(pairing);
    if (!bindingKey || !matchesKeys(record, executionFields) || !matchesKeys(caller, route) ||
        record.eventId !== id || record.bindingKey !== bindingKey ||
        ![record.subscriptionId, record.grantId, record.sourceId, record.threadId, record.runId].every(opaque) ||
        !route.every((key) => record[key] === caller[key]) ||
        ![record.acceptedAt, record.startedAt, record.expiresAt, at].every(time) ||
        record.acceptedAt > record.startedAt || record.startedAt > at || at >= record.expiresAt ||
        record.expiresAt - record.acceptedAt > maxRunAgeMs) return null;
    if (record.kind === 'zip-log') {
      if (!opaque(record.projectId) || !matchesKeys(record.input, metadata) || !validFile(record.input, ['.zip'])) return null;
    } else if (record.input !== null || !Object.hasOwn(results, record.kind) ||
        (record.kind === 'project-build' ? !opaque(record.projectId) : record.projectId !== null)) return null;
    return { record: { ...record, input: record.input === null ? null : { ...record.input } }, pairingId: pairing.pairingId };
  }

  async function unchanged(id, previous) {
    const snapshot = await current(id);
    if (!snapshot || snapshot.pairingId !== previous.pairingId) return false;
    const { record } = snapshot;
    return executionFields.every((field) => field === 'input' && record.input
      ? sameFile(record.input, previous.record.input ?? {})
      : record[field] === previous.record[field]);
  }

  return {
    async intakeLog(id, message, { signal } = {}) {
      try {
        const session = await current(id);
        const { record, pairingId } = session ?? {};
        const [item] = Array.isArray(message?.item_list) ? message.item_list : [];
        if (record?.kind !== 'zip-log' || String(message.message_id) !== record.sourceId ||
            message.create_time_ms !== record.acceptedAt || item?.type !== 4 ||
            item.file_item?.file_name !== record.input.name ||
            (Object.hasOwn(item.file_item, 'len') && item.file_item.len !== String(record.input.byteCount))) {
          return rejected();
        }
        const result = await inFlight.receive(message, { startedAt: record.acceptedAt - 1, pairingId, signal,
          eventAttachment: { ...logReference(record), ...record.input }, stillAuthorized: () => unchanged(id, session),
        });
        if (!await unchanged(id, session)) return rejected();
        return result.outcome === 'staged' && !sameFile(result.attachment, record.input) ? rejected() : result;
      } catch { return rejected(); }
    },

    async readLog(id) {
      try {
        const session = await current(id);
        const record = session?.record;
        if (record?.kind !== 'zip-log') return null;
        const ref = logReference(record);
        const file = store.peek({ id: ref.id, bindingKey: ref.scopeKey, direction: 'inbound' });
        return sameFile(file, record.input) && await unchanged(id, session) ? file : null;
      } catch { return null; }
    },

    async sendResult(id, { signal } = {}) {
      try {
        const session = await current(id);
        const record = session?.record;
        if (!record || !Object.hasOwn(results, record.kind) || signal?.aborted ||
            typeof readResult !== 'function' || typeof loadReplyContext !== 'function') return rejected();
        const { runId, bindingKey, sourceId } = record;
        const inlineImage = record.kind === 'image-reply';
        const result = await readResult({ eventId: id, runId });
        if (!matchesKeys(result, [...metadata, 'bytes', 'runId', 'createdAt']) || result.runId !== runId ||
            !time(result.createdAt) || result.createdAt <= record.startedAt || result.createdAt > now() ||
            !validFile(result, results[record.kind]) ||
            (inlineImage && (result.byteCount > inlineAttachmentBytes || typeof transport?.sendImage !== 'function')) ||
            !Buffer.isBuffer(result.bytes) || result.bytes.length !== result.byteCount) return rejected();
        const { name, sha256 } = result;
        const expiresAt = Math.min(record.expiresAt,
          (record.kind === 'project-build' ? result.createdAt : now()) + sendWindowMs);
        if (now() >= expiresAt) return rejected();
        const bytes = Buffer.from(result.bytes);
        if (digest(bytes) !== sha256) return rejected();
        if (record.kind === 'project-build' && (typeof verifySignedApk !== 'function' ||
            await verifySignedApk(Buffer.from(bytes), { eventId: id, runId, sha256 }) !== true)) return rejected();
        const approval = digest(JSON.stringify(['event-attachment-reply', id]));
        const loadContext = async () => {
          const source = await loadReplyContext({ eventId: id, sourceId });
          return source?.eventId === id && source.sourceId === sourceId ? source : null;
        };
        // The trusted execution decides the native media type, with the same event approval and receipt.
        const sender = inlineImage ? { sendFile: (delivery) => transport.sendImage(delivery) } : transport;
        const bridge = createPersonalFileBridge({ store, transport: sender, now, loadPairing, loadContext, eventArtifacts: true,
          readApprovedFile: async () => ({ id: approval, kind: 'owner-native-file',
            bindingKey, name, bytes, sha256, expiresAt }) });
        return bridge.sendApproved(approval, {
          signal, stillAuthorized: () => unchanged(id, session), expectedAttachment: { name, sha256 },
        });
      } catch { return rejected(); }
    },
  };
}
