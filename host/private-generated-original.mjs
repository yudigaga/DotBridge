import { createHash } from 'node:crypto';
import { isUuid, matchesKeys } from '../src/http.js';
import { eventArtifactBytes, inlineAttachmentBytes } from '../offline/ilink/attachment-limits.mjs';
import { isAttachmentName } from '../offline/ilink/private-file-store.mjs';

const target = ['projectId', 'threadId', 'runId'];
const executionFields = ['eventId', 'kind', 'bindingKey', 'subscriptionId', 'grantId', 'sourceId',
  ...target, 'acceptedAt', 'startedAt', 'expiresAt', 'input'];
const originalFields = ['eventId', 'threadId', 'runId', 'itemId', 'createdAt', 'name', 'byteCount', 'sha256'];
const resultKinds = {
  'image-reply': { suffixes: ['.png', '.jpg', '.jpeg'], limit: inlineAttachmentBytes },
  'document-reply': { suffixes: ['.pdf', '.docx'], limit: eventArtifactBytes },
};
const maxRunAgeMs = 2 * 60 * 60_000;
const opaque = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const hash = value => typeof value === 'string' && /^[0-9a-f]{64}$(?![\s\S])/u.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const sameRoute = (a, b) => target.every(key => a[key] === b[key]);
const sameFile = (file, original) => file && ['name', 'byteCount', 'sha256'].every(key => file[key] === original[key]);

function metadata({ name, byteCount, sha256, runId, createdAt }) {
  return { name, byteCount, sha256, runId, createdAt };
}

function validOriginal(original, record, at) {
  const { suffixes, limit } = resultKinds[record.kind];
  return original.eventId === record.eventId && original.threadId === record.threadId &&
    original.runId === record.runId && opaque(original.itemId) && time(original.createdAt) &&
    original.createdAt > record.startedAt && original.createdAt <= at &&
    isAttachmentName(original.name) && suffixes.some(ext => original.name.toLowerCase().endsWith(ext)) &&
    Number.isSafeInteger(original.byteCount) && original.byteCount > 0 && original.byteCount <= limit && hash(original.sha256);
}

// The host supplies the live invocation and its selected completed producer item.
export function createPrivateGeneratedResultProvider({ store, readExecution, readCaller, readCompletedOriginal,
  now = Date.now, requireImmutableVersion = false } = {}) {
  if (![store?.park, store?.peek, readExecution, readCaller, readCompletedOriginal, now]
    .every(fn => typeof fn === 'function')) throw new TypeError('Trusted generated original source unavailable');

  const completedFields = requireImmutableVersion ? [...originalFields, 'fileId', 'versionId'] : originalFields;
  async function currentCaller() {
    const caller = await readCaller();
    return matchesKeys(caller, target) && caller.projectId === null && opaque(caller.threadId) && opaque(caller.runId)
      ? { ...caller } : null;
  }

  async function selectedScope(eventId, runId, subscriptionId) {
    if (!isUuid(eventId) || eventId.length !== 36) return null;
    const execution = await readExecution(eventId);
    if (!matchesKeys(execution, executionFields)) return null;
    const record = { ...execution };
    if (!Object.hasOwn(resultKinds, record.kind) || record.input !== null || record.eventId !== eventId ||
        (runId !== undefined && record.runId !== runId) ||
        (subscriptionId !== undefined && record.subscriptionId !== subscriptionId) || !hash(record.bindingKey) ||
        ![record.subscriptionId, record.grantId, record.sourceId].every(opaque)) return null;

    const caller = await currentCaller();
    if (!caller || !sameRoute(record, caller)) return null;
    const selected = await readCompletedOriginal({ eventId, runId: record.runId });
    if (!matchesKeys(selected, completedFields) || (requireImmutableVersion &&
        (!opaque(selected.fileId) || selected.versionId !== 'sha256-' + selected.sha256))) return null;
    const original = { ...selected };
    const latest = await readExecution(eventId);
    const finalCaller = await currentCaller();
    const at = now();
    if (!matchesKeys(latest, executionFields) || !executionFields.every(key => latest[key] === record[key]) ||
        !finalCaller || !sameRoute(record, finalCaller) ||
        ![record.acceptedAt, record.startedAt, record.expiresAt, at].every(time) ||
        record.acceptedAt > record.startedAt || record.startedAt > at || at >= record.expiresAt ||
        record.expiresAt - record.acceptedAt > maxRunAgeMs || !validOriginal(original, record, at)) return null;

    const bindingKey = digest(JSON.stringify([
      'private-generated-original-v1', ...executionFields.map(key => record[key]), ...completedFields.map(key => original[key]),
    ]));
    return { record, original, ref: { bindingKey, direction: 'outbound', id: 'generated:' + eventId } };
  }

  return {
    async registerOriginal(input) {
      if (!matchesKeys(input, ['eventId', 'runId', 'itemId', 'bytes']) || !opaque(input.runId) || !opaque(input.itemId) ||
          !Buffer.isBuffer(input.bytes) || input.bytes.length === 0 || input.bytes.length > eventArtifactBytes) return null;
      const { eventId, runId, itemId } = input;
      const bytes = Buffer.from(input.bytes);
      try {
        const scope = await selectedScope(eventId, runId);
        if (!scope || scope.original.itemId !== itemId || scope.original.byteCount !== bytes.length ||
            scope.original.sha256 !== digest(bytes)) return null;
        const latest = await selectedScope(eventId, runId);
        if (latest?.ref.bindingKey !== scope.ref.bindingKey) return null;
        const stored = store.park({ ...scope.ref, name: scope.original.name, bytes }) ?? store.peek(scope.ref);
        stored?.bytes?.fill(0);
        return sameFile(stored, scope.original) ? metadata(scope.original) : null;
      } catch { return null; }
      finally { bytes.fill(0); }
    },

    generatedResult: {
      async readExecution(eventId) {
        try {
          const scope = await selectedScope(eventId);
          if (!scope) return null;
          // peek checks the payload and its expiry, not merely the durable ID.
          const file = store.peek(scope.ref);
          file?.bytes.fill(0);
          return sameFile(file, scope.original) ? scope.record : null;
        } catch { return null; }
      },

      async readCaller() {
        try { return await currentCaller(); } catch { return null; }
      },

      async readResult(input, lease) {
        if (!matchesKeys(input, ['eventId', 'runId']) || !opaque(input.runId) ||
            (lease !== undefined && (!matchesKeys(lease, ['subscriptionId']) || !opaque(lease.subscriptionId)))) return null;
        try {
          const { eventId, runId } = input;
          const subscriptionId = lease?.subscriptionId;
          const scope = await selectedScope(eventId, runId, subscriptionId);
          if (!scope) return null;
          const latest = await selectedScope(eventId, runId, subscriptionId);
          if (latest?.ref.bindingKey !== scope.ref.bindingKey) return null;
          const file = store.peek(latest.ref);
          if (!sameFile(file, latest.original) || !Buffer.isBuffer(file.bytes) || file.bytes.length !== latest.original.byteCount ||
              digest(file.bytes) !== latest.original.sha256) {
            file?.bytes?.fill(0);
            return null;
          }
          return { ...metadata(latest.original), bytes: file.bytes };
        } catch { return null; }
      },
    },
  };
}
