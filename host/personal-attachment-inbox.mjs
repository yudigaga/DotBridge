import { createHash } from 'node:crypto';
import { matchesKeys } from '../src/http.js';
import {
  createAttachmentSelectionReader, isAttachmentLookup, sameAttachmentSelection,
} from './personal-attachment-original.mjs';

const proofFields = ['receiptId', 'threadId', 'runId', 'nativeItemId', 'byteCount', 'sha256'];
const nativeId = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const lookupOf = scope => Object.freeze({ eventId: scope?.eventId, attachmentId: scope?.attachmentId });

function reference(scope) {
  const bindingKey = createHash('sha256').update(JSON.stringify([
    'project-attachment-inbox/v1', scope.bindingKey, scope.subscriptionId, scope.grantId,
    scope.projectId, scope.threadId, scope.runId, scope.expiresAt,
  ])).digest('hex');
  return { id: 'inbox:' + scope.eventId + ':' + scope.attachmentId, bindingKey };
}

// acceptOriginal is the original host's authenticated same-turn consumer.
// Its receipt must come from verifying the bytes in that native invocation.
export function createPersonalAttachmentInbox({ store, readSelection, readCaller, acceptOriginal,
  canReceiveOriginal = () => true, now = Date.now } = {}) {
  if (typeof store?.openOriginalInbox !== 'function' || typeof acceptOriginal !== 'function' ||
      typeof canReceiveOriginal !== 'function') {
    throw new TypeError('Trusted original attachment inbox unavailable');
  }
  const current = createAttachmentSelectionReader({ readSelection, readCaller, now });
  const inbox = store.openOriginalInbox();

  return Object.freeze({
    async deliverOriginal(scope, file, { stillAuthorized } = {}) {
      const lookup = lookupOf(scope);
      if (!isAttachmentLookup(lookup) || file?.attachmentId !== lookup.attachmentId ||
          typeof stillAuthorized !== 'function') return false;
      try {
        if (await stillAuthorized() !== true) return false;
        const actual = await current(lookup);
        if (!sameAttachmentSelection(scope, actual)) return false;
        const { name, mimeType, byteCount, sha256, bytes } = file;
        return Boolean(inbox.stage({ ...reference(actual), name, mimeType, byteCount, sha256, bytes, expiresAt: actual.expiresAt }));
      } catch {
        return false;
      }
    },

    async readReceipt(input) {
      if (!isAttachmentLookup(input)) return null;
      try {
        const scope = await current(lookupOf(input));
        return scope ? inbox.readReceipt(reference(scope)) : null;
      } catch {
        return null;
      }
    },

    async receiveOriginal(input) {
      if (!isAttachmentLookup(input)) return null;
      const lookup = lookupOf(input);
      let original;
      try {
        const scope = await current(lookup);
        if (!scope || await canReceiveOriginal(scope) !== true) return null;
        const ref = reference(scope);
        const claimed = inbox.claim(ref);
        if (!claimed) return inbox.readReceipt(ref);
        original = claimed.bytes;
        const receipt = Object.freeze(claimed.receipt);
        const stillAuthorized = async () => sameAttachmentSelection(scope, await current(lookup));
        if (!await stillAuthorized()) return null;
        const readClaimedReceipt = async () => {
          if (!await stillAuthorized()) return null;
          const current = inbox.readClaimedReceipt(ref);
          return current?.receiptId === receipt.receiptId && await stillAuthorized() ? current : null;
        };
        const proof = await acceptOriginal(scope, { receipt, bytes: original }, { stillAuthorized, readClaimedReceipt });
        if (!matchesKeys(proof, proofFields)) return null;
        const { receiptId, threadId, runId, sha256, byteCount, nativeItemId } = proof;
        if (receiptId !== receipt.receiptId || threadId !== scope.threadId || runId !== scope.runId ||
            !nativeId(nativeItemId) || byteCount !== receipt.byteCount || sha256 !== receipt.sha256 ||
            !await stillAuthorized()) return null;
        return inbox.confirm({ ...ref, receiptId, sha256, byteCount, nativeItemId });
      } catch {
        return null;
      } finally {
        original?.fill(0);
      }
    },
  });
}
