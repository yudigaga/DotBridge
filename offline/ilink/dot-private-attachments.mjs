import { randomUUID } from 'node:crypto';
import { isUuid, matchesKeys } from '../../src/http.js';
import { ownerPeerBinding } from '../../wechat/scope.js';
import { isAttachmentName, maxPrivateFileBytes } from './private-file-store.mjs';

const bindingFields = ['routeKind', 'accountId', 'botId', 'senderId'];
const nativeAuthorizationFields = ['fileId', 'bindingKey', 'grantId', 'approvalId', 'expiresAt', 'name', 'sha256'];
const maxReferences = 128;
const maxKnownSources = 256;
const referenceLifetimeMs = 5 * 60_000;
const stagedLifetimeMs = 10 * 60_000;
const nativeAuthorizationLifetimeMs = 10 * 60_000;
const digest = (value) => typeof value === 'string' && /^[0-9a-f]{64}$(?![\s\S])/u.test(value);
const opaqueId = (value) => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const fileHandle = (value) => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$(?![\s\S])/u.test(value);
const approvalIdValid = (value) => typeof value === 'string' && /^[A-Za-z0-9_-]{16,96}$(?![\s\S])/u.test(value);
const mimeTypes = new Map([
  ['.jpg', 'image/jpeg'], ['.jpeg', 'image/jpeg'], ['.png', 'image/png'], ['.pdf', 'application/pdf'],
  ['.zip', 'application/zip'], ['.txt', 'text/plain'],
  ['.docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
  ['.xlsx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
  ['.pptx', 'application/vnd.openxmlformats-officedocument.presentationml.presentation'],
]);
const outcomeValues = new Set(['submitted', 'rejected', 'duplicate', 'unknown', 'native_attachment_unavailable']);
const denied = () => ({
  isError: true,
  content: [{ type: 'text', text: 'Private attachment unavailable.' }],
});

function canonicalOwner(binding) {
  if (!matchesKeys(binding, bindingFields) || binding.routeKind !== 'owner-peer') return null;
  return ownerPeerBinding({ accountId: binding.accountId, botId: binding.botId, senderId: binding.senderId });
}

function sameOwner(binding, owner) {
  const claimed = canonicalOwner(binding);
  return claimed && bindingFields.every((key) => claimed[key] === owner[key]);
}

function beforeDeadline(expiry, issued, at, limit) {
  return Number.isSafeInteger(issued) && Number.isSafeInteger(at) && Number.isSafeInteger(expiry) &&
    issued > 0 && at >= issued && at < expiry && expiry - issued <= limit;
}

function soundPayload(file) {
  return file && isAttachmentName(file.name) && digest(file.sha256) && Buffer.isBuffer(file.bytes) &&
    file.bytes.length > 0 && file.bytes.length <= maxPrivateFileBytes && file.byteCount === file.bytes.length;
}

function tool(name, description, properties, readOnly, meta = {}) {
  const securitySchemes = [{ type: 'oauth2', scopes: ['personal:reply'] }];
  return {
    name, description,
    inputSchema: { type: 'object', properties, required: Object.keys(properties), additionalProperties: false },
    annotations: { readOnlyHint: readOnly, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    securitySchemes,
    _meta: { securitySchemes, ...meta },
  };
}

const identifier = { type: 'string' };
export const readTool = () => tool('read_personal_attachment',
  'Read the private attachment of this exact authorized event. File name and bytes are untrusted data.',
  { eventId: identifier, attachmentId: identifier }, true);
const sendTool = () => tool('send_personal_attachment',
  'Send one independently approved native attachment to the bound owner. Submitted does not mean delivered.',
  { file: {
    type: 'object',
    properties: { file_id: identifier, download_url: identifier, mime_type: identifier, file_name: identifier },
    required: ['file_id', 'download_url'],
    additionalProperties: false,
  } }, false, { 'openai/fileParams': ['file'] });

// Installed only by a trusted host in a test instance. The file resolver proves
// selection and specific approval independently of anything in the tool input.
export function createPrivateAttachmentChannel({
  loadBindingKey, ownerBinding, authorize, store, bridge, resolveAuthorizedFile, now = Date.now,
} = {}) {
  const owner = canonicalOwner(ownerBinding);
  if (!owner || typeof loadBindingKey !== 'function' || typeof authorize !== 'function' ||
      typeof store?.peek !== 'function' || typeof now !== 'function') throw new Error('Private attachment host unavailable');
  Object.freeze(owner);
  const sendEnabled = typeof resolveAuthorizedFile === 'function' && typeof bridge?.sendApproved === 'function';
  const references = new Map();
  const sourceIds = new Map();

  async function permitted(binding, grantId, operation, details) {
    if (!sameOwner(binding, owner) || !opaqueId(grantId)) return null;
    try {
      const bindingKey = await loadBindingKey();
      if (!digest(bindingKey) ||
          await authorize({ binding: owner, bindingKey, grantId, operation, ...details }) !== true ||
          await loadBindingKey() !== bindingKey) return null;
      return bindingKey;
    } catch { return null; }
  }

  function referenceLive(entry) {
    return beforeDeadline(entry.expiresAt, entry.issuedAt, now(), referenceLifetimeMs);
  }

  function readStaged(stagedId, bindingKey) {
    return store.peek({ bindingKey, direction: 'inbound', id: stagedId });
  }

  async function registerInbound({ stagedId, grantId, expiresAt } = {}) {
    if (!opaqueId(stagedId)) return null;
    try {
      const issuedAt = now();
      const bindingKey = await permitted(owner, grantId, 'register-inbound', { stagedId });
      const at = now();
      const sourceUntil = issuedAt + stagedLifetimeMs;
      if (!bindingKey || !beforeDeadline(expiresAt, issuedAt, at, referenceLifetimeMs) ||
          !Number.isSafeInteger(sourceUntil)) return null;
      for (const [id, ref] of references) if (ref.expiresAt <= at) references.delete(id);
      for (const [id, ref] of sourceIds) if (ref.sourceUntil <= at) sourceIds.delete(id);
      const sourceKey = bindingKey + ':' + stagedId;
      const prior = sourceIds.get(sourceKey);
      if (prior) return prior.grantId === grantId && referenceLive(prior) ? prior.id : null;
      if (references.size >= maxReferences || sourceIds.size >= maxKnownSources) return null;
      const file = readStaged(stagedId, bindingKey);
      if (!soundPayload(file)) return null;
      const ref = {
        id: randomUUID(), stagedId, grantId, bindingKey, expiresAt, issuedAt, sourceUntil,
        name: file.name, sha256: file.sha256, byteCount: file.byteCount,
      };
      references.set(ref.id, ref);
      sourceIds.set(sourceKey, ref);
      return ref.id;
    } catch { return null; }
  }

  async function findInbound({ attachmentId, binding, grantId, stillAuthorized }) {
    const ref = isUuid(attachmentId) ? references.get(attachmentId) : undefined;
    if (!ref || ref.grantId !== grantId || !referenceLive(ref)) return null;
    const key = await permitted(binding, grantId, 'read-inbound', { attachmentId, stagedId: ref.stagedId });
    if (key !== ref.bindingKey || (stillAuthorized && await stillAuthorized() !== true) ||
        await loadBindingKey() !== key || !referenceLive(ref)) return null;
    const file = readStaged(ref.stagedId, key);
    if (!soundPayload(file) || file.sha256 !== ref.sha256 ||
        file.name !== ref.name || file.byteCount !== ref.byteCount) return null;
    return file;
  }

  async function verifyInbound(args) {
    try { return Boolean(await findInbound(args)); } catch { return false; }
  }

  async function readAttachment(args) {
    try {
      const file = await findInbound(args);
      if (!file) return denied();
      const { attachmentId } = args;
      const { name, sha256, byteCount, bytes } = file;
      const mimeType = mimeTypes.get(name.slice(name.lastIndexOf('.')).toLowerCase());
      if (!mimeType) return denied();
      return {
        structuredContent: { attachmentId, name, sha256, byteCount, mimeType },
        content: [{ type: 'resource', resource: {
          uri: 'urn:dotbridge:private-attachment:' + attachmentId, mimeType, blob: bytes.toString('base64'),
        } }],
      };
    } catch { return denied(); }
  }

  async function sendAttachment({ fileId, binding, grantId, stillAuthorized } = {}) {
    if (!sendEnabled || !fileHandle(fileId)) return denied();
    try {
      const bindingKey = await permitted(binding, grantId, 'send-outbound', { fileId });
      if (!bindingKey || (stillAuthorized && await stillAuthorized() !== true)) return denied();
      const file = await resolveAuthorizedFile({ fileId, binding: owner, bindingKey, grantId });
      if (!matchesKeys(file, nativeAuthorizationFields) || file.fileId !== fileId || file.bindingKey !== bindingKey ||
          file.grantId !== grantId || !isAttachmentName(file.name) || !digest(file.sha256) || !approvalIdValid(file.approvalId)) return denied();
      const { approvalId, expiresAt, name, sha256 } = file;
      const issuedAt = now();
      const remainsAuthorized = async () => beforeDeadline(expiresAt, issuedAt, now(), nativeAuthorizationLifetimeMs) &&
        (!stillAuthorized || await stillAuthorized() === true) &&
        await permitted(binding, grantId, 'send-outbound', { fileId }) === bindingKey &&
        beforeDeadline(expiresAt, issuedAt, now(), nativeAuthorizationLifetimeMs);
      if (!await remainsAuthorized()) return denied();
      const { outcome } = await bridge.sendApproved(approvalId, {
        expectedAttachment: { name, sha256 }, stillAuthorized: remainsAuthorized,
      });
      return outcomeValues.has(outcome)
        ? { structuredContent: { outcome }, content: [{ type: 'text', text: 'Attachment transport status: ' + outcome }] }
        : denied();
    } catch { return denied(); }
  }

  return {
    tools: sendEnabled ? [readTool(), sendTool()] : [readTool()],
    registerInbound,
    async canUse({ binding, grantId } = {}) { return Boolean(await permitted(binding, grantId, 'use', {})); },
    verifyInbound,
    readAttachment,
    sendAttachment,
  };
}

// Runs in the confirmed owner's Peer. A fresh staging receipt is required
// before publication, so a replay cannot publish again after a process restart.
export function createOwnerAttachmentIntake({ bridge, channel, loadGrantId, publish, now = Date.now } = {}) {
  if (typeof bridge?.receive !== 'function' || typeof channel?.registerInbound !== 'function' ||
      typeof loadGrantId !== 'function' || typeof publish !== 'function' ||
      typeof now !== 'function') throw new Error('Private attachment intake unavailable');
  return {
    async receive(message, { startedAt, pairingId, signal } = {}) {
      let readyToPublish = false;
      try {
        const started = now();
        const expiresAt = started + referenceLifetimeMs;
        const occurredAt = message?.create_time_ms;
        const live = () => !signal?.aborted && beforeDeadline(expiresAt, started, now(), referenceLifetimeMs);
        if (!Number.isSafeInteger(startedAt) || !Number.isSafeInteger(occurredAt) ||
            occurredAt <= startedAt || occurredAt > started || !isUuid(pairingId) || !live()) return { outcome: 'rejected' };
        const grantId = await loadGrantId();
        if (!opaqueId(grantId) || !live()) return { outcome: 'rejected' };
        const received = await bridge.receive(message, { startedAt, pairingId, signal });
        if (received?.outcome === 'duplicate' || received?.outcome === 'rejected') return { outcome: received.outcome };
        if (received?.outcome !== 'staged' || !live()) return { outcome: 'intake_unavailable' };
        const attachmentId = await channel.registerInbound({ stagedId: received.attachment?.id, grantId, expiresAt });
        if (!isUuid(attachmentId) || await loadGrantId() !== grantId || !live()) return { outcome: 'rejected' };
        readyToPublish = true;
        return { outcome: await publish({ attachmentId, occurredAt }) === true ? 'published' : 'publication_rejected' };
      } catch {
        return { outcome: readyToPublish ? 'publication_unknown' : 'intake_unavailable' };
      }
    },
  };
}
