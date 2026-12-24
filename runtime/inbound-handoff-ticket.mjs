import { KeyObject, sign, verify } from 'node:crypto';
import { isUuid, matchesKeys } from '../src/http.js';
import { commonAttachmentType } from '../offline/ilink/attachment-types.mjs';
import { eventArtifactBytes, inboundOriginalBytes } from '../offline/ilink/attachment-limits.mjs';

export const inboundHandoffTicketTtlMs = 90_000;
const purpose = Buffer.from('dotbridge/inbound-original-handoff/v1\n');
const inboxPurpose = Buffer.from('dotbridge/inbound-original-inbox/v2\n');
const fields = ['eventId', 'attachmentId', 'hostId', 'projectId', 'threadId', 'pageId',
  'name', 'byteCount', 'sha256', 'issuedAt', 'expiresAt'];
const inboxFields = ['hostId', 'inboxId', 'eventId', 'attachmentId', 'name', 'byteCount', 'sha256', 'issuedAt', 'expiresAt',
  'commandEventId', 'jobId'];
const locator = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/u.test(value);
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const keyType = (key, type) => key instanceof KeyObject && key.type === type && key.asymmetricKeyType === 'ed25519';
const uuid = value => isUuid(value) && value.length === 36;

export function isInboundHandoffInbox(value) {
  return matchesKeys(value, ['hostId', 'inboxId']) && [value.hostId, value.inboxId].every(key =>
    typeof key === 'string' && /^[A-Za-z0-9_.:-]{1,128}(?![\s\S])/u.test(key));
}

function canonical(input, usesInbox) {
  const keys = usesInbox ? inboxFields : fields;
  if (!matchesKeys(input, keys) ||
      ![input.eventId, input.attachmentId].every(uuid) ||
      !commonAttachmentType(input.name) || !digest(input.sha256) ||
      !Number.isSafeInteger(input.byteCount) || input.byteCount < 1 ||
      input.byteCount > (usesInbox ? inboundOriginalBytes : eventArtifactBytes) ||
      !time(input.issuedAt) || !time(input.expiresAt) || input.expiresAt <= input.issuedAt ||
      input.expiresAt - input.issuedAt > inboundHandoffTicketTtlMs) return null;
  if (usesInbox) {
    if (!isInboundHandoffInbox({ hostId: input.hostId, inboxId: input.inboxId }) ||
        !uuid(input.commandEventId) || input.commandEventId === input.eventId || !uuid(input.jobId) ||
        input.sha256.length !== 64) return null;
  } else if (![input.hostId, input.projectId, input.threadId].every(locator) ||
      typeof input.pageId !== 'string' || !/^page_[a-f0-9]{32}$/u.test(input.pageId)) return null;
  return Buffer.from(JSON.stringify(Object.fromEntries(keys.map(key => [key, input[key]]))));
}

function signTicket(privateKey, claims, usesInbox) {
  const bytes = canonical(claims, usesInbox);
  if (!bytes || !keyType(privateKey, 'private')) throw new TypeError('Invalid inbound handoff signer or claims');
  const signature = sign(null, Buffer.concat([usesInbox ? inboxPurpose : purpose, bytes]), privateKey);
  return bytes.toString('base64url') + '.' + signature.toString('base64url');
}

function verifyTicket(publicKey, ticket, now, usesInbox) {
  if (!keyType(publicKey, 'public') || !time(now) || typeof ticket !== 'string' ||
      !/^[A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{86}$/u.test(ticket)) return null;
  const [encoded, proof] = ticket.split('.');
  const bytes = Buffer.from(encoded, 'base64url');
  const signature = Buffer.from(proof, 'base64url');
  if (bytes.toString('base64url') !== encoded || signature.toString('base64url') !== proof ||
      !verify(null, Buffer.concat([usesInbox ? inboxPurpose : purpose, bytes]), publicKey, signature)) return null;
  try {
    const claims = JSON.parse(bytes.toString('utf8'));
    if (!canonical(claims, usesInbox)?.equals(bytes) || claims.issuedAt > now + 2000 || claims.expiresAt <= now) return null;
    return Object.freeze(claims);
  } catch {
    return null;
  }
}

export function signInboundHandoffTicket(privateKey, claims) {
  return signTicket(privateKey, claims, false);
}

export function verifyInboundHandoffTicket(publicKey, ticket, now = Date.now()) {
  return verifyTicket(publicKey, ticket, now, false);
}

export function signInboundHandoffTicketV2(privateKey, claims) {
  return signTicket(privateKey, claims, true);
}

export function verifyInboundHandoffTicketV2(publicKey, ticket, now = Date.now()) {
  return verifyTicket(publicKey, ticket, now, true);
}
