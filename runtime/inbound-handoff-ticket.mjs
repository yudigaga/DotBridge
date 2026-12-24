import { KeyObject, sign, verify } from 'node:crypto';
import { isUuid, matchesKeys } from '../src/http.js';
import { commonAttachmentType } from '../offline/ilink/attachment-types.mjs';
import { eventArtifactBytes } from '../offline/ilink/attachment-limits.mjs';

export const inboundHandoffTicketTtlMs = 90_000;
const purpose = Buffer.from('dotbridge/inbound-original-handoff/v1\n');
const fields = ['eventId', 'attachmentId', 'hostId', 'projectId', 'threadId', 'pageId',
  'name', 'byteCount', 'sha256', 'issuedAt', 'expiresAt'];
const locator = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/u.test(value);
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const keyType = (key, type) => key instanceof KeyObject && key.type === type && key.asymmetricKeyType === 'ed25519';

function canonical(input) {
  if (!matchesKeys(input, fields) ||
      ![input.eventId, input.attachmentId].every(v => isUuid(v) && v.length === 36) ||
      ![input.hostId, input.projectId, input.threadId].every(locator) ||
      typeof input.pageId !== 'string' || !/^page_[a-f0-9]{32}$/u.test(input.pageId) ||
      !commonAttachmentType(input.name) || !digest(input.sha256) ||
      !Number.isSafeInteger(input.byteCount) || input.byteCount < 1 || input.byteCount > eventArtifactBytes ||
      !time(input.issuedAt) || !time(input.expiresAt) || input.expiresAt <= input.issuedAt ||
      input.expiresAt - input.issuedAt > inboundHandoffTicketTtlMs) return null;
  return Buffer.from(JSON.stringify(Object.fromEntries(fields.map(key => [key, input[key]]))));
}

export function signInboundHandoffTicket(privateKey, claims) {
  const bytes = canonical(claims);
  if (!bytes || !keyType(privateKey, 'private')) throw new TypeError('Invalid inbound handoff signer or claims');
  const signature = sign(null, Buffer.concat([purpose, bytes]), privateKey);
  return bytes.toString('base64url') + '.' + signature.toString('base64url');
}

export function verifyInboundHandoffTicket(publicKey, ticket, now = Date.now()) {
  if (!keyType(publicKey, 'public') || !time(now) || typeof ticket !== 'string' ||
      !/^[A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{86}$/u.test(ticket)) return null;
  const [encoded, proof] = ticket.split('.');
  const bytes = Buffer.from(encoded, 'base64url');
  const signature = Buffer.from(proof, 'base64url');
  if (bytes.toString('base64url') !== encoded || signature.toString('base64url') !== proof ||
      !verify(null, Buffer.concat([purpose, bytes]), publicKey, signature)) return null;
  try {
    const claims = JSON.parse(bytes.toString('utf8'));
    if (!canonical(claims)?.equals(bytes) || claims.issuedAt > now + 2000 || claims.expiresAt <= now) return null;
    return Object.freeze(claims);
  } catch {
    return null;
  }
}
