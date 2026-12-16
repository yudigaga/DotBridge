import { KeyObject, createHash, createPublicKey } from 'node:crypto';
import { isAbsolute } from 'node:path';
import { matchesKeys } from '../src/http.js';
import { buildDeliveryIdentity } from './build-delivery-proof.mjs';

const identityFields = ['producerId', 'executorId', 'projectId', 'threadId', 'approvalId'];
const fields = [...identityFields, 'readyAt', 'bindingKey', 'producerSpkiSha256', 'peerSpkiSha256', 'verification'];
const paths = ['java', 'apksignerJar', 'spoolRoot'];
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$(?![\s\S])/u.test(value);

export function readBuildDeliveryConfig(raw, bindingKey) {
  const config = JSON.parse(raw);
  if (!matchesKeys(config, fields) ||
      !identityFields.every(field => buildDeliveryIdentity(config[field])) ||
      !Number.isSafeInteger(config.readyAt) || config.readyAt <= 0 ||
      !digest(bindingKey) || bindingKey !== config.bindingKey ||
      !digest(config.producerSpkiSha256) || !digest(config.peerSpkiSha256) ||
      config.producerSpkiSha256 === config.peerSpkiSha256 ||
      !matchesKeys(config.verification, [...paths, 'expectedSignerSha256']) ||
      !paths.every(field => typeof config.verification[field] === 'string' && isAbsolute(config.verification[field])) ||
      !digest(config.verification.expectedSignerSha256)) {
    throw new Error('build_delivery_configuration_invalid');
  }
  return config;
}

export function buildPublicKeyFingerprint(publicKey) {
  if (!(publicKey instanceof KeyObject) || publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519') return null;
  return createHash('sha256').update(publicKey.export({ format: 'der', type: 'spki' })).digest('hex');
}

export function readPinnedBuildPublicKey(pem, sha256) {
  const match = /^-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/]{59}=)\r?\n-----END PUBLIC KEY-----$(?![\s\S])/u.exec(pem);
  if (!match) throw new Error('build_delivery_public_key_invalid');
  const der = Buffer.from(match[1], 'base64');
  const publicKey = createPublicKey({ key: der, type: 'spki', format: 'der' });
  if (!digest(sha256) || !publicKey.export({ type: 'spki', format: 'der' }).equals(der) ||
      buildPublicKeyFingerprint(publicKey) !== sha256) throw new Error('build_delivery_public_key_invalid');
  return publicKey;
}
