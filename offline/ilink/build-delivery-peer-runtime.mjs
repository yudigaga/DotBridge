import { createPrivateKey, createPublicKey } from 'node:crypto';
import { constants, closeSync, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { userInfo } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';

import { credential, independentOrigin } from '../../runtime/config.mjs';
import { buildPublicKeyFingerprint, readBuildDeliveryConfig } from '../../runtime/build-delivery-config.mjs';
import { buildDeliveryPrefix } from '../../runtime/build-delivery-proof.mjs';
import { createBuildDeliveryReader } from './build-delivery-reader.mjs';
import { ownerAttachmentBindingKey } from './personal-file-bridge.mjs';

const peerIdentityDirectory = '/var/lib/dotbridge-peer-build-identity';
const peerRoutes = new Set(['peer-metadata', 'peer-bytes'].map(operation => buildDeliveryPrefix + operation));

function readEnrolledPeerKey() {
  if (process.platform !== 'linux' || process.getuid() === 0 || userInfo().username !== 'dotbridge-ilink') {
    throw new Error('peer_build_identity_unavailable');
  }
  const directory = lstatSync(peerIdentityDirectory);
  if (!directory.isDirectory() || realpathSync(peerIdentityDirectory) !== peerIdentityDirectory ||
      directory.uid !== process.getuid() || directory.gid !== process.getgid() || (directory.mode & 0o7777) !== 0o700) {
    throw new Error('peer_build_identity_unavailable');
  }
  const fd = openSync(join(peerIdentityDirectory, 'peer-signer.pk8'),
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let encoded;
  try {
    const file = fstatSync(fd);
    if (!file.isFile() || file.nlink !== 1 || file.size !== 48 ||
        file.uid !== directory.uid || file.gid !== directory.gid || (file.mode & 0o7777) !== 0o600) {
      throw new Error('peer_build_identity_unavailable');
    }
    encoded = readFileSync(fd);
    return createPrivateKey({ key: encoded, format: 'der', type: 'pkcs8' });
  } finally {
    encoded?.fill(0);
    closeSync(fd);
  }
}

function peerBuildLoopbackRequest(origin) {
  if (!independentOrigin(origin)) throw new Error('peer_build_private_origin');
  const { host, hostname } = new URL(origin);
  return async (url, init) => {
    if (url.origin !== origin || !peerRoutes.has(url.pathname) || url.search || url.hash ||
        init.method !== 'POST' || init.body !== undefined) throw new Error('peer_build_private_path');
    const headers = new Headers(init.headers);
    headers.set('Host', host);
    return new Promise((resolve, reject) => {
      const req = httpsRequest({
        hostname: '127.0.0.1', port: 19443, servername: hostname,
        path: url.pathname, method: 'POST', headers: Object.fromEntries(headers),
        agent: false, rejectUnauthorized: true, signal: init.signal,
      }, response => {
        const status = response.statusCode;
        if (status < 200 || status > 599) {
          response.destroy();
          reject(new Error('peer_build_private_response'));
          return;
        }
        const noBody = [204, 205, 304].includes(status);
        if (noBody) response.resume();
        const body = noBody ? null : Readable.toWeb(response, {
          strategy: { highWaterMark: 65_536, size: chunk => chunk.byteLength },
        });
        resolve(new Response(body, { status, headers: {
          'content-type': response.headers['content-type'] ?? '',
          'content-length': response.headers['content-length'] ?? '',
        } }));
      });
      req.once('error', reject);
      req.end();
    });
  };
}

export function loadPeerBuildDelivery({ environment, qrBinding, now, loadPrivateKey = readEnrolledPeerKey }) {
  if (environment.DOTBRIDGE_BUILD_DELIVERY !== '1') return undefined;
  const origin = environment.DOTBRIDGE_PEER_ORIGIN;
  if (origin !== environment.DOTBRIDGE_PUBLIC_ORIGIN || !environment.DOTBRIDGE_ATTACHMENT_GRAY_DIR) {
    throw new Error('peer_build_configuration_unavailable');
  }
  const config = readBuildDeliveryConfig(
    credential(environment.CREDENTIALS_DIRECTORY, 'build-delivery-config', 4096), ownerAttachmentBindingKey(qrBinding),
  );
  const privateKey = loadPrivateKey();
  if (privateKey?.type !== 'private' || privateKey.asymmetricKeyType !== 'ed25519' ||
      buildPublicKeyFingerprint(createPublicKey(privateKey)) !== config.peerSpkiSha256) {
    throw new Error('peer_build_identity_mismatch');
  }
  const { projectId, threadId, approvalId, executorId, verification } = config;
  return {
    source: { privateKey, projectId, threadId, approvalId, executorId, requirePeerNotice: true },
    builtResult: createBuildDeliveryReader({
      origin, adapterKey: environment.DOTBRIDGE_PEER_ADAPTER_KEY, privateKey,
      target: { projectId, threadId }, verification, request: peerBuildLoopbackRequest(origin), now,
    }),
  };
}
