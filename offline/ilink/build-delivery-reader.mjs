import { matchesKeys, readJson } from '../../src/http.js';
import { independentOrigin } from '../../runtime/config.mjs';
import { buildDeliveryIdentity, buildDeliveryMaxBytes, buildDeliveryPrefix,
  createBuildDeliveryPeerSigner } from '../../runtime/build-delivery-proof.mjs';

export function createBuildDeliveryReader({ origin, adapterKey, privateKey, target, verification, request = fetch, now = Date.now }) {
  if (!independentOrigin(origin) || typeof adapterKey !== 'string' || !/^[A-Za-z0-9_-]{43}$(?![\s\S])/u.test(adapterKey) ||
      !buildDeliveryIdentity(target?.projectId) || !buildDeliveryIdentity(target?.threadId) ||
      !verification || typeof request !== 'function' || typeof now !== 'function') throw new Error('build_delivery_reader_invalid');
  const fixed = Object.freeze({ projectId: target.projectId, threadId: target.threadId });
  const sign = createBuildDeliveryPeerSigner({ origin, privateKey });

  async function read(operation, eventId, parent) {
    const url = new URL(origin + buildDeliveryPrefix + operation);
    const headers = sign(operation, { eventId, issuedAt: now() });
    headers.set('Authorization', 'Bearer ' + adapterKey);
    const timeout = AbortSignal.timeout(8000);
    const signal = parent ? AbortSignal.any([timeout, parent]) : timeout;
    const response = await request(url, { method: 'POST', headers, redirect: 'error', credentials: 'omit', signal });
    if (response.status === 200 && !response.redirected && (!response.url || response.url === url.href) && !signal.aborted) return response;
    await response.body?.cancel().catch(() => {});
    return null;
  }

  async function metadata(eventId, signal) {
    try {
      const response = await read('peer-metadata', eventId, signal);
      const row = response && await readJson(response, 8192);
      return matchesKeys(row, ['execution', 'artifact', 'file']) &&
        matchesKeys(row.artifact, ['eventId', 'projectId', 'threadId', 'runId', 'fileId', 'versionId']) &&
        matchesKeys(row.file, ['name', 'byteCount', 'sha256', 'createdAt', 'runId']) && row.execution?.eventId === eventId &&
        ['eventId', 'projectId', 'threadId', 'runId'].every(key => row.execution[key] === row.artifact[key]) &&
        row.file.runId === row.execution.runId && row.execution.projectId === fixed.projectId &&
        row.execution.threadId === fixed.threadId ? row : null;
    } catch { return null; }
  }

  async function currentArtifact(selection, signal) {
    const row = await metadata(selection.eventId, signal);
    return row?.artifact.runId === selection.runId ? row.artifact : null;
  }

  async function readOriginal(selection, parent) {
    const row = await metadata(selection.eventId, parent);
    const size = row?.file.byteCount;
    if (row?.artifact.runId !== selection.runId || !Number.isSafeInteger(size) || size < 1 || size > buildDeliveryMaxBytes) return null;
    let stream;
    try {
      const response = await read('peer-bytes', selection.eventId, parent);
      if (!response?.body || response.headers.get('Content-Type') !== 'application/octet-stream' ||
          response.headers.get('Content-Length') !== String(size)) {
        await response?.body?.cancel().catch(() => {});
        return null;
      }
      stream = response.body.getReader();
      const bytes = Buffer.alloc(size);
      let offset = 0;
      for (;;) {
        const { done, value } = await stream.read();
        if (done) return offset === size && !parent?.aborted ? { ...row.file, bytes } : null;
        if (offset + value.length > size || parent?.aborted) break;
        bytes.set(value, offset);
        offset += value.length;
      }
      return null;
    } catch { return null; }
    finally {
      if (stream) {
        await stream.cancel().catch(() => {});
        stream.releaseLock();
      }
    }
  }

  return Object.freeze({ target: fixed, verification, pollPending: true,
    async readExecution(eventId, signal) { return (await metadata(eventId, signal))?.execution ?? null; },
    readCompletedArtifactIdentifiers: currentArtifact, verifyArtifactReceipt: currentArtifact, readResult: readOriginal,
  });
}
