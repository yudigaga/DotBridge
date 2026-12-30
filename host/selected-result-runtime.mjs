import { createSeoulSelectedFileApi, createSeoulSelectedFileContext, createSeoulSelectedFileSubmit } from '../selected-file-ipc.mjs';
import { openOwnerAttachmentUpload } from './owner-attachment-upload.mjs';
import { attachmentChunkBytes } from '../offline/ilink/attachment-limits.mjs';
import { createPinnedArchiveVerifier } from '../offline/ilink/verify-archive.mjs';

export const selectedFileStage = '/personal/attachments/stage-selected';

export function loadSelectedResultAuthority(environment, { role, bindingKey, signal }) {
  if (environment.DOTBRIDGE_SELECTED_RESULT_UPLOAD !== '1') return null;
  const submitEnabled = environment.DOTBRIDGE_SELECTED_RESULT_SUBMIT === '1';
  const stageDigest = environment.DOTBRIDGE_SELECTED_RESULT_STAGE_SHA256;
  if ((stageDigest !== undefined && (submitEnabled || !/^[0-9a-f]{64}$/u.test(stageDigest))) ||
      (role === 'api' && !submitEnabled && !stageDigest)) throw new Error('selected_stage_scope_required');
  let verification;
  if (role === 'peer' && submitEnabled && environment.DOTBRIDGE_SELECTED_APK_CERT_SHA256) {
    const additionalSignerSha256s = environment.DOTBRIDGE_SELECTED_APK_ADDITIONAL_CERT_SHA256S?.split(',') ?? [];
    verification = Object.freeze({ java: environment.DOTBRIDGE_SELECTED_APK_JAVA,
      apksignerJar: environment.DOTBRIDGE_SELECTED_APK_VERIFIER,
      spoolRoot: environment.DOTBRIDGE_ATTACHMENT_GRAY_DIR,
      expectedSignerSha256: environment.DOTBRIDGE_SELECTED_APK_CERT_SHA256,
      additionalSignerSha256s, allowV3: true });
    createPinnedArchiveVerifier(verification);
  }
  const authority = openOwnerAttachmentUpload({ role, directory: environment.DOTBRIDGE_ATTACHMENT_GRAY_DIR, bindingKey, signal });
  return Object.freeze({ ...authority, submitEnabled, verification, stageDigest, mcpOnly: true });
}

function result(status, outcome) {
  return Response.json({ outcome }, { status, headers: { 'cache-control': 'no-store' } });
}

export function createSelectedResultApi({ authority, directory, bindingKey, loadBinding, signal,
  createStage = createSeoulSelectedFileApi, createSubmit = createSeoulSelectedFileSubmit,
  createContext = createSeoulSelectedFileContext }) {
  const staging = new WeakMap();
  const live = async (permit, check, request) => !signal?.aborted && !request?.signal.aborted &&
    permit.bindingKey === bindingKey && await loadBinding() === bindingKey && await check(permit) === true;
  const ingress = createStage({ enabled: true, directory, signal,
    authenticate(request) {
      const current = staging.get(request);
      return current && authority.isStaging(current.permit) ? current.permit : null;
    },
    async stillAuthorized(permit, request) {
      const active = staging.get(request);
      return Boolean(active && authority.isStaging(permit) && await live(permit, active.check, request));
    },
  });
  const submit = authority.submitEnabled === true && createSubmit({ enabled: true, directory, signal });
  const hasContext = submit && createContext({ enabled: true, directory, signal });
  let finalizing = false;
  const reject = () => ({ outcome: 'rejected' });

  async function finishStage(request, uploadPermit, check) {
    // The Peer handoff has a shorter ceiling than large MCP staging.
    const permit = authority.preparePeerHandoff(uploadPermit);
    if (!permit) return result(404, 'not_available');
    staging.set(request, { permit, check });
    try {
      const completed = await ingress(request);
      if (completed.status === 202) {
        return authority.finish(permit, 'staged') ? completed : result(503, 'unknown');
      }
      authority.finish(permit, 'failed');
      return completed;
    } catch {
      try { authority.finish(permit, 'failed'); } catch { /* The consumed claim cannot be reused. */ }
      return result(503, 'unknown');
    } finally { staging.delete(request); }
  }

  async function chunkPermit({ eventId, grantId, uploadToken }, check) {
    const permit = authority.readChunkPermit(uploadToken, Boolean(submit));
    return permit && permit.eventId === eventId && permit.grantId === grantId && await live(permit, check) ? permit : null;
  }

  async function uploadProgress(input, check) {
    const permit = await chunkPermit(input, check);
    return permit && authority.progress(permit, Boolean(submit)) || reject();
  }

  async function uploadChunk(input, check) {
    const { offset, chunkBase64 } = input;
    if (signal?.aborted || finalizing || !Number.isSafeInteger(offset) || offset < 0 ||
        typeof chunkBase64 !== 'string' || !chunkBase64.length || chunkBase64.length > 4 * Math.ceil(attachmentChunkBytes / 3)) {
      return reject();
    }
    const permit = await chunkPermit(input, check);
    if (!permit || finalizing) return reject();
    const chunk = Buffer.from(chunkBase64, 'base64');
    const nextOffset = offset + chunk.length;
    try {
      if (!chunk.length || chunk.length > attachmentChunkBytes || chunk.toString('base64') !== chunkBase64 ||
          nextOffset > permit.byteCount) return reject();
      const state = authority.writeChunk(permit, offset, chunk, Boolean(submit));
      if (!state) return reject();
      if (nextOffset < permit.byteCount) return { outcome: 'receiving', nextOffset };
      if (state === 'staged') return { outcome: 'staged_not_sent', nextOffset };
    } finally { chunk.fill(0); }

    finalizing = true;
    try {
      if (!await authority.verifyChunks(permit, Boolean(submit)) || !await live(permit, check)) {
        authority.finish(permit, 'failed');
        return reject();
      }
      const staged = authority.preparePeerHandoff(permit);
      if (!staged || !authority.finish(staged, 'staged')) return { outcome: 'unknown' };
      return { outcome: 'staged_not_sent', nextOffset };
    } finally { finalizing = false; }
  }
  return Object.freeze({
    mcpOnly: authority.mcpOnly === true,
    uploadChunk, uploadProgress,
    ...(submit && {
      async reserveResult(scope, commit) {
        const { eventId, sourceId, subscriptionId } = scope;
        if (signal?.aborted || scope.bindingKey !== bindingKey || await loadBinding() !== bindingKey ||
            !await hasContext({ eventId, sourceId, subscriptionId })) return 'rejected';
        const approved = await commit();
        if (signal?.aborted || !approved || !['bindingKey', 'grantId', 'eventId', 'sourceId', 'subscriptionId']
            .every(key => approved[key] === scope[key])) return 'rejected';
        return authority.reserveResult(approved);
      },
      async submitResult(scope, sha256, check) {
        if (signal?.aborted || scope.bindingKey !== bindingKey || await loadBinding() !== bindingKey) return 'rejected';
        return authority.submitOnce(scope, sha256, permit => live(permit, check), submit);
      },
    }),
    async beginUpload(input) {
      if (signal?.aborted || await loadBinding() !== bindingKey || input.bindingKey !== bindingKey) return null;
      if (authority.stageDigest && (authority.stageDigest !== input.sha256 || input.byteCount !== 25451 ||
          !/\.pdf$/iu.test(input.fileName))) return null;
      if (submit && !authority.hasReservation(input)) return null;
      return authority.begin(input);
    },
    async stage(request, check) {
      if (signal?.aborted || request.signal.aborted ||
          request.headers.get('content-type') !== 'application/octet-stream' || !request.body ||
          (request.headers.get('content-encoding') ?? 'identity') !== 'identity') return result(404, 'not_available');
      const permit = authority.readForUpload(request);
      if (!permit || !await live(permit, check, request)) return result(404, 'not_available');
      const length = request.headers.get('content-length');
      if (length !== null && length !== String(permit.byteCount)) return result(422, 'original_mismatch');
      if (!authority.claim(permit)) return result(409, 'not_available');
      return finishStage(request, permit, check);
    },
    close() {
      authority.close?.();
    },
  });
}
