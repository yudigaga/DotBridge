import { createHash } from 'node:crypto';
import { matchesKeys } from '../../src/http.js';
import { createPersonalFileBridge, ownerAttachmentBindingKey } from './personal-file-bridge.mjs';
import { isAttachmentName, maxPrivateFileBytes } from './private-file-store.mjs';
import { createPinnedArchiveVerifier, maxApkBytes } from './verify-archive.mjs';

const action = 'send-native-file-to-bound-owner';
const apkAction = 'send-existing-signed-apk-to-bound-owner';
const approvalLifetimeMs = 10 * 60_000;
const fields = [
  'action', 'instructionId', 'fileId', 'bindingKey', 'grantId', 'name', 'sha256', 'byteCount', 'issuedAt', 'expiresAt',
];
const apkFields = [...fields, 'projectId', 'threadId', 'versionId'];
const opaqueId = (value) => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const fileId = (value) => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$(?![\s\S])/u.test(value);
const digest = (value) => typeof value === 'string' && /^[0-9a-f]{64}$(?![\s\S])/u.test(value);
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

function live(record, at) {
  return Number.isSafeInteger(at) && Number.isSafeInteger(record.issuedAt) && record.issuedAt > 0 &&
    Number.isSafeInteger(record.expiresAt) && record.issuedAt <= at && at < record.expiresAt &&
    record.expiresAt - record.issuedAt <= approvalLifetimeMs;
}

// Host-only. Read the confirmed owner action and its current grant from the same authoritative state.
// The original-file reader receives only identifiers from that verified record.
export function createOwnerAttachmentSender({
  enabled = false, readAuthorizedInstruction, readOriginalFile, loadPairing, loadContext, store, transport,
  existingApk, now = Date.now,
} = {}) {
  const configured = enabled === true && [readAuthorizedInstruction, readOriginalFile, loadPairing,
    loadContext, store?.has, store?.park, store?.consumeOutbound, transport?.sendFile, now]
    .every((dependency) => typeof dependency === 'function');
  const apkTarget = existingApk?.target ? { ...existingApk.target } : null;
  const apkVerification = existingApk?.verification ? { ...existingApk.verification } : null;
  const { readCaller, readOriginalVersion } = existingApk ?? {};
  const apkConfigured = opaqueId(apkTarget?.projectId) && opaqueId(apkTarget?.threadId) && apkVerification &&
    typeof readCaller === 'function' && typeof readOriginalVersion === 'function';

  async function current(instructionId, botToken) {
    const pairing = await loadPairing();
    const bindingKey = ownerAttachmentBindingKey(pairing);
    if (!bindingKey || (botToken !== undefined && pairing.botToken !== botToken)) return null;
    const evidence = await readAuthorizedInstruction({ instructionId, bindingKey });
    const apk = evidence?.action === apkAction;
    if (!matchesKeys(evidence, apk ? apkFields : fields)) return null;
    const record = { ...evidence };
    if ((!apk && record.action !== action) || record.instructionId !== instructionId || !fileId(record.fileId) ||
        record.bindingKey !== bindingKey || !opaqueId(record.grantId) || !isAttachmentName(record.name, { allowApk: apk }) ||
        !digest(record.sha256) || !Number.isSafeInteger(record.byteCount) || record.byteCount <= 0 ||
        record.byteCount > (apk ? maxApkBytes : maxPrivateFileBytes) ||
        !live(record, now())) return null;
    if (apk) {
      if (!apkConfigured || !record.name.toLowerCase().endsWith('.apk') || !opaqueId(record.versionId) ||
          record.projectId !== apkTarget.projectId || record.threadId !== apkTarget.threadId) return null;
      const caller = await readCaller();
      if (caller?.projectId !== record.projectId || caller?.threadId !== record.threadId || !live(record, now())) return null;
    }
    return record;
  }

  return {
    async prepare(input) {
      if (!configured || !matchesKeys(input, ['instructionId']) || !opaqueId(input.instructionId)) return null;
      try {
        const { instructionId } = input;
        const record = await current(instructionId);
        if (!record) return null;
        const { bindingKey, grantId, name, sha256: expectedDigest, byteCount, expiresAt } = record;
        const apk = record.action === apkAction;
        const file = { instructionId, fileId: record.fileId, bindingKey, grantId };
        let original;
        if (apk) {
          const { versionId, projectId, threadId } = record;
          const selected = await readOriginalVersion({ ...file, versionId, projectId, threadId });
          if (!matchesKeys(selected, ['fileId', 'versionId', 'bytes']) || selected.fileId !== record.fileId ||
              selected.versionId !== versionId) return null;
          original = selected.bytes;
        } else {
          original = await readOriginalFile(file);
        }
        if (!Buffer.isBuffer(original) || original.length !== byteCount) return null;
        const bytes = Buffer.from(original);
        if (sha256(bytes) !== expectedDigest) return null;
        if (apk && !await createPinnedArchiveVerifier(apkVerification)(bytes)) return null;

        const stillAuthorized = async (botToken) => {
          try {
            const latest = await current(instructionId, botToken);
            return latest !== null && (apk ? apkFields : fields).every((field) => latest[field] === record[field]);
          } catch { return false; }
        };
        if (!await stillAuthorized()) return null;

        // A replay of the same owner action has the same receipt after a restart or grant change.
        const approvalId = sha256(JSON.stringify([action, instructionId]));
        const bridge = createPersonalFileBridge({
          loadPairing, loadContext, store, now, eventArtifacts: apk, selectedOriginals: apk,
          transport: {
            sendFile(delivery) {
              return transport.sendFile({
                ...delivery,
                // The native transport checks again after the bridge has finished reading the pairing.
                stillAuthorized: async () => await delivery.stillAuthorized() && await stillAuthorized(delivery.botToken),
              });
            },
          },
          readApprovedFile: (id) => id === approvalId && {
            id, kind: 'owner-native-file', bindingKey, name, bytes, sha256: expectedDigest, expiresAt,
          },
        });
        return Object.freeze({
          attachment: Object.freeze({ name, sha256: expectedDigest, byteCount, expiresAt }),
          send: () => bridge.sendApproved(approvalId, {
            stillAuthorized, expectedAttachment: { name, sha256: expectedDigest },
          }),
        });
      } catch { return null; }
    },
  };
}
