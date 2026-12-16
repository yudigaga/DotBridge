import { createHash } from 'node:crypto';
import { lstat, readFile, realpath } from 'node:fs/promises';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createPrivateGeneratedResultProvider } from './private-generated-original.mjs';
import { mountPersonalAttachmentOriginalHost } from './personal-attachment-original-runtime.mjs';
import { createXiaozhiProjectFiles } from './xiaozhi-project-files.mjs';
import { createXiaozhiOriginalPull } from './xiaozhi-original-pull.mjs';
import { registerVerifiedAttachmentIntake } from './verified-attachment-intake.mjs';
import { ownerAttachmentBindingKey } from '../offline/ilink/personal-file-bridge.mjs';
import { matchesKeys } from '../src/http.js';

const providerModule = new URL('./private-attachment-provider.mjs', import.meta.url);
const providerFields = ['inbound', 'existingApk', 'generated', 'project', 'register'];
const executionIdentity = ['eventId', 'projectId', 'threadId', 'runId', 'bindingKey', 'subscriptionId',
  'grantId', 'sourceId', 'startedAt', 'expiresAt'];
const digest = /^[a-f0-9]{64}$(?![\s\S])/u;
const unavailable = async () => null;

export async function loadNativeAttachmentProvider(environment) {
  const expected = environment.DOTBRIDGE_NATIVE_ATTACHMENTS_SHA256;
  if (expected === undefined) return undefined;
  if (typeof expected !== 'string' || !digest.test(expected) || !environment.DOTBRIDGE_ATTACHMENT_GRAY_DIR ||
      environment.DOTBRIDGE_PEER_CONTEXT_CACHE !== '1') throw new Error('native_attachment_configuration');
  const file = fileURLToPath(providerModule);
  const stat = await lstat(file);
  const parent = await lstat(dirname(file));
  if (!stat.isFile() || stat.nlink !== 1 || !parent.isDirectory() || await realpath(file) !== file ||
      (process.platform === 'linux' && [stat, parent].some(entry => entry.uid !== 0 || (entry.mode & 0o022) !== 0)) ||
      createHash('sha256').update(await readFile(file)).digest('hex') !== expected) {
    throw new Error('native_attachment_provider_integrity');
  }
  const { createPrivateAttachmentProvider } = await import(providerModule.href);
  if (typeof createPrivateAttachmentProvider !== 'function') throw new Error('native_attachment_provider_unavailable');
  return createPrivateAttachmentProvider;
}

export function createNativeAttachmentService({ createProvider, store, loadPairing, readActiveSubscription,
  now = Date.now, signal, bindingKey }) {
  if (typeof bindingKey !== 'string' || !digest.test(bindingKey)) throw new Error('native_attachment_pairing_unavailable');
  const provider = createProvider(Object.freeze({ bindingKey, signal }));
  if (!matchesKeys(provider, providerFields) || typeof provider.register !== 'function' ||
      ![provider.inbound?.readSelection, provider.inbound?.readXiaozhiScope,
        provider.existingApk?.readCaller, provider.existingApk?.readAuthorizedInstruction, provider.existingApk?.readOriginalVersion,
        provider.generated?.readExecution]
        .every(fn => typeof fn === 'function') || !provider.existingApk.target || !provider.existingApk.verification) {
    throw new Error('native_attachment_provider_incomplete');
  }
  async function sameOwner() {
    return !signal.aborted && ownerAttachmentBindingKey(await loadPairing()) === bindingKey;
  }
  async function currentScope(record) {
    if (!record || record.bindingKey !== bindingKey || !await sameOwner()) return null;
    const subscriptionId = await readActiveSubscription(signal);
    return subscriptionId && subscriptionId === record.subscriptionId && !signal.aborted ? record : null;
  }
  const project = createXiaozhiProjectFiles(provider.project);
  const originalIntake = {
    enabled: true, store, now,
    readCaller: provider.inbound.readXiaozhiScope,
    callXiaozhiTool: provider.inbound.callXiaozhiTool,
    xiaozhiAppServer: provider.inbound.xiaozhiAppServer,
    acceptOriginal: project.acceptOriginal,
    canReceiveOriginal: project.canReceiveOriginal,
    async readSelection(input) { return currentScope(await provider.inbound.readSelection(input)); },
  };
  const verifiedDelivery = provider.inbound.verifiedDelivery;
  const inbox = verifiedDelivery === undefined ? mountPersonalAttachmentOriginalHost(originalIntake) : undefined;
  const readExecution = async eventId => currentScope(await provider.generated.readExecution(eventId));
  const generated = createPrivateGeneratedResultProvider({
    store, now, readExecution, readCaller: project.readCaller, requireImmutableVersion: true,
    async readCompletedOriginal({ eventId, runId }) {
      const scope = await readExecution(eventId);
      return scope?.eventId === eventId && scope.runId === runId ? project.readCompletedOriginal(scope) : null;
    },
  });
  const originalSource = provider.project.originalPull;
  const readPullAuthorization = provider.generated.readPullAuthorization;
  const pullEnabled = [originalSource?.readMetadata, originalSource?.readOriginal, readPullAuthorization]
    .every(fn => typeof fn === 'function');
  const xiaozhiReturn = provider.generated.eventReturn;
  const returnEnabled = [xiaozhiReturn?.readIntent, xiaozhiReturn?.readOriginal].every(fn => typeof fn === 'function');

  function pullAction(method, isActive) {
    return async input => {
      let originalExecution;
      async function currentExecution(selection) {
        if (!isActive()) return null;
        const execution = await readExecution(selection.eventId);
        if (!isActive() || !Number.isSafeInteger(execution?.expiresAt) || now() >= execution.expiresAt ||
            !['eventId', 'projectId', 'threadId', 'runId'].every(field => execution[field] === selection[field])) return null;
        originalExecution ??= executionIdentity.map(field => execution[field]);
        return executionIdentity.every((field, index) => execution[field] === originalExecution[index]) ? execution : null;
      }
      const pull = createXiaozhiOriginalPull({
        enabled: true, now, source: originalSource,
        async readCaller() {
          const caller = isActive() ? await project.readCaller() : null;
          return isActive() ? caller : null;
        },
        async readAuthorization(selection) {
          if (!await currentExecution(selection)) return null;
          const intent = await readPullAuthorization(selection);
          const execution = await currentExecution(selection);
          return intent && execution && intent.startedAt === execution.startedAt &&
            intent.expiresAt <= execution.expiresAt ? intent : null;
        },
      });
      const result = await pull[method](input, { signal });
      if (isActive() && !signal.aborted) return result;
      result?.bytes?.fill(0);
      return null;
    };
  }

  const actions = (egress, isActive) => {
    const onlyOwner = fn => async input => isActive() && await sameOwner() && isActive() ? fn(input) : unavailable();
    return Object.freeze({
      ...(inbox && { stageOriginal: onlyOwner(input => inbox.stageOriginal(input, { signal })),
        receiveOriginal: onlyOwner(inbox.receiveOriginal), readOriginalReceipt: onlyOwner(inbox.readReceipt) }),
      sendExistingApk: onlyOwner(input => egress.sendExistingApk(input, { signal })),
      registerGeneratedOriginal: onlyOwner(generated.registerOriginal),
      sendGeneratedResult: onlyOwner(input => egress.sendGeneratedResult(input, { signal })),
      ...(returnEnabled && typeof egress.sendEventAttachment === 'function' && {
        sendEventAttachment: onlyOwner(input => egress.sendEventAttachment(input, { signal })),
      }),
      ...(pullEnabled && { readOriginalMetadata: onlyOwner(pullAction('readMetadata', isActive)),
        pullOriginal: onlyOwner(pullAction('readOriginal', isActive)) }),
    });
  };
  return Object.freeze({ existingApk: provider.existingApk, generatedResult: generated.generatedResult,
    ...(returnEnabled && { xiaozhiReturn }),
    register(egress) {
      let active = false;
      const unregister = provider.register(actions(egress, () => active));
      if (typeof unregister !== 'function') {
        void Promise.resolve(unregister).catch(() => {});
        throw new TypeError('native_attachment_cleanup_unavailable');
      }
      active = true;
      let stopIntake;
      try {
        stopIntake = registerVerifiedAttachmentIntake({ ...originalIntake, signal, delivery: verifiedDelivery,
          readNativeCompletion: provider.project.readNativeAttachmentCompletion });
      } catch (error) {
        active = false;
        unregister();
        throw error;
      }
      return () => {
        active = false;
        if (!stopIntake) return unregister();
        try { stopIntake(); }
        finally { unregister(); }
      };
    },
  });
}
