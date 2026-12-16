import { matchesKeys } from '../src/http.js';

const turnFields = ['projectId', 'threadId', 'runId'];
const outputFields = [...turnFields, 'itemId', 'fileId', 'versionId', 'createdAt', 'name', 'byteCount', 'sha256'];
const opaque = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$(?![\s\S])/u.test(value);

function projectTurn(scope) {
  if (!scope || (scope.projectId !== null && !opaque(scope.projectId)) ||
      !opaque(scope.threadId) || !opaque(scope.runId)) return null;
  return Object.freeze(Object.fromEntries(turnFields.map(field => [field, scope[field]])));
}

export function createXiaozhiProjectFiles({ readCaller, acceptOriginal, readCompletedOriginal } = {}) {
  if (![readCaller, acceptOriginal, readCompletedOriginal].every(fn => typeof fn === 'function')) {
    throw new TypeError('Authenticated project attachment transport unavailable');
  }
  async function current(turn) {
    const caller = await readCaller();
    return matchesKeys(caller, turnFields) && turnFields.every(field => caller[field] === turn[field]);
  }
  return Object.freeze({
    readCaller,
    async canReceiveOriginal(scope) {
      const turn = projectTurn(scope);
      return turn !== null && await current(turn);
    },
    async acceptOriginal(scope, { receipt, bytes }, { stillAuthorized }) {
      const turn = projectTurn(scope);
      if (!turn || !await current(turn) || !await stillAuthorized()) return null;
      const { receiptId, name, mimeType, byteCount, sha256 } = receipt;
      const evidence = await acceptOriginal(Object.freeze({ ...turn, receiptId }),
        Object.freeze({ name, mimeType, byteCount, sha256, bytes }));
      return await current(turn) && await stillAuthorized() ? evidence : null;
    },
    async readCompletedOriginal(scope) {
      const turn = projectTurn(scope);
      if (!turn || !await current(turn)) return null;
      const output = await readCompletedOriginal(turn);
      if (!matchesKeys(output, outputFields) || !turnFields.every(field => turn[field] === output[field]) ||
          !opaque(output.itemId) || !opaque(output.fileId) || !digest(output.sha256) ||
          output.versionId !== 'sha256-' + output.sha256 || !await current(turn)) return null;
      const { projectId, ...file } = output;
      return { ...file, eventId: scope.eventId };
    },
  });
}
