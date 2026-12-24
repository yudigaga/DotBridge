import { spawn } from 'node:child_process';
import { lstat, realpath } from 'node:fs/promises';
import { win32 } from 'node:path';
import { matchesKeys } from '../../src/http.js';

export const workspaceThreadLimits = Object.freeze({ roots: 32, path: 1024, cursor: 2048, title: 512, page: 50 });
const maximumOutputBytes = 2 * 1024 * 1024;
const requestTimeoutMs = 8000;
const exitTimeoutMs = 500;
const utf8 = new TextDecoder('utf-8', { fatal: true });
const identifier = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}(?![\s\S])/u.test(value);
const validCursor = value => typeof value === 'string' && value.trim().length > 0 &&
  value.length <= workspaceThreadLimits.cursor && !/\p{C}/u.test(value);

function normalizeDrivePath(value) {
  if (typeof value !== 'string' || value.length > workspaceThreadLimits.path || !/^[A-Za-z]:[\\/]/u.test(value) ||
      /[\p{C}:<>"|?*]/u.test(value.slice(2))) return null;
  const components = value.slice(3).split(/[\\/]+/u);
  if (components.some(part => /[. ]$/u.test(part))) return null;
  const normalized = win32.normalize(value);
  return normalized.length > 3 ? normalized.replace(/\\$/u, '') : normalized;
}

export function normalizeCodexAppServerExecutable(value) {
  const path = normalizeDrivePath(value);
  return path && win32.basename(path).toLowerCase() === 'codex.exe' && !/[\\/]$/u.test(value) ? path : null;
}

export function parseWorkspaceThreadRequest(input) {
  const withCursor = input && Object.hasOwn(input, 'cursor');
  if (!matchesKeys(input, withCursor ? ['workspaceRoots', 'cursor'] : ['workspaceRoots']) ||
      (withCursor && !validCursor(input.cursor)) || !Array.isArray(input.workspaceRoots) ||
      input.workspaceRoots.length === 0 || input.workspaceRoots.length > workspaceThreadLimits.roots) return null;
  const roots = new Map();
  for (const root of input.workspaceRoots) {
    const normalized = normalizeDrivePath(root);
    if (!normalized) return null;
    roots.set(normalized.toLowerCase(), normalized);
  }
  return { roots, cursor: input.cursor };
}

function projectThreadPage(body, hostId, roots) {
  if (!Array.isArray(body?.data) || body.data.length > workspaceThreadLimits.page ||
      (body.nextCursor != null && !validCursor(body.nextCursor))) return null;
  const threads = [];
  for (const row of body.data) {
    const cwd = normalizeDrivePath(row?.cwd);
    if (!cwd || !roots.has(cwd.toLowerCase()) || row.ephemeral === true || row.parentThreadId != null || !identifier(row.id) ||
        (row.projectId != null && !identifier(row.projectId))) continue;
    const title = typeof row.name === 'string' && row.name.length <= workspaceThreadLimits.title &&
      row.name.trim() && !/[\u0000-\u001f\u007f-\u009f]/u.test(row.name) ? row.name : null;
    threads.push({ id: row.id, title, cwd, projectId: row.projectId ?? null });
  }
  return { hostId, threads, nextCursor: body.nextCursor ?? null };
}

async function sameExecutable(path) {
  try {
    const stat = await lstat(path);
    return stat.isFile() && !stat.isSymbolicLink() &&
      (await realpath(path)).toLowerCase() === path.toLowerCase();
  } catch { return false; }
}

function readAppServerPage(executable, params, signal, spawnProcess) {
  if (signal?.aborted) return Promise.resolve(null);
  return new Promise(resolve => {
    let child;
    try {
      child = spawnProcess(executable, ['app-server', '--listen', 'stdio://'], {
        cwd: win32.dirname(executable), windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'],
      });
    } catch { resolve(null); return; }
    let complete = false;
    let initialized = false;
    let result = null;
    let received = 0;
    let partial = Buffer.alloc(0);
    let killTimer;
    const requestTimer = setTimeout(() => finish(null), requestTimeoutMs);
    const cancel = () => finish(null);
    signal?.addEventListener('abort', cancel, { once: true });

    function finish(page) {
      if (complete) return;
      complete = true;
      result = page;
      clearTimeout(requestTimer);
      signal?.removeEventListener('abort', cancel);
      child.stdin.end();
      killTimer = setTimeout(() => {
        child.kill();
        child.stdout.destroy();
        resolve(result);
      }, exitTimeoutMs);
    }

    function write(frame) {
      child.stdin.write(JSON.stringify(frame) + '\n');
    }

    function handle(line) {
      let frame;
      try { frame = JSON.parse(utf8.decode(line)); } catch { finish(null); return; }
      if (frame?.id === 1 && !initialized) {
        if (!frame.result || frame.error) return finish(null);
        initialized = true;
        write({ method: 'initialized', params: {} });
        write({ id: 2, method: 'thread/list', params });
      } else if (frame?.id === 2) {
        finish(initialized && !frame.error ? frame.result ?? null : null);
      }
    }

    child.stdout.on('data', bytes => {
      if (complete) return;
      received += bytes.length;
      if (received > maximumOutputBytes) return finish(null);
      let start = 0;
      for (let end; !complete && (end = bytes.indexOf(10, start)) >= 0; start = end + 1) {
        const line = Buffer.concat([partial, bytes.subarray(start, end)]);
        partial = Buffer.alloc(0);
        handle(line);
      }
      if (!complete) partial = Buffer.concat([partial, bytes.subarray(start)]);
    });
    child.on('error', cancel);
    child.stdin.on('error', cancel);
    child.stdout.on('error', cancel);
    child.on('close', () => {
      clearTimeout(requestTimer);
      clearTimeout(killTimer);
      signal?.removeEventListener('abort', cancel);
      resolve(result);
    });
    if (signal?.aborted) return cancel();
    write({ id: 1, method: 'initialize', params: { clientInfo: { name: 'dotbridge-wei', version: '1' },
      capabilities: { experimentalApi: true } } });
  });
}

export async function createWeiWorkspaceThreadLookup({ executable, hostId, verifyConfiguration, spawnProcess = spawn }) {
  const binary = normalizeCodexAppServerExecutable(executable);
  if (!binary || !identifier(hostId) || typeof verifyConfiguration !== 'function' || !await sameExecutable(binary)) return null;
  return async (input, { signal } = {}) => {
    const request = parseWorkspaceThreadRequest(input);
    if (!request || signal?.aborted || !await verifyConfiguration({ signal }) || !await sameExecutable(binary)) return null;
    const { roots, cursor } = request;
    const page = await readAppServerPage(binary, { cwd: [...roots.values()], modelProviders: [],
      sourceKinds: ['cli', 'vscode', 'appServer'], currentAccountOnly: true, archived: false, useStateDbOnly: true,
      limit: workspaceThreadLimits.page, ...(cursor !== undefined && { cursor }) }, signal, spawnProcess);
    if (signal?.aborted || !await verifyConfiguration({ signal })) return null;
    return projectThreadPage(page, hostId, roots);
  };
}
