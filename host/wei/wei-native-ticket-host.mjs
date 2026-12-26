import { execFile, spawn } from 'node:child_process';
import { createHash, createPublicKey, randomUUID } from 'node:crypto';
import { lstat, open, realpath } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve, sep, win32 } from 'node:path';
import { promisify } from 'node:util';
import { batchedChunkBytes } from '../attachment-handoff-format.mjs';
import { inboundOriginalBytes } from '../../offline/ilink/attachment-limits.mjs';
import { isInboundHandoffInbox } from '../../runtime/inbound-handoff-ticket.mjs';
import { matchesKeys } from '../../src/http.js';
import { serveWindowsTicketMcp } from './wei-ticket-mcp.mjs';
import { createWeiWorkspaceThreadLookup, normalizeCodexAppServerExecutable } from './wei-workspace-threads.mjs';

const run = promisify(execFile);
const routeFields = ['hostId', 'projectId', 'threadId'];
const baseFields = ['privateRoot', 'receivedDirectory', 'publicKeyFile', 'publicKeySha256', 'ownerSid'];
const configurationFields = [...baseFields, 'target', 'pageId'];
const configurationFieldsV2 = [...baseFields, 'mode', 'hostId', 'inboxId'];
const drivePath = value => typeof value === 'string' && /^[A-Za-z]:[\\/]/u.test(value) && win32.isAbsolute(value);
const identifier = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}(?![\s\S])/u.test(value);
const page = value => typeof value === 'string' && /^page_[a-f0-9]{32}(?![\s\S])/u.test(value);
const maxConfigBytes = 8192;
const spkiBytes = 44;

const aclScript = String.raw`
$ErrorActionPreference = 'Stop'
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$local = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if ($owner -ne $env:DOTBRIDGE_WEI_OWNER_SID -or !$local -or
    [IO.Path]::GetFullPath($env:LOCALAPPDATA) -ne [IO.Path]::GetFullPath($local)) { exit 1 }
$root = $env:DOTBRIDGE_WEI_PRIVATE_ROOT
$prefix = $local.TrimEnd('\') + '\'
if (!$root.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { exit 1 }
$ancestor = Split-Path -Parent $root
while ($ancestor -and $ancestor.StartsWith($local, [StringComparison]::OrdinalIgnoreCase)) {
  $item = Get-Item -LiteralPath $ancestor -Force
  if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { exit 1 }
  if ($ancestor -eq $local) { break }
  $ancestor = Split-Path -Parent $ancestor
}
foreach ($path in ($env:DOTBRIDGE_WEI_ACL_ENTRIES | ConvertFrom-Json)) {
  $item = Get-Item -LiteralPath $path -Force
  $acl = if ($item.PSIsContainer) { [IO.Directory]::GetAccessControl($path) } else { [IO.File]::GetAccessControl($path) }
  if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
      $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $owner) { exit 1 }
  $allows = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
      Where-Object { $_.AccessControlType -eq 'Allow' })
  $foreign = @($allows | Where-Object { $_.IdentityReference.Value -notin @($owner, 'S-1-5-18') })
  if (!$allows.Count -or $foreign.Count) { exit 1 }
}
if (![IO.Directory]::GetAccessControl($root).AreAccessRulesProtected) { exit 1 }
`;

// Each request runs the full filesystem check. Only the PowerShell process is reused.
const aclWorkerScript = String.raw`
$ErrorActionPreference = 'Stop'
function Assert-PrivateReceiverAcl {
${aclScript}
}
while ($null -ne ($request = [Console]::In.ReadLine())) {
  Assert-PrivateReceiverAcl
  [Console]::Out.WriteLine($request)
  [Console]::Out.Flush()
}
`;
const aclStartupTimeoutMs = 20_000;
const aclCheckTimeoutMs = 5_000;
const aclIdleMs = 60_000;
const maxAclRequests = 8;

function reusableAclCheck(shell, args, env) {
  let worker;
  let closed = false;
  let idle;
  const pending = new Map();

  function stop(child) {
    if (!child || worker !== child) return;
    worker = undefined;
    clearTimeout(idle);
    child.stdin.destroy();
    child.kill();
    for (const finish of pending.values()) finish(false);
  }

  function launch() {
    const child = spawn(shell, args, { env, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] });
    worker = child;
    // A one-off library caller can exit while the helper is waiting for more input.
    child.unref();
    child.stdin.unref();
    child.stdout.unref();
    const failed = () => stop(child);
    child.once('error', failed);
    child.once('exit', failed);
    child.stdin.on('error', failed);
    child.stdout.on('error', failed);
    let buffer = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', data => {
      if (worker !== child) return;
      buffer += data;
      if (buffer.length > 38 * maxAclRequests) return failed();
      const lines = buffer.split('\n');
      buffer = lines.pop();
      for (const line of lines) {
        const finish = pending.get(line.replace(/\r$/u, ''));
        if (!finish) return failed();
        finish(true);
      }
      if (buffer.length > 37) return failed();
      if (!pending.size) {
        idle = setTimeout(failed, aclIdleMs);
        idle.unref();
      }
    });
    return child;
  }

  function check(signal) {
    if (closed || signal?.aborted || pending.size >= maxAclRequests) return false;
    clearTimeout(idle);
    const timeout = worker && !pending.size ? aclCheckTimeoutMs : aclStartupTimeoutMs;
    const child = worker ?? launch();
    const request = randomUUID();
    return new Promise(resolve => {
      const cancel = () => stop(child);
      const timer = setTimeout(cancel, timeout);
      pending.set(request, accepted => {
        pending.delete(request);
        clearTimeout(timer);
        signal?.removeEventListener('abort', cancel);
        resolve(accepted && !signal?.aborted);
      });
      signal?.addEventListener('abort', cancel, { once: true });
      child.stdin.write(request + '\n');
    });
  }

  return {
    check,
    close() {
      closed = true;
      stop(worker);
    },
  };
}

export function parseWeiReceiverConfig(value) {
  const large = value?.mode === 'signed-original-v2';
  const fields = large ? configurationFieldsV2 : configurationFields;
  const withExecutable = value && Object.hasOwn(value, 'appServerExecutable');
  if (!matchesKeys(value, withExecutable ? [...fields, 'appServerExecutable'] : fields) ||
      (withExecutable && !normalizeCodexAppServerExecutable(value.appServerExecutable)) ||
      ![value.privateRoot, value.receivedDirectory, value.publicKeyFile].every(drivePath) ||
      typeof value.publicKeySha256 !== 'string' || !/^[a-f0-9]{64}(?![\s\S])/u.test(value.publicKeySha256) ||
      typeof value.ownerSid !== 'string' || !/^S-1-[0-9]+(?:-[0-9]+){1,15}(?![\s\S])/u.test(value.ownerSid)) return null;
  if (large) {
    return isInboundHandoffInbox({ hostId: value.hostId, inboxId: value.inboxId }) ? Object.freeze({ ...value }) : null;
  }
  if (!matchesKeys(value.target, routeFields) || !routeFields.every(field => identifier(value.target[field])) ||
      !page(value.pageId)) return null;
  return Object.freeze({ ...value, target: Object.freeze({ ...value.target }) });
}

function below(root, path) {
  const offset = relative(root, path);
  return offset !== '' && offset !== '..' && !offset.startsWith('..' + sep) && !isAbsolute(offset);
}

async function boundedFile(path, maxBytes) {
  const before = await lstat(path, { bigint: true });
  if (!before.isFile() || before.isSymbolicLink() || before.size < 1n ||
      before.size > BigInt(maxBytes) || relative(path, await realpath(path))) return null;
  const handle = await open(path, 'r');
  try {
    const opened = await handle.stat({ bigint: true });
    if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino || opened.size !== before.size) return null;
    const buffer = Buffer.alloc(Number(before.size) + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset, offset);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    if (BigInt(offset) !== before.size || after.size !== before.size || after.mtimeNs !== before.mtimeNs ||
        after.ctimeNs !== before.ctimeNs) return null;
    return buffer.subarray(0, offset);
  } finally { await handle.close(); }
}

function directoryVerifier(config, configFile) {
  const { LOCALAPPDATA, SystemRoot, WINDIR, SystemDrive } = process.env;
  const { privateRoot: root, publicKeyFile, receivedDirectory, ownerSid } = config;
  if (!drivePath(LOCALAPPDATA) || !drivePath(SystemRoot) || !below(resolve(LOCALAPPDATA), root) ||
      ![configFile, publicKeyFile, receivedDirectory].every(path => below(root, path)) ||
      new Set([configFile, publicKeyFile, receivedDirectory].map(path => path.toLowerCase())).size !== 3) return null;
  const files = new Set([configFile, publicKeyFile]);
  const entries = new Set([root]);
  for (const entry of [receivedDirectory, ...files]) {
    for (let path = entry; below(root, path); path = dirname(path)) entries.add(path);
  }
  const shell = join(SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const reusable = config.mode === 'signed-original-v2';
  const args = ['-NoProfile', '-NoLogo', '-NonInteractive', '-EncodedCommand',
    Buffer.from(reusable ? aclWorkerScript : aclScript, 'utf16le').toString('base64')];
  const env = Object.fromEntries(Object.entries({
    LOCALAPPDATA, SystemRoot, WINDIR, SystemDrive,
    DOTBRIDGE_WEI_OWNER_SID: ownerSid,
    DOTBRIDGE_WEI_PRIVATE_ROOT: root,
    DOTBRIDGE_WEI_ACL_ENTRIES: JSON.stringify([...entries]),
  }).filter(([, value]) => value));
  const worker = reusable ? reusableAclCheck(shell, args, env) : null;
  async function verify(path, { signal } = {}) {
    if (typeof path !== 'string' || relative(receivedDirectory, path) || signal?.aborted) return false;
    try {
      for (const entry of entries) {
        const info = await lstat(entry);
        if (info.isSymbolicLink() || relative(entry, await realpath(entry)) ||
            (files.has(entry) ? !info.isFile() : !info.isDirectory())) return false;
      }
      if (worker) return await worker.check(signal);
      await run(shell, args, { env, windowsHide: true, timeout: aclCheckTimeoutMs, maxBuffer: 8192, signal });
      return !signal?.aborted;
    } catch { return false; }
  }
  if (worker) verify.close = worker.close;
  return verify;
}

export async function loadWeiReceiverHost(path) {
  if (process.platform !== 'win32' || !drivePath(path)) return null;
  let cleanup;
  try {
    const configFile = resolve(path);
    const parseSource = source => source && parseWeiReceiverConfig(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(source)));
    const source = await boundedFile(configFile, maxConfigBytes);
    const value = parseSource(source);
    const large = value?.mode === 'signed-original-v2';
    if (!value) return null;
    const config = { ...value, privateRoot: resolve(value.privateRoot), receivedDirectory: resolve(value.receivedDirectory),
      publicKeyFile: resolve(value.publicKeyFile) };
    const { target, pageId, receivedDirectory: directory } = config;
    const verifyPrivateDirectory = directoryVerifier(config, configFile);
    cleanup = verifyPrivateDirectory?.close;
    if (!verifyPrivateDirectory || !await verifyPrivateDirectory(directory) ||
        !(await boundedFile(configFile, maxConfigBytes))?.equals(source)) return null;
    const bytes = await boundedFile(config.publicKeyFile, spkiBytes);
    if (bytes?.length !== spkiBytes || createHash('sha256').update(bytes).digest('hex') !== config.publicKeySha256) return null;
    const publicKey = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
    if (publicKey.asymmetricKeyType !== 'ed25519') return null;
    if (large) {
      const inbox = Object.freeze({ hostId: value.hostId, inboxId: value.inboxId });
      async function inboxActive() {
        try {
          const current = parseSource(await boundedFile(configFile, maxConfigBytes));
          return Boolean(current && [...configurationFieldsV2, 'appServerExecutable'].every(field => current[field] === value[field]));
        } catch { return false; }
      }
      const listWorkspaceThreads = value.appServerExecutable && await createWeiWorkspaceThreadLookup({
        executable: value.appServerExecutable, hostId: inbox.hostId,
        async verifyConfiguration({ signal }) {
          return await verifyPrivateDirectory(directory, { signal }) && await inboxActive();
        },
      });
      cleanup = undefined;
      return {
        directory, publicKey, verifyPrivateDirectory, inbox, inboxActive, close: verifyPrivateDirectory.close,
        ...(listWorkspaceThreads && { listWorkspaceThreads }),
        async readIntakeStatus() {
          if (!await verifyPrivateDirectory(directory) || !await inboxActive()) return null;
          return { outcome: 'ready_for_signed_original', mode: 'seoul_signed_original', ...inbox,
            maxBytes: inboundOriginalBytes, batchBytes: batchedChunkBytes, resumable: true };
        },
      };
    }
    return {
      target, pageId, directory, publicKey, verifyPrivateDirectory,
      async readIntakeStatus() {
        if (!await verifyPrivateDirectory(directory)) return null;
        return { outcome: 'ready_for_signed_original', mode: 'seoul_signed_original', ...target,
          batchBytes: batchedChunkBytes, resumable: true };
      },
    };
  } catch { return null; }
  finally { cleanup?.(); }
}

async function main(args) {
  if (args.length !== 2 || args[0] !== '--config') return serveWindowsTicketMcp();
  const hostProvider = await loadWeiReceiverHost(args[1]);
  try { await serveWindowsTicketMcp({ enabled: Boolean(hostProvider), hostProvider }); }
  finally { hostProvider?.close?.(); }
}

if (import.meta.main) await main(process.argv.slice(2)).catch(() => {
  process.stderr.write('WEI signed-original receiver unavailable.\n');
  process.exitCode = 1;
});
