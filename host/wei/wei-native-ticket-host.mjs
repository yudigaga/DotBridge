import { execFile } from 'node:child_process';
import { createHash, createPublicKey } from 'node:crypto';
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
  const args = ['-NoProfile', '-NoLogo', '-NonInteractive', '-EncodedCommand',
    Buffer.from(aclScript, 'utf16le').toString('base64')];
  const env = Object.fromEntries(Object.entries({
    LOCALAPPDATA, SystemRoot, WINDIR, SystemDrive,
    DOTBRIDGE_WEI_OWNER_SID: ownerSid,
    DOTBRIDGE_WEI_PRIVATE_ROOT: root,
    DOTBRIDGE_WEI_ACL_ENTRIES: JSON.stringify([...entries]),
  }).filter(([, value]) => value));
  return async (path, { signal } = {}) => {
    if (typeof path !== 'string' || relative(receivedDirectory, path) || signal?.aborted) return false;
    try {
      for (const entry of entries) {
        const info = await lstat(entry);
        if (info.isSymbolicLink() || relative(entry, await realpath(entry)) ||
            (files.has(entry) ? !info.isFile() : !info.isDirectory())) return false;
      }
      await run(shell, args, { env, windowsHide: true, timeout: 5000, maxBuffer: 8192, signal });
      return !signal?.aborted;
    } catch { return false; }
  };
}

export async function loadWeiReceiverHost(path) {
  if (process.platform !== 'win32' || !drivePath(path)) return null;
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
      return {
        directory, publicKey, verifyPrivateDirectory, inbox, inboxActive,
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
}

async function main(args) {
  if (args.length !== 2 || args[0] !== '--config') return serveWindowsTicketMcp();
  const hostProvider = await loadWeiReceiverHost(args[1]);
  return serveWindowsTicketMcp({ enabled: Boolean(hostProvider), hostProvider });
}

if (import.meta.main) await main(process.argv.slice(2)).catch(() => {
  process.stderr.write('WEI signed-original receiver unavailable.\n');
  process.exitCode = 1;
});
