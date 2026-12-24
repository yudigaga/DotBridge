import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { batchedChunkBytes } from '../host/attachment-handoff-format.mjs';
import { loadWeiReceiverHost, parseWeiReceiverConfig } from '../host/wei/wei-native-ticket-host.mjs';
import { createWindowsSegmentedTicketAction } from '../host/wei/wei-segmented-ticket-action.mjs';
import { signInboundHandoffTicket } from '../runtime/inbound-handoff-ticket.mjs';

const hash = value => createHash('sha256').update(value).digest('hex');
const target = { hostId: 'test-workstation', projectId: 'test-project', threadId: 'test-thread' };
const pageId = 'page_' + 'f'.repeat(32);
const entrypoint = new URL('../host/wei/wei-native-ticket-host.mjs', import.meta.url);

async function privateTestDirectory(t, parent) {
  const root = await realpath(parent);
  const directory = await mkdtemp(join(root, 'dotbridge-wei-test-'));
  t.after(async () => {
    assert.equal(dirname(await realpath(directory)), root);
    await rm(directory, { recursive: true });
  });
  return directory;
}

test('the Windows launcher exposes no collection tools with missing config', () => {
  const frames = [
    { id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } } },
    { method: 'notifications/initialized' },
    { id: 2, method: 'tools/list', params: {} },
  ];
  const input = frames.map(frame => JSON.stringify({ jsonrpc: '2.0', ...frame })).join('\n') + '\n';
  const result = execFileSync(process.execPath, [fileURLToPath(entrypoint)], { input, encoding: 'utf8' });
  assert.deepEqual(result.trim().split('\n').map(line => JSON.parse(line)).at(-1).result, { tools: [] });
});

test('the receiver configuration has an explicit Windows root, issuer and complete route', () => {
  const configuration = { privateRoot: 'C:\\example', receivedDirectory: 'C:\\example\\received',
    publicKeyFile: 'C:\\example\\issuer.der', publicKeySha256: 'a'.repeat(64), ownerSid: 'S-1-5-21-11-22-33-1234',
    target, pageId };
  assert.deepEqual(parseWeiReceiverConfig(configuration), configuration);
  assert.equal(parseWeiReceiverConfig({ ...configuration, receivedDirectory: 'relative' }), null);
  assert.equal(parseWeiReceiverConfig({ ...configuration, publicKeySha256: 'unknown' }), null);
  assert.equal(parseWeiReceiverConfig({ ...configuration, ownerSid: 'example-user' }), null);
  assert.equal(parseWeiReceiverConfig({ ...configuration, target: { ...target, threadId: '' } }), null);
  assert.equal(parseWeiReceiverConfig({ ...configuration, pageId: '' }), null);
  assert.equal(parseWeiReceiverConfig({ ...configuration, extra: true }), null);
});

test('configured Windows ACL, issuer pin and readiness are enforced', { skip: process.platform !== 'win32' }, async t => {
  const privateRoot = await privateTestDirectory(t, process.env.LOCALAPPDATA);
  const receivedDirectory = join(privateRoot, 'received');
  const publicKeyFile = join(privateRoot, 'issuer.der');
  const configPath = join(privateRoot, 'receiver.json');
  const psh = join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const script = String.raw`
    $ErrorActionPreference = 'Stop'
    $path = $env:DOTBRIDGE_TEST_WEI_PATH
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = [IO.Directory]::GetAccessControl($path)
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $propagate = [Security.AccessControl.PropagationFlags]::None
    $rights = [Security.AccessControl.FileSystemRights]::FullControl
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, $rights, $inherit, $propagate, $allow))
    [IO.Directory]::SetAccessControl($path, $acl)
    $sid.Value
  `;
  const ownerSid = execFileSync(psh, ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(script, 'utf16le').toString('base64')], { encoding: 'utf8',
    env: { ...process.env, DOTBRIDGE_TEST_WEI_PATH: privateRoot }, windowsHide: true }).trim();
  const { publicKey } = generateKeyPairSync('ed25519');
  const key = publicKey.export({ format: 'der', type: 'spki' });
  await mkdir(receivedDirectory);
  await writeFile(publicKeyFile, key);
  const config = { privateRoot, receivedDirectory, publicKeyFile, publicKeySha256: hash(key), ownerSid, target, pageId };
  await writeFile(configPath, JSON.stringify(config));
  const host = await loadWeiReceiverHost(configPath);
  assert.deepEqual(await host?.readIntakeStatus(), { outcome: 'ready_for_signed_original', mode: 'seoul_signed_original',
    ...target, batchBytes: batchedChunkBytes, resumable: true });
  await writeFile(configPath, JSON.stringify({ ...config, publicKeySha256: '1'.repeat(64) }));
  assert.equal(await loadWeiReceiverHost(configPath), null);
  await writeFile(configPath, JSON.stringify({ ...config, ownerSid: 'S-1-5-18' }));
  assert.equal(await loadWeiReceiverHost(configPath), null);
});

test('a matching new signed ticket can resume an original after the old ticket expires', async t => {
  const directory = await privateTestDirectory(t, tmpdir());
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const wrongSigner = generateKeyPairSync('ed25519').privateKey;
  const original = Buffer.concat([Buffer.alloc(batchedChunkBytes, 0x61), Buffer.alloc(23, 0x62)]);
  const claims = { ...target, pageId, eventId: randomUUID(), attachmentId: randomUUID(),
    name: 'original.zip', byteCount: original.byteLength, sha256: hash(original) };
  let clock = Date.now();
  const ticket = (overrides, signer = privateKey) => signInboundHandoffTicket(signer,
    { ...claims, issuedAt: clock, expiresAt: clock + 90_000, ...overrides });
  const batch = (ticket, offset) => ({ ticket, offset,
    data: original.subarray(offset, offset + batchedChunkBytes).toString('base64') });
  const startReceiver = () => createWindowsSegmentedTicketAction({ enabled: true, target, pageId, publicKey, directory,
    verifyPrivateDirectory: path => path === directory, now: () => clock });
  const first = startReceiver();
  const oldTicket = ticket();
  assert.equal(await first.batch(batch(ticket({ threadId: 'other-thread' }), 0)), null);
  assert.equal(await first.batch(batch(ticket({ pageId: 'page_' + '0'.repeat(32) }), 0)), null);
  assert.equal(await first.batch(batch(ticket({}, wrongSigner), 0)), null);
  assert.deepEqual(await first.progress({ ticket: oldTicket }), { outcome: 'ready', nextOffset: 0 });
  assert.deepEqual(await readdir(directory), []);
  assert.deepEqual(await first.batch(batch(oldTicket, 0)), { outcome: 'accepted', nextOffset: batchedChunkBytes });
  first.close();

  clock += 90_001;
  const restarted = startReceiver();
  t.after(() => restarted.close());
  assert.equal(await restarted.batch(batch(oldTicket, batchedChunkBytes)), null);
  const renewed = ticket();
  assert.deepEqual(await restarted.progress({ ticket: renewed }), { outcome: 'ready', nextOffset: batchedChunkBytes });
  assert.equal(await restarted.batch({ ...batch(renewed, 0), data: Buffer.alloc(batchedChunkBytes).toString('base64') }), null);
  const saved = await restarted.batch(batch(renewed, batchedChunkBytes));
  assert.deepEqual(saved, { outcome: 'saved', path: saved?.path, name: claims.name,
    byteCount: claims.byteCount, sha256: claims.sha256 });
  assert.deepEqual(await readFile(saved.path), original);
  assert.deepEqual(await restarted.receipt({ ticket: renewed }), saved);
  assert.equal(await restarted.receipt({ ticket: ticket({ attachmentId: randomUUID() }) }), null);
});
