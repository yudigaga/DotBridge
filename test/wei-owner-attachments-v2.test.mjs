import assert from 'node:assert/strict';
import { ChildProcess, execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, mkdtemp, readdir, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { batchedChunkBytes } from '../host/attachment-handoff-format.mjs';
import { createWeiFileCheckpoint } from '../host/wei/wei-file-checkpoint.mjs';
import { loadWeiReceiverHost, parseWeiReceiverConfig } from '../host/wei/wei-native-ticket-host.mjs';
import { inboundOriginalBytes } from '../offline/ilink/attachment-limits.mjs';
import { signInboundHandoffTicket, signInboundHandoffTicketV2, verifyInboundHandoffTicket,
  verifyInboundHandoffTicketV2 } from '../runtime/inbound-handoff-ticket.mjs';

const checkpointModule = new URL('../host/wei/wei-file-checkpoint.mjs', import.meta.url).href;
const receiverEntry = fileURLToPath(new URL('../host/wei/wei-native-ticket-host.mjs', import.meta.url));
const plaintextSha = bytes => createHash('sha256').update(bytes).digest('hex');
const inbox = { hostId: 'receiver', inboxId: 'private-originals' };
const otherInbox = { ...inbox, inboxId: 'another-inbox' };

async function fixtureDirectory(t, base = tmpdir()) {
  const parent = await realpath(base);
  const directory = await mkdtemp(join(parent, 'dotbridge-wei-v2-'));
  t.after(async () => {
    assert.equal(dirname(await realpath(directory)), parent);
    await rm(directory, { recursive: true });
  });
  return directory;
}

function scopeFor(name, byteCount, sha256) {
  return { name, byteCount, sha256, jobId: randomUUID(), commandEventId: randomUUID(),
    eventId: randomUUID(), attachmentId: randomUUID() };
}

function encodedBatch(ticket, offset, bytes) {
  return { ticket, offset, data: bytes.toString('base64') };
}

test('a 100 MiB original resumes a new Windows receiver process with short signed tickets', { timeout: 30_000 }, async t => {
  const directory = await fixtureDirectory(t);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  let time = Date.now();
  const originalHash = createHash('sha256');
  const count = inboundOriginalBytes / batchedChunkBytes;
  for (let position = 0; position < count; position++) originalHash.update(Buffer.alloc(batchedChunkBytes, position));
  const original = scopeFor('large.zip', inboundOriginalBytes, originalHash.digest('hex'));
  const issue = overrides => signInboundHandoffTicketV2(privateKey,
    { ...inbox, ...original, issuedAt: time, expiresAt: time + 90_000, ...overrides });
  assert.throws(() => issue({ byteCount: inboundOriginalBytes + 1 }));
  assert.throws(() => issue({ expiresAt: time + 90_001 }));
  assert.throws(() => issue({ inboxId: 'name\n' }));
  assert.throws(() => issue({ commandEventId: original.eventId }));
  assert.throws(() => issue({ path: 'C:\\unexpected' }));
  const oldTicket = issue();
  assert.deepEqual(verifyInboundHandoffTicketV2(publicKey, oldTicket, time),
    { ...inbox, ...original, issuedAt: time, expiresAt: time + 90_000 });
  assert.equal(verifyInboundHandoffTicket(publicKey, oldTicket, time), null);
  const child = execFileSync(process.execPath, ['--input-type=module', '-e', `
    import { createPublicKey } from 'node:crypto';
    import { readFileSync } from 'node:fs';
    import { createWeiFileCheckpoint } from ${JSON.stringify(checkpointModule)};
    const { directory, publicKey, now, inbox, ticket, batchBytes } = JSON.parse(readFileSync(0, 'utf8'));
    const action = createWeiFileCheckpoint({ directory, publicKey: createPublicKey(publicKey), inbox, now: () => now,
      verifyPrivateDirectory: path => path === directory });
    const status = await action.batch({ ticket, offset: 0, data: Buffer.alloc(batchBytes).toString('base64') });
    process.stdout.write(JSON.stringify(status));
  `], { encoding: 'utf8', input: JSON.stringify({ directory, publicKey: publicKey.export({ format: 'pem', type: 'spki' }),
    now: time, inbox, ticket: oldTicket, batchBytes: batchedChunkBytes }) });
  assert.deepEqual(JSON.parse(child), { outcome: 'accepted', nextOffset: batchedChunkBytes });
  const action = createWeiFileCheckpoint({ directory, publicKey, inbox, now: () => time,
    verifyPrivateDirectory: path => path === directory });
  time += 90_001;
  assert.equal(await action.progress({ ticket: oldTicket }), null);
  let renewed = issue();
  assert.deepEqual(await action.progress({ ticket: renewed }), { outcome: 'ready', nextOffset: batchedChunkBytes });
  assert.equal(await action.batch(encodedBatch(renewed, 0, Buffer.alloc(batchedChunkBytes, 0xff))), null);
  assert.equal(await action.batch(encodedBatch(renewed, 2 * batchedChunkBytes, Buffer.alloc(batchedChunkBytes, 2))), null);
  let saved;
  for (let position = 1; position < count; position++) {
    const offset = position * batchedChunkBytes;
    const reply = await action.batch(encodedBatch(renewed, offset, Buffer.alloc(batchedChunkBytes, position)));
    if (position < count - 1) assert.deepEqual(reply, { outcome: 'accepted', nextOffset: offset + batchedChunkBytes });
    else saved = reply;
    if (position === 49) {
      time += 90_001;
      renewed = issue();
      assert.deepEqual(await action.progress({ ticket: renewed }), { outcome: 'ready', nextOffset: offset + batchedChunkBytes });
    }
  }
  assert.deepEqual(saved, { outcome: 'saved', path: saved?.path, name: original.name,
    byteCount: inboundOriginalBytes, sha256: original.sha256 });
  const observed = createHash('sha256');
  for await (const part of createReadStream(saved.path)) observed.update(part);
  assert.equal((await stat(saved.path)).size, inboundOriginalBytes);
  assert.equal(observed.digest('hex'), original.sha256);
  assert((await stat(join(directory, 'original-checkpoints-v2.sqlite'))).size < batchedChunkBytes);
  assert.equal((await readdir(directory)).some(name => name.startsWith('.original-v2-')), false);
  assert.deepEqual(await action.receipt({ ticket: renewed }), saved);
});

test('private inboxes isolate originals and recheck inbox authority before publishing', async t => {
  const directory = await fixtureDirectory(t);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const bytes = Buffer.from('exact original');
  const original = scopeFor('original.log', bytes.length, plaintextSha(bytes));
  const time = Date.now();
  const fixedClaim = { ...original, issuedAt: time, expiresAt: time + 90_000 };
  const issue = (forInbox, overrides) => signInboundHandoffTicketV2(privateKey, { ...forInbox, ...fixedClaim, ...overrides });
  let checks = 0;
  let revokeBeforePublishing = false;
  let live = true;
  const action = createWeiFileCheckpoint({ directory, publicKey, inbox, now: () => time,
    verifyPrivateDirectory: () => true, inboxActive() {
      if (revokeBeforePublishing && ++checks === 2) live = false;
      return live;
    } });
  assert.equal(await action.batch(encodedBatch(issue({ ...inbox, hostId: 'different-host' }), 0, bytes)), null);
  assert.equal(await action.batch(encodedBatch(issue(otherInbox), 0, bytes)), null);
  const { commandEventId, jobId, ...legacyOriginal } = fixedClaim;
  const v1 = signInboundHandoffTicket(privateKey, { hostId: inbox.hostId, projectId: 'project-a', threadId: 'thread-a',
    pageId: 'page_' + '1'.repeat(32), ...legacyOriginal });
  assert.equal(await action.progress({ ticket: v1 }), null);
  assert.deepEqual(await readdir(directory), []);

  revokeBeforePublishing = true;
  const first = issue(inbox);
  assert.equal(await action.batch(encodedBatch(first, 0, bytes)), null);
  assert.equal(await action.progress({ ticket: first }), null);
  assert.equal((await readdir(directory)).some(name => name.startsWith('inbox-')), false);
  revokeBeforePublishing = false;
  live = true;
  const recovered = await action.batch(encodedBatch(first, 0, bytes));
  assert.equal(recovered?.outcome, 'saved');
  assert.equal(await action.progress({ ticket: issue(inbox, { commandEventId: randomUUID(),
    eventId: randomUUID(), attachmentId: randomUUID() }) }), null);
  assert.equal(await action.batch(encodedBatch(issue(inbox, { sha256: 'a'.repeat(64) }), 0, bytes)), null);
  const secondary = createWeiFileCheckpoint({ directory, publicKey, inbox: otherInbox, now: () => time,
    verifyPrivateDirectory: () => true });
  assert.equal(await secondary.receipt({ ticket: first }), null);
  const second = await secondary.batch(encodedBatch(issue(otherInbox), 0, bytes));
  assert.equal(second?.outcome, 'saved');
  assert.notEqual(dirname(dirname(recovered.path)), dirname(dirname(second.path)));
  const damaged = issue(otherInbox, { jobId: randomUUID(), sha256: 'a'.repeat(64) });
  assert.equal(await secondary.batch(encodedBatch(damaged, 0, bytes)), null);
  assert.equal(await secondary.receipt({ ticket: damaged }), null);
  assert.deepEqual(await readdir(dirname(dirname(second.path))), [basename(dirname(second.path))]);
  live = false;
  assert.equal(await action.receipt({ ticket: first }), null);
});

test('the V2 Windows loader advertises its private inbox and observes configuration changes without restart',
  { skip: process.platform !== 'win32' }, async t => {
    const privateRoot = await fixtureDirectory(t, process.env.LOCALAPPDATA);
    const receivedDirectory = join(privateRoot, 'received');
    const publicKeyFile = join(privateRoot, 'issuer.der');
    const configPath = join(privateRoot, 'receiver.json');
    const script = String.raw`
      $ErrorActionPreference = 'Stop'
      $path = $env:DOTBRIDGE_TEST_WEI_PATH
      $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
      $acl = [IO.Directory]::GetAccessControl($path)
      $acl.SetOwner($sid)
      $acl.SetAccessRuleProtection($true, $false)
      $acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl',
        'ContainerInherit, ObjectInherit', 'None', 'Allow'))
      [IO.Directory]::SetAccessControl($path, $acl)
      $sid.Value
    `;
    const psh = join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const ownerSid = execFileSync(psh, ['-NoProfile', '-NonInteractive', '-EncodedCommand',
      Buffer.from(script, 'utf16le').toString('base64')], { encoding: 'utf8',
      env: { ...process.env, DOTBRIDGE_TEST_WEI_PATH: privateRoot }, windowsHide: true }).trim();
    const { publicKey } = generateKeyPairSync('ed25519');
    const key = publicKey.export({ format: 'der', type: 'spki' });
    await mkdir(receivedDirectory);
    await writeFile(publicKeyFile, key);
    const config = { privateRoot, receivedDirectory, publicKeyFile, publicKeySha256: plaintextSha(key), ownerSid,
      mode: 'signed-original-v2', ...inbox };
    assert.equal(parseWeiReceiverConfig({ ...config, inboxId: '  ' }), null);
    assert.equal(parseWeiReceiverConfig({ ...config, path: 'unexpected' }), null);
    await writeFile(configPath, JSON.stringify(config));
    const spawn = ChildProcess.prototype.spawn;
    const helpers = [];
    t.mock.method(ChildProcess.prototype, 'spawn', function (options) {
      if (options.file === psh) helpers.push(this);
      return spawn.call(this, options);
    });
    const host = await loadWeiReceiverHost(configPath);
    t.after(() => host?.close());
    assert.deepEqual(host?.inbox, inbox);
    assert.deepEqual(await host.readIntakeStatus(), { outcome: 'ready_for_signed_original', mode: 'seoul_signed_original',
      ...inbox, maxBytes: inboundOriginalBytes, batchBytes: batchedChunkBytes, resumable: true });
    const checks = await Promise.all(Array.from({ length: 4 }, () => host.verifyPrivateDirectory(receivedDirectory)));
    assert.deepEqual(checks, [true, true, true, true]);
    assert.equal(helpers.length, 1);
    const acl = join(process.env.SystemRoot, 'System32', 'icacls.exe');
    const testGroup = '*S-1-5-32-545';
    execFileSync(acl, [receivedDirectory, '/grant', testGroup + ':(RA)'], { windowsHide: true });
    assert.equal(await host.readIntakeStatus(), null);
    execFileSync(acl, [receivedDirectory, '/remove:g', testGroup], { windowsHide: true });
    assert.equal(await host.verifyPrivateDirectory(receivedDirectory), true);
    assert.equal(helpers.length, 2);
    const requests = [
      { id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '2' } } },
      { method: 'notifications/initialized' },
      { id: 2, method: 'tools/list' },
    ];
    const responses = execFileSync(process.execPath, [receiverEntry, '--config', configPath], { encoding: 'utf8',
      input: requests.map(frame => JSON.stringify({ jsonrpc: '2.0', ...frame }) + '\n').join('') });
    const tools = JSON.parse(responses.trim().split('\n').at(-1)).result.tools;
    assert.deepEqual(tools.map(tool => tool.name), ['get_wechat_original_intake_status', 'collect_private_original_batch',
      'get_wechat_original_handoff_receipt', 'get_wechat_original_handoff_progress']);
    assert.equal(tools[1].inputSchema.properties.offset.maximum, inboundOriginalBytes - 1);
    await writeFile(configPath, JSON.stringify({ ...config, inboxId: otherInbox.inboxId }));
    assert.equal(await host.inboxActive(), false);
    assert.equal(await host.readIntakeStatus(), null);
    host.close();
    assert.equal(await host.verifyPrivateDirectory(receivedDirectory), false);
    assert.equal(helpers.length, 2);
  });
