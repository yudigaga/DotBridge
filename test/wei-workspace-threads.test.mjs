import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { parseWeiReceiverConfig } from '../host/wei/wei-native-ticket-host.mjs';
import { serveWindowsTicketMcp } from '../host/wei/wei-ticket-mcp.mjs';
import { createWeiWorkspaceThreadLookup, parseWorkspaceThreadRequest } from '../host/wei/wei-workspace-threads.mjs';

test('workspace thread inputs require bounded absolute Windows roots and an opaque cursor', () => {
  const normalized = parseWorkspaceThreadRequest({ workspaceRoots: ['C:/Workspace/', 'c:\\workspace'], cursor: 'next-page' });
  assert.deepEqual([...normalized.roots], [['c:\\workspace', 'c:\\workspace']]);
  assert.equal(normalized.cursor, 'next-page');
  for (const value of ['workspace', 'C:workspace', '\\\\server\\share', 'https://example.test/root',
    'C:/workspace/../other', 'C:/other.', 'C:/file:stream']) {
    assert.equal(parseWorkspaceThreadRequest({ workspaceRoots: [value] }), null, value);
  }
  assert.equal(parseWorkspaceThreadRequest({ workspaceRoots: [] }), null);
  assert.equal(parseWorkspaceThreadRequest({ workspaceRoots: Array(33).fill('C:/Workspace') }), null);
  assert.equal(parseWorkspaceThreadRequest({ workspaceRoots: ['C:/Workspace'], cursor: null }), null);
  assert.equal(parseWorkspaceThreadRequest({ workspaceRoots: ['C:/Workspace'], limit: 1 }), null);
  const configuration = { privateRoot: 'C:/test/private', receivedDirectory: 'C:/test/private/received',
    publicKeyFile: 'C:/test/private/issuer.der', publicKeySha256: 'a'.repeat(64), ownerSid: 'S-1-5-21-1001',
    mode: 'signed-original-v2', hostId: 'local', inboxId: 'private-test', appServerExecutable: 'C:/Program Files/Codex/codex.exe' };
  assert.deepEqual(parseWeiReceiverConfig(configuration), configuration);
  assert.equal(parseWeiReceiverConfig({ ...configuration, appServerExecutable: 'C:/test/node.exe' }), null);
  assert.equal(parseWeiReceiverConfig({ ...configuration, appServerExecutable: 'C:/test/codex.exe/' }), null);
});

test('the workspace tool reads one bounded app-server page and relays only matching private metadata',
  { skip: process.platform !== 'win32' }, async t => {
    const parent = await realpath(tmpdir());
    const directory = await mkdtemp(join(parent, 'dotbridge-wei-thread-test-'));
    t.after(async () => {
      assert.equal(dirname(await realpath(directory)), parent);
      await rm(directory, { recursive: true });
    });
    const executable = join(directory, 'codex.exe');
    await writeFile(executable, 'workspace protocol fixture');
    const appServerFixture = `
      import assert from 'node:assert/strict';
      import { createInterface } from 'node:readline';
      for await (const line of createInterface({ input: process.stdin })) {
        const request = JSON.parse(line);
        if (request.method === 'initialize') {
          assert.equal(request.params.capabilities.experimentalApi, true);
          console.log(JSON.stringify({id: request.id, result: {}}));
        } else if (request.method === 'thread/list') {
          assert.deepEqual(request.params, { cwd: ['C:\\\\Workspace'], modelProviders: [],
            sourceKinds: ['cli', 'vscode', 'appServer'], currentAccountOnly: true, archived: false,
            useStateDbOnly: true, limit: 50, cursor: 'next-page' });
          console.log(JSON.stringify({id: request.id, result: {nextCursor: null, data: [
            {id: 'included', name: 'Review', cwd: 'C:\\\\Workspace', projectId: null, preview: 'discard', turns: ['discard']},
            {id: 'unnamed', cwd: 'c:/workspace/', projectId: 'project-2'},
            {id: 'outside', name: 'Wrong folder', cwd: 'C:\\\\Workspace\\\\child'},
            {id: 'ephemeral', cwd: 'C:/Workspace', ephemeral: true},
            {id: 'child', cwd: 'C:/Workspace', parentThreadId: 'included'},
            {id: 'bad-project', cwd: 'C:/Workspace', projectId: 2},
          ]}}));
        } else assert.equal(request.method, 'initialized');
      }
    `;
    let launched = 0;
    let closed = false;
    const spawnProcess = (path, args, options) => {
      launched++;
      assert.equal(path, executable);
      assert.equal(options.cwd, directory);
      assert.equal(options.windowsHide, true);
      assert.deepEqual(args, ['app-server', '--listen', 'stdio://']);
      const child = spawn(process.execPath, ['--input-type=module', '-e', appServerFixture], options);
      child.on('close', () => { closed = true; });
      return child;
    };
    const lookup = await createWeiWorkspaceThreadLookup({ executable, hostId: 'local', verifyConfiguration: () => true, spawnProcess });
    assert.equal(typeof lookup, 'function');
    assert.equal(await lookup({ workspaceRoots: ['//other'] }), null);
    assert.equal(launched, 0);

    const { publicKey } = generateKeyPairSync('ed25519');
    const input = new PassThrough();
    const output = new PassThrough();
    const frames = new Map();
    let pending = '';
    const sender = (method, params, id) => input.write(JSON.stringify({ jsonrpc: '2.0', method, params, id }) + '\n');
    const mcp = serveWindowsTicketMcp({ enabled: true, input, output, hostProvider: {
      inbox: { hostId: 'local', inboxId: 'test-inbox' }, directory, publicKey,
      verifyPrivateDirectory: () => true, listWorkspaceThreads: lookup,
    } });
    t.after(async () => { input.end(); await mcp; });
    output.on('data', chunk => {
      pending += chunk;
      const lines = pending.split('\n');
      pending = lines.pop();
      for (const line of lines) {
        const frame = JSON.parse(line);
        frames.get(frame.id)?.(frame);
      }
    });
    const answer = id => new Promise(resolve => frames.set(id, resolve));
    const list = answer(2);
    sender('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } }, 1);
    sender('notifications/initialized');
    sender('tools/list', {}, 2);
    const tool = (await list).result.tools.find(item => item.name === 'list_wechat_workspace_threads');
    assert.equal(tool.annotations.readOnlyHint, true);
    const pattern = new RegExp(tool.inputSchema.properties.workspaceRoots.items.pattern, 'u');
    assert.equal(pattern.test('C:\\Workspace'), true);
    assert.equal(pattern.test('C:/Workspace'), true);
    const response = answer(3);
    sender('tools/call', { name: tool.name, arguments: { workspaceRoots: ['C:/Workspace/'], cursor: 'next-page' } }, 3);
    assert.deepEqual((await response).result.structuredContent, { hostId: 'local', nextCursor: null, threads: [
      { id: 'included', title: 'Review', cwd: 'C:\\Workspace', projectId: null },
      { id: 'unnamed', title: null, cwd: 'c:\\workspace', projectId: 'project-2' },
    ] });
    assert.equal(launched, 1);
    assert.equal(closed, true);
  });
