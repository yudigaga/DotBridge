import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import test from 'node:test';
import { setImmediate } from 'node:timers/promises';
import { createCdnTcpTelemetry } from '../offline/ilink/cdn-tcp-telemetry.mjs';

function socket(overrides = {}) {
  return Object.assign(new EventEmitter(), { destroyed: false, localAddress: '192.0.2.1', localPort: 41234,
    remoteAddress: '198.51.100.2', remotePort: 443, bytesWritten: 0, ...overrides });
}

function row(fields, { local = '192.0.2.1:41234', remote = '198.51.100.2:443', cookie = '4eb1c', queue = 0 } = {}) {
  return `ESTAB 0 ${queue} ${local} ${remote} uid:42 ino:123 sk:${cookie} cgroup:/fixture cubic ${fields}`;
}

function fixture(target, outputs) {
  const queries = [];
  const telemetry = createCdnTcpTelemetry(target, { platform: 'linux', async read(args) {
    queries.push(args);
    return { output: outputs.shift() };
  } });
  return { telemetry, queries };
}

function withoutTiming({ firstSampleDelayMs, lastSampleAgeMs, ...result }) {
  assert.ok(Number.isInteger(firstSampleDelayMs) && firstSampleDelayMs >= 0);
  assert.ok(Number.isInteger(lastSampleAgeMs) && lastSampleAgeMs >= 0);
  return result;
}

test('uses all four endpoint fields and reports TCP counter deltas without storing the tuple in the result', async () => {
  const decoy = row('bytes_acked:1234', { remote: '198.51.100.3:443' });
  const { telemetry, queries } = fixture(socket(), [
    decoy + '\n' + row('bytes_acked:1 busy:5ms rwnd_limited:3ms(60.0%)'),
    row('bytes_acked:4097 bytes_sent:4096 busy:15ms rwnd_limited:10ms(66.7%) notsent:512 snd_wnd:8192', { queue: 1536 }),
  ]);
  await setImmediate();
  const result = await telemetry.finish();
  assert.equal(result.status, 'complete');
  assert.equal(result.samples, 2);
  assert.equal(result.ackedBytes, 4096);
  assert.equal(result.sentBytes, undefined);
  assert.equal(result.retransmittedSegments, 0);
  assert.equal(result.retransmittedBytes, 0);
  assert.equal(result.receiveWindowLimitedMs, 7);
  assert.equal(result.lastSendQueueBytes, 1536);
  assert.equal(result.lastUnsentBytes, 512);
  assert.equal(result.lastReceiveWindowBytes, 8192);
  assert.equal(result.lastSampleAgeMs, 0);
  assert.deepEqual(queries[0].slice(-5), ['src', '192.0.2.1:41234', 'and', 'dst', '198.51.100.2:443']);
  assert.doesNotMatch(JSON.stringify(result), /41234|4eb1c|192\.0\.2|fixture/u);
});

test('matches compressed IPv6 and IPv4-mapped displays', async t => {
  await t.test('IPv6 filters have numeric addresses in brackets', async () => {
    const target = socket({ localAddress: '2001:db8:0000::1', remoteAddress: '2001:db8::2' });
    const options = { local: '[2001:db8::1]:41234', remote: '[2001:db8::2]:443' };
    const { telemetry, queries } = fixture(target, [row('bytes_acked:32', options), row('bytes_acked:42', options)]);
    await setImmediate();
    assert.equal((await telemetry.finish()).ackedBytes, 10);
    assert.deepEqual(queries[0].slice(-5), ['src', '[2001:db8::1]:41234', 'and', 'dst', '[2001:db8::2]:443']);
  });
  await t.test('mapped IPv4 uses port filters and confirms addresses in the output', async () => {
    const target = socket({ localAddress: '::ffff:192.0.2.1', remoteAddress: '::ffff:c633:6402' });
    const options = { local: '[::ffff:192.0.2.1]:41234', remote: '[::ffff:198.51.100.2]:443' };
    const { telemetry, queries } = fixture(target, [row('bytes_acked:30', options), row('bytes_acked:50')]);
    await setImmediate();
    assert.equal((await telemetry.finish()).ackedBytes, 20);
    assert.deepEqual(queries[0].slice(-7), ['sport', '=', ':41234', 'and', 'dport', '=', ':443']);
  });
});

test('distinguishes zero-to-positive retransmits and retransmitted bytes without support', async t => {
  await t.test('zero field omitted then a retransmit appears', async () => {
    const { telemetry } = fixture(socket(), [row('bytes_acked:1'), row('bytes_acked:50 retrans:1/2 bytes_retrans:64')]);
    await setImmediate();
    const result = await telemetry.finish();
    assert.equal(result.retransmittedSegments, 2);
    assert.equal(result.retransmittedBytes, 64);
  });
  await t.test('segments present but bytes unavailable', async () => {
    const { telemetry } = fixture(socket(), [row('bytes_acked:1'), row('bytes_acked:50 retrans:0/2')]);
    await setImmediate();
    const result = await telemetry.finish();
    assert.equal(result.retransmittedSegments, 2);
    assert.equal(result.retransmittedBytes, undefined);
  });
});

test('preserves partial results on close and does not combine a new socket cookie', async t => {
  await t.test('closed after baseline', async () => {
    const target = socket();
    const { telemetry, queries } = fixture(target, [row('bytes_acked:11', { queue: 21 })]);
    await setImmediate();
    target.destroyed = true;
    target.emit('close');
    assert.deepEqual(withoutTiming(await telemetry.finish()), { status: 'partial', samples: 1, lastSendQueueBytes: 21 });
    assert.equal(queries.length, 1);
  });
  await t.test('different cookie is not evidence for the original socket', async () => {
    const { telemetry } = fixture(socket(), [row('bytes_acked:11'), row('bytes_acked:91', { cookie: 'bb' })]);
    await setImmediate();
    assert.deepEqual(withoutTiming(await telemetry.finish()), { status: 'partial', samples: 1, lastSendQueueBytes: 0 });
  });
});

test('missing baseline or ss marks telemetry unavailable or partial', async t => {
  await t.test('no matching samples', async () => {
    const { telemetry } = fixture(socket(), [row('bytes_acked:1', { cookie: '0' }), undefined]);
    await setImmediate();
    assert.deepEqual(await telemetry.finish(), { status: 'unavailable', samples: 0 });
  });
  await t.test('only terminal sample matched', async () => {
    const { telemetry } = fixture(socket(), [undefined, row('bytes_acked:1')]);
    await setImmediate();
    const result = await telemetry.finish();
    assert.deepEqual(withoutTiming(result), { status: 'partial', samples: 1, lastSendQueueBytes: 0 });
  });
  await t.test('unsupported platform never starts a sample', async () => {
    assert.equal(await createCdnTcpTelemetry(socket(), { platform: 'win32', read: assert.fail }).finish(), undefined);
  });
});

test('finish waits for one pending query without starting a second', async () => {
  const pending = Promise.withResolvers();
  let calls = 0;
  const telemetry = createCdnTcpTelemetry(socket(), { platform: 'linux', read() { calls++; return pending.promise; } });
  const result = telemetry.finish();
  assert.equal(telemetry.finish(), result);
  pending.resolve({ output: row('bytes_acked:1') });
  assert.deepEqual(withoutTiming(await result), { status: 'partial', samples: 1, lastSendQueueBytes: 0 });
  assert.equal(calls, 1);
});

test('measures delayed baseline and terminal coverage using a monotonic clock', async t => {
  let now = 100;
  let calls = 0;
  t.mock.method(performance, 'now', () => now);
  const telemetry = createCdnTcpTelemetry(socket(), { platform: 'linux', async read() {
    now += ++calls === 1 ? 12 : 5;
    return { output: row(`bytes_acked:${calls}`) };
  } });
  await setImmediate();
  now = 140;
  const result = await telemetry.finish();
  assert.equal(result.status, 'complete');
  assert.equal(result.firstSampleDelayMs, 12);
  assert.equal(result.lastSampleAgeMs, 0);
  assert.equal(result.sampleWindowMs, 33);
});

test('preserves earlier measurement when socket writes advance during the terminal query', async t => {
  let now = 100;
  let calls = 0;
  const target = socket({ bytesWritten: 50 });
  t.mock.method(performance, 'now', () => now);
  const telemetry = createCdnTcpTelemetry(target, { platform: 'linux', async read() {
    if (++calls === 1) {
      now += 10;
      return { output: row('bytes_acked:13', { queue: 2 }) };
    }
    now += 5;
    target.bytesWritten++;
    return { output: row('bytes_acked:14', { queue: 3 }) };
  } });
  await setImmediate();
  target.bytesWritten += 10;
  now = 140;
  assert.deepEqual(await telemetry.finish(), { status: 'partial', samples: 1, firstSampleDelayMs: 10,
    lastSampleAgeMs: 30, lastSendQueueBytes: 2 });
  assert.equal(calls, 2);
});
