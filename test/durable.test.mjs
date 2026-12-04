import assert from 'node:assert/strict';
import { mkdtemp, readdir, rmdir, unlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { createDurableNamespace, DurableObject } from '../runtime/durable.mjs';

class Fixture extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS ledger (id INTEGER PRIMARY KEY, value TEXT);
      CREATE TABLE IF NOT EXISTS claimed (id INTEGER REFERENCES ledger(id) ON DELETE CASCADE);
    `);
  }

  write(value) {
    return this.ctx.storage.sql.exec('INSERT INTO ledger (value) VALUES (?) RETURNING id', value).one().id;
  }

  brokenWrite(value) {
    return this.ctx.storage.transactionSync(() => {
      this.write(value);
      throw new Error('fixture abort');
    });
  }

  async pauseAndWrite(value) {
    await delay(20);
    return this.write(value);
  }

  list() {
    return this.ctx.storage.sql.exec('SELECT value FROM ledger ORDER BY id').toArray().map(({ value }) => value);
  }

  setAlarm(timestamp) {
    return this.ctx.storage.setAlarm(timestamp);
  }

  async alarm() {
    assert.equal(await this.ctx.storage.getAlarm(), null);
    this.write('recovered alarm');
    this.env.fired?.();
  }
}

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), 'dotbridge-durable-'));
  const active = [];
  t.after(async () => {
    for (const namespace of active) await namespace.close();
    for (const file of await readdir(directory)) await unlink(join(directory, file));
    await rmdir(directory);
  });
  return (env = {}) => {
    const namespace = createDurableNamespace({ Store: Fixture, env, directory, namespace: 'test' });
    active.push(namespace);
    return namespace;
  };
}

test('SQLite rollback, object identity, and async RPC ordering survive reopening', async (t) => {
  const open = await fixture(t);
  const original = open();
  const key = '../fixture';
  const object = original.getByName(key);
  await assert.rejects(object.brokenWrite('rolled back'), /fixture abort/);
  assert.deepEqual(await Promise.all([object.pauseAndWrite('first'), object.write('second')]), [1, 2]);
  assert.deepEqual(await original.getByName('separate').list(), []);
  await original.close();
  const reopened = open();
  assert.deepEqual(await reopened.getByName(key).list(), ['first', 'second']);
});

test('a due alarm runs on reopening without a lookup and is consumed durably', async (t) => {
  const open = await fixture(t);
  const original = open();
  await original.getByName('cold').setAlarm(Date.now() + 20);
  await original.close();
  let fired = 0;
  const reopened = open({ fired: () => { fired++; } });
  await delay(80);
  assert.equal(fired, 1);
  assert.deepEqual(await reopened.getByName('cold').list(), ['recovered alarm']);
  await reopened.close();
  const third = open({ fired: () => { fired++; } });
  await delay(40);
  assert.equal(fired, 1);
  assert.deepEqual(await third.getByName('cold').list(), ['recovered alarm']);
});
