import { createHash } from 'node:crypto';
import { closeSync, lstatSync, openSync, readdirSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const maxTimerDelay = 2 ** 31 - 1;
const alarmRetryDelay = 1000;

export class DurableObject {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }
}

function storageCursor(rows) {
  return {
    toArray: () => rows.slice(),
    one() {
      if (rows.length !== 1) throw new Error('Expected one row from SQLite');
      return rows[0];
    },
  };
}

function sqlStorage(db) {
  return {
    exec(query, ...bindings) {
      const statement = db.prepare(query);
      if (query.slice(statement.sourceSQL.length).trim()) {
        if (bindings.length) throw new Error('Cannot bind values to a SQLite script');
        db.exec(query);
        return storageCursor([]);
      }
      if (statement.columns().length) return storageCursor(statement.all(...bindings));
      statement.run(...bindings);
      return storageCursor([]);
    },
  };
}

function transactionSync(db, callback) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = callback();
    if (result && typeof result.then === 'function') throw new TypeError('Expected synchronous SQLite transaction');
    db.exec('COMMIT');
    return result;
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    throw error;
  }
}

function openDatabase(filename) {
  try {
    closeSync(openSync(filename, 'wx', 0o600));
  } catch (error) {
    if (error.code !== 'EEXIST' || !lstatSync(filename).isFile()) throw error;
  }
  return new DatabaseSync(filename, { enableForeignKeyConstraints: true });
}

function openObject({ Store, env, filename }) {
  const db = openDatabase(filename);
  let tail = Promise.resolve();
  let timer;
  let closing;
  let alarmQueued = false;
  let alarmRunning = false;
  let alarmReplaced = false;
  let retryNotBefore = 0;
  let readAlarm;
  let writeAlarm;
  let consumeAlarm;
  let instance;

  try {
    db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA synchronous = FULL;
      PRAGMA secure_delete = ON;
      CREATE TABLE IF NOT EXISTS dotbridge_local_alarm (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        due_at INTEGER NOT NULL
      );
    `);
    const selectAlarm = db.prepare('SELECT due_at FROM dotbridge_local_alarm WHERE singleton = 1');
    readAlarm = () => selectAlarm.get()?.due_at ?? null;
    writeAlarm = db.prepare(`INSERT INTO dotbridge_local_alarm (singleton, due_at) VALUES (1, ?)
      ON CONFLICT(singleton) DO UPDATE SET due_at = excluded.due_at`);
    consumeAlarm = db.prepare('DELETE FROM dotbridge_local_alarm WHERE singleton = 1 AND due_at = ?');
    instance = new Store({
      storage: {
        sql: sqlStorage(db),
        transactionSync: (callback) => transactionSync(db, callback),
        getAlarm: () => alarmRunning && !alarmReplaced ? null : readAlarm(),
        setAlarm(timestamp) {
          if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new TypeError('Invalid alarm timestamp');
          writeAlarm.run(timestamp);
          if (alarmRunning) alarmReplaced = true;
        },
      },
    }, env);
  } catch (error) {
    db.close();
    throw error;
  }

  function queue(task) {
    const result = tail.then(task).finally(arm);
    tail = result.then(() => {}, () => {});
    return result;
  }

  function arm() {
    clearTimeout(timer);
    if (closing || alarmQueued) return;
    const dueAt = readAlarm();
    if (dueAt === null) return;
    const interval = Math.max(0, Math.max(dueAt, retryNotBefore) - Date.now());
    timer = setTimeout(() => {
      alarmQueued = true;
      void queue(fireAlarm).then(finishAlarm, finishAlarm);
    }, Math.min(interval, maxTimerDelay));
    timer.unref();
  }

  async function fireAlarm() {
    const dueAt = readAlarm();
    if (closing || dueAt === null || dueAt > Date.now()) return;
    // Keep the old deadline on disk until the handler completes so a crash can recover it.
    alarmRunning = true;
    alarmReplaced = false;
    try {
      await instance.alarm();
      if (!alarmReplaced) consumeAlarm.run(dueAt);
      retryNotBefore = 0;
    } catch {
      retryNotBefore = Date.now() + alarmRetryDelay;
    } finally {
      alarmRunning = false;
    }
  }

  function finishAlarm() {
    alarmQueued = false;
    arm();
  }

  const methods = Object.getOwnPropertyDescriptors(Store.prototype);
  const stub = Object.freeze(Object.fromEntries(Object.entries(methods)
    .filter(([name, descriptor]) => name !== 'constructor' && name !== 'alarm' && name !== 'then' && typeof descriptor.value === 'function')
    .map(([name, descriptor]) => [name, (...args) => {
      if (closing) return Promise.reject(new Error('Durable object is closed'));
      return queue(() => descriptor.value.apply(instance, args));
    }])));
  arm();
  return {
    stub,
    close() {
      if (!closing) {
        clearTimeout(timer);
        closing = tail.then(() => db.close());
      }
      return closing;
    },
  };
}

export function createDurableNamespace({ Store, env, directory, namespace }) {
  if (typeof namespace !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(namespace) || !isAbsolute(directory)) {
    throw new TypeError('Invalid durable namespace configuration');
  }
  const objects = new Map();
  const prefix = namespace + '-';
  let closing;

  function getObject(digest) {
    if (!objects.has(digest)) {
      const filename = join(directory, prefix + digest + '.sqlite');
      objects.set(digest, openObject({ Store, env, filename }));
    }
    return objects.get(digest);
  }

  try {
    for (const entry of readdirSync(directory)) {
      if (!entry.startsWith(prefix)) continue;
      const suffix = entry.slice(prefix.length);
      if (/^[a-f0-9]{64}\.sqlite$/.test(suffix)) getObject(suffix.slice(0, 64));
    }
  } catch (error) {
    for (const object of objects.values()) void object.close();
    throw error;
  }

  return {
    getByName(name) {
      if (closing) throw new Error('Durable namespace is closed');
      if (typeof name !== 'string') throw new TypeError('Invalid durable object name');
      const digest = createHash('sha256').update(JSON.stringify(name)).digest('hex');
      return getObject(digest).stub;
    },
    close() {
      if (!closing) closing = Promise.all([...objects.values()].map((object) => object.close()));
      return closing;
    },
  };
}
