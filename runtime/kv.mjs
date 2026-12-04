import { DatabaseSync } from 'node:sqlite';

const maxKeyBytes = 512;
const maxPageSize = 1_000;
const maxRateBuckets = 1_024;

function open(path, schema) {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA secure_delete = ON;');
    db.exec(schema);
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

function checkKey(key, allowEmpty = false) {
  if (typeof key !== 'string' || (!allowEmpty && !key) || !key.isWellFormed() ||
      key.includes('\0') || Buffer.byteLength(key) > maxKeyBytes) throw new TypeError('Invalid storage key');
}

function checkPositiveInteger(value, name) {
  if (!Number.isSafeInteger(value) || value < 1) throw new TypeError(`Invalid ${name}`);
}

const epochSeconds = () => Math.floor(Date.now() / 1000);

function decodeCursor(cursor, prefix) {
  if (cursor === undefined || cursor === '') return '';
  if (typeof cursor !== 'string' || !/^[A-Za-z0-9_-]{1,8192}$/.test(cursor)) throw new TypeError('Invalid KV cursor');
  try {
    const fields = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
    if (!Array.isArray(fields) || fields.length !== 2 || fields[0] !== prefix) throw new TypeError();
    const name = fields[1];
    checkKey(name);
    if (!name.startsWith(prefix)) throw new TypeError();
    return name;
  } catch {
    throw new TypeError('Invalid KV cursor');
  }
}

export function createOAuthKV(path) {
  const db = open(path, `
    CREATE TABLE IF NOT EXISTS oauth_kv (
      name TEXT PRIMARY KEY NOT NULL,
      value TEXT NOT NULL,
      expiration INTEGER,
      metadata TEXT
    ) STRICT;
    CREATE INDEX IF NOT EXISTS oauth_kv_expiration ON oauth_kv(expiration) WHERE expiration IS NOT NULL;
  `);
  const read = db.prepare('SELECT value FROM oauth_kv WHERE name = ? AND (expiration IS NULL OR expiration > ?)');
  const write = db.prepare(`
    INSERT INTO oauth_kv(name, value, expiration, metadata) VALUES (?, ?, ?, ?)
    ON CONFLICT(name) DO UPDATE SET value = excluded.value,
      expiration = excluded.expiration, metadata = excluded.metadata
  `);
  const remove = db.prepare('DELETE FROM oauth_kv WHERE name = ?');
  const prune = db.prepare('DELETE FROM oauth_kv WHERE name IN (SELECT name FROM oauth_kv WHERE expiration <= ? LIMIT 1000)');
  const scan = db.prepare(`
    SELECT name, expiration, metadata FROM oauth_kv
    WHERE name > ? AND name >= ? AND substr(name, 1, length(?)) = ?
      AND (expiration IS NULL OR expiration > ?)
    ORDER BY name LIMIT ?
  `);

  return {
    async get(key, options) {
      checkKey(key);
      const type = typeof options === 'string' ? options : options?.type ?? 'text';
      if (type !== 'text' && type !== 'json') throw new TypeError('Unsupported KV value type');
      const row = read.get(key, epochSeconds());
      if (!row) return null;
      return type === 'json' ? JSON.parse(row.value) : row.value;
    },

    async put(key, value, { expiration, expirationTtl, metadata } = {}) {
      checkKey(key);
      if (typeof value !== 'string') throw new TypeError('OAuth KV expects text');
      const now = epochSeconds();
      if (expirationTtl !== undefined) {
        checkPositiveInteger(expirationTtl, 'expirationTtl');
        expiration = now + expirationTtl;
      }
      if (expiration !== undefined) checkPositiveInteger(expiration, 'expiration');
      const encoded = metadata === undefined ? null : JSON.stringify(metadata);
      prune.run(now);
      write.run(key, value, expiration ?? null, encoded);
    },

    async delete(key) {
      checkKey(key);
      remove.run(key);
    },

    async list({ prefix = '', limit = maxPageSize, cursor } = {}) {
      checkKey(prefix, true);
      checkPositiveInteger(limit, 'KV page size');
      if (limit > maxPageSize) throw new TypeError('Invalid KV page size');
      const after = decodeCursor(cursor, prefix);
      const page = scan.all(after, prefix, prefix, prefix, epochSeconds(), limit + 1);
      const keys = page.slice(0, limit).map(({ name, expiration, metadata }) => ({
        name,
        ...(expiration === null ? {} : { expiration }),
        ...(metadata === null ? {} : { metadata: JSON.parse(metadata) }),
      }));
      return page.length <= limit ? { keys, list_complete: true } : {
        keys,
        list_complete: false,
        cursor: Buffer.from(JSON.stringify([prefix, keys.at(-1).name])).toString('base64url'),
      };
    },

    close() { db.close(); },
  };
}

export function createRateLimit(path, { limit, periodMs }) {
  checkPositiveInteger(limit, 'request limit');
  checkPositiveInteger(periodMs, 'rate period');
  const db = open(path, `
    CREATE TABLE IF NOT EXISTS oauth_rate (
      name TEXT PRIMARY KEY NOT NULL,
      ends_at INTEGER NOT NULL,
      attempts INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS oauth_rate_expiry ON oauth_rate(ends_at);
  `);
  const prune = db.prepare('DELETE FROM oauth_rate WHERE ends_at <= ?');
  const consume = db.prepare(`
    INSERT INTO oauth_rate(name, ends_at, attempts)
    SELECT ?, ?, 1 FROM (SELECT 1)
    WHERE EXISTS (SELECT 1 FROM oauth_rate WHERE name = ?) OR (SELECT COUNT(*) FROM oauth_rate) < ?
    ON CONFLICT(name) DO UPDATE SET attempts = oauth_rate.attempts + 1
      WHERE oauth_rate.attempts < ?
    RETURNING attempts
  `);
  return {
    async limit({ key }) {
      checkKey(key);
      db.exec('BEGIN IMMEDIATE');
      try {
        const now = Date.now();
        prune.run(now);
        const success = Boolean(consume.get(key, now + periodMs, key, maxRateBuckets, limit));
        db.exec('COMMIT');
        return { success };
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
    close() { db.close(); },
  };
}
