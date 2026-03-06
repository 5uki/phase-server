const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS config (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS users (
    id         TEXT PRIMARY KEY,
    email      TEXT NOT NULL UNIQUE,
    auth_hash  TEXT NOT NULL,
    salt       TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS devices (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL,
    device_name  TEXT NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
  )`,
  `CREATE TABLE IF NOT EXISTS vault (
    user_id        TEXT PRIMARY KEY,
    encrypted_data TEXT NOT NULL,
    version        INTEGER NOT NULL DEFAULT 1,
    updated_at     INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
  )`,
  `CREATE TABLE IF NOT EXISTS sessions (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL,
    device_id    TEXT NOT NULL,
    ip_address   TEXT,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (device_id) REFERENCES devices(id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)`,
  `CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices(user_id)`,
  `CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)`,
  `CREATE INDEX IF NOT EXISTS idx_sessions_device_id ON sessions(device_id)`,
  `CREATE TABLE IF NOT EXISTS rate_limits (
    key          TEXT NOT NULL,
    count        INTEGER NOT NULL DEFAULT 1,
    window_start INTEGER NOT NULL,
    PRIMARY KEY (key, window_start)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`,
];

let schemaReady = false;
let cachedJwtSecret: string | null = null;
let cachedInstanceSalt: string | null = null;
let cachedInstanceToken: string | null = null;

export interface InitResult {
  jwtSecret: string;
  instanceSalt: string;
  instanceToken: string;
}

export async function ensureInitialized(db: D1Database, envSecret?: string, envInstanceToken?: string): Promise<InitResult> {
  if (!schemaReady) {
    for (const sql of SCHEMA_STATEMENTS) {
      await db.prepare(sql).run();
    }
    schemaReady = true;
  }

  if (cachedJwtSecret && cachedInstanceSalt && cachedInstanceToken) {
    return { jwtSecret: cachedJwtSecret, instanceSalt: cachedInstanceSalt, instanceToken: cachedInstanceToken };
  }

  const jwtSecret = await getOrCreateConfig(db, "jwt_secret", envSecret);
  const instanceSalt = await getOrCreateConfig(db, "instance_salt");
  const instanceToken = await getOrCreateConfig(db, "instance_token", envInstanceToken);

  cachedJwtSecret = jwtSecret;
  cachedInstanceSalt = instanceSalt;
  cachedInstanceToken = instanceToken;

  return { jwtSecret, instanceSalt, instanceToken };
}

async function getOrCreateConfig(db: D1Database, key: string, envValue?: string): Promise<string> {
  if (envValue) {
    await db.prepare("INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)").bind(key, envValue).run();
    return envValue;
  }

  const row = await db.prepare("SELECT value FROM config WHERE key = ?").bind(key).first<{ value: string }>();
  if (row?.value) return row.value;

  const value = generateRandom(32);
  await db.prepare("INSERT OR IGNORE INTO config (key, value) VALUES (?, ?)").bind(key, value).run();

  const persisted = await db.prepare("SELECT value FROM config WHERE key = ?").bind(key).first<{ value: string }>();
  return persisted?.value ?? value;
}

function generateRandom(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf).map((b) => b.toString(16).padStart(2, "0")).join("");
}
