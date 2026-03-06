import { Hono } from "hono";
import type { AppEnv, RegisterRequest, InitRequest, UnlockRequest, ChangePasswordRequest } from "../types";
import { ErrorCode } from "../types";
import { createToken } from "../utils/crypto";
import { success, error } from "../utils/response";
import { authMiddleware } from "../middleware/auth";

const auth = new Hono<AppEnv>();
const LOCAL_USER_ID = "local-owner";
const LOCAL_USER_EMAIL = "local@phase.instance";

auth.get("/salt", async (c) => {
  const email = c.req.query("email")?.trim().toLowerCase();
  if (!email) return error(c, ErrorCode.INVALID_REQUEST, "Missing query param: email", 400);

  const row = await c.env.DB.prepare("SELECT salt FROM users WHERE email = ?").bind(email).first<{ salt: string }>();
  if (row?.salt) return success(c, { salt: row.salt });

  const salt = await deterministicDummySalt(c.get("jwtSecret"), email);
  return success(c, { salt });
});

auth.post("/register", async (c) => {
  const body = await c.req.json<RegisterRequest>().catch(() => null);
  if (!body?.email || !body?.authHash || !body?.salt || !body?.encryptedVault) {
    return error(c, ErrorCode.INVALID_REQUEST, "Missing required fields", 400);
  }
  if (!/^[a-f0-9]{64}$/i.test(body.salt)) {
    return error(c, ErrorCode.INVALID_REQUEST, "salt must be a 64-char hex string", 400);
  }

  const userId = crypto.randomUUID();
  const now = Math.floor(Date.now() / 1000);

  try {
    await c.env.DB.batch([
      c.env.DB.prepare("INSERT INTO users (id, email, auth_hash, salt, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(userId, body.email.trim().toLowerCase(), body.authHash, body.salt, now),
      c.env.DB.prepare("INSERT INTO vault (user_id, encrypted_data, version, updated_at) VALUES (?, ?, 1, ?)")
        .bind(userId, body.encryptedVault, now),
    ]);
  } catch {
    return error(c, ErrorCode.INVALID_REQUEST, "Email already exists", 409);
  }

  const device = await ensureDevice(c, userId, body.deviceName, body.deviceId);
  const token = await createSession(c, userId, device.id);
  return success(c, { token, deviceId: device.id }, 201);
});

auth.post("/init", async (c) => {
  const body = await c.req.json<InitRequest>().catch(() => null);
  if (!body?.authHash || !body?.encryptedVault) {
    return error(c, ErrorCode.INVALID_REQUEST, "Missing required fields: authHash, encryptedVault", 400);
  }

  const existing = await c.env.DB.prepare("SELECT id FROM users WHERE id = ?").bind(LOCAL_USER_ID).first();
  if (existing) return error(c, ErrorCode.ALREADY_INITIALIZED, "This instance is already initialized", 409);

  const now = Math.floor(Date.now() / 1000);
  await c.env.DB.batch([
    c.env.DB.prepare("INSERT INTO users (id, email, auth_hash, salt, created_at) VALUES (?, ?, ?, ?, ?)")
      .bind(LOCAL_USER_ID, LOCAL_USER_EMAIL, body.authHash, c.get("instanceSalt"), now),
    c.env.DB.prepare("INSERT INTO vault (user_id, encrypted_data, version, updated_at) VALUES (?, ?, 1, ?)")
      .bind(LOCAL_USER_ID, body.encryptedVault, now),
  ]);

  const device = await ensureDevice(c, LOCAL_USER_ID, body.deviceName, body.deviceId);
  const token = await createSession(c, LOCAL_USER_ID, device.id);
  return success(c, { token, deviceId: device.id }, 201);
});

auth.post("/unlock", async (c) => {
  const body = await c.req.json<UnlockRequest>().catch(() => null);
  if (!body?.authHash) return error(c, ErrorCode.INVALID_REQUEST, "Missing required field: authHash", 400);

  const row = await c.env.DB.prepare("SELECT auth_hash FROM users WHERE id = ?")
    .bind(LOCAL_USER_ID)
    .first<{ auth_hash: string }>();
  if (!row) return error(c, ErrorCode.NOT_FOUND, "This instance has not been initialized yet", 404);

  if (!(await timingSafeEqual(row.auth_hash, body.authHash))) {
    return error(c, ErrorCode.UNAUTHORIZED, "Invalid credentials", 401);
  }

  const device = await ensureDevice(c, LOCAL_USER_ID, body.deviceName, body.deviceId);
  const token = await createSession(c, LOCAL_USER_ID, device.id);
  return success(c, { token, deviceId: device.id });
});

auth.get("/devices", authMiddleware, async (c) => {
  const currentDeviceId = c.get("deviceId");
  const rows = await c.env.DB.prepare(
    "SELECT d.id, d.device_name, d.created_at, d.last_used_at, COUNT(s.id) AS active_sessions FROM devices d LEFT JOIN sessions s ON s.device_id = d.id AND s.expires_at > ? WHERE d.user_id = ? GROUP BY d.id ORDER BY d.last_used_at DESC",
  )
    .bind(Math.floor(Date.now() / 1000), c.get("userId"))
    .all<{ id: string; device_name: string; created_at: number; last_used_at: number; active_sessions: number }>();

  return success(c, {
    devices: (rows.results ?? []).map((d) => ({
      id: d.id,
      deviceName: d.device_name,
      createdAt: new Date(d.created_at * 1000).toISOString(),
      lastUsed: new Date(d.last_used_at * 1000).toISOString(),
      activeSessions: Number(d.active_sessions ?? 0),
      isCurrent: d.id === currentDeviceId,
    })),
  });
});

auth.delete("/devices/:id", authMiddleware, async (c) => {
  const deviceId = c.req.param("id");
  const userId = c.get("userId");

  const device = await c.env.DB.prepare("SELECT id FROM devices WHERE id = ? AND user_id = ?")
    .bind(deviceId, userId)
    .first();
  if (!device) return error(c, ErrorCode.NOT_FOUND, "Device not found", 404);

  await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM sessions WHERE device_id = ? AND user_id = ?").bind(deviceId, userId),
    c.env.DB.prepare("DELETE FROM devices WHERE id = ? AND user_id = ?").bind(deviceId, userId),
  ]);

  return c.body(null, 204);
});

auth.get("/sessions", authMiddleware, async (c) => {
  const now = Math.floor(Date.now() / 1000);
  const rows = await c.env.DB.prepare(
    "SELECT s.id, s.created_at, s.last_used_at, s.device_id, d.device_name FROM sessions s JOIN devices d ON d.id = s.device_id WHERE s.user_id = ? AND s.expires_at > ? ORDER BY s.last_used_at DESC",
  )
    .bind(c.get("userId"), now)
    .all<{ id: string; created_at: number; last_used_at: number; device_id: string; device_name: string }>();

  return success(c, {
    sessions: (rows.results ?? []).map((s) => ({
      id: s.id,
      deviceId: s.device_id,
      deviceName: s.device_name,
      createdAt: new Date(s.created_at * 1000).toISOString(),
      lastUsed: new Date(s.last_used_at * 1000).toISOString(),
      isCurrent: s.id === c.get("sessionId"),
    })),
  });
});

auth.delete("/sessions/:id", authMiddleware, async (c) => {
  const sessionId = c.req.param("id");
  const result = await c.env.DB.prepare("DELETE FROM sessions WHERE id = ? AND user_id = ?")
    .bind(sessionId, c.get("userId"))
    .run();

  if (!result.meta.changes) return error(c, ErrorCode.NOT_FOUND, "Session not found", 404);
  return c.body(null, 204);
});

auth.post("/logout", authMiddleware, async (c) => {
  await c.env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(c.get("sessionId")).run();
  return c.body(null, 204);
});

auth.post("/change-password", authMiddleware, async (c) => {
  const body = await c.req.json<ChangePasswordRequest>().catch(() => null);
  if (!body?.currentAuthHash || !body?.newAuthHash || !body?.encryptedVault || typeof body?.version !== "number") {
    return error(c, ErrorCode.INVALID_REQUEST, "Missing required fields", 400);
  }

  const row = await c.env.DB.prepare("SELECT auth_hash FROM users WHERE id = ?")
    .bind(c.get("userId"))
    .first<{ auth_hash: string }>();

  if (!row || !(await timingSafeEqual(row.auth_hash, body.currentAuthHash))) {
    return error(c, ErrorCode.UNAUTHORIZED, "Invalid currentAuthHash", 401);
  }

  const now = Math.floor(Date.now() / 1000);
  const updateResult = await c.env.DB.prepare(
    "UPDATE vault SET encrypted_data = ?, version = version + 1, updated_at = ? WHERE user_id = ? AND version = ?",
  )
    .bind(body.encryptedVault, now, c.get("userId"), body.version)
    .run();

  if (!updateResult.meta.changes) return error(c, ErrorCode.VAULT_VERSION_CONFLICT, "Version conflict", 409);

  await c.env.DB.prepare("UPDATE users SET auth_hash = ? WHERE id = ?")
    .bind(body.newAuthHash, c.get("userId"))
    .run();

  return c.body(null, 204);
});

async function ensureDevice(c: any, userId: string, deviceName?: string, deviceId?: string): Promise<{ id: string }> {
  const now = Math.floor(Date.now() / 1000);

  if (deviceId) {
    const existing = await c.env.DB.prepare("SELECT id FROM devices WHERE id = ? AND user_id = ?")
      .bind(deviceId, userId)
      .first();
    if (existing) {
      await c.env.DB.prepare("UPDATE devices SET last_used_at = ?, device_name = COALESCE(NULLIF(?, ''), device_name) WHERE id = ?")
        .bind(now, deviceName ?? "", deviceId)
        .run();
      return { id: deviceId };
    }
  }

  const newId = crypto.randomUUID();
  await c.env.DB.prepare("INSERT INTO devices (id, user_id, device_name, created_at, last_used_at) VALUES (?, ?, ?, ?, ?)")
    .bind(newId, userId, deviceName ?? "", now, now)
    .run();
  return { id: newId };
}

async function createSession(c: any, userId: string, deviceId: string): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const sessionId = crypto.randomUUID();
  const ip = c.req.header("cf-connecting-ip") ?? null;

  await c.env.DB.prepare(
    "INSERT INTO sessions (id, user_id, device_id, ip_address, created_at, last_used_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
  )
    .bind(sessionId, userId, deviceId, ip, now, now, now + 7 * 24 * 3600)
    .run();

  return createToken(sessionId, c.get("jwtSecret"));
}

async function deterministicDummySalt(secret: string, email: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(email));
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 64);
}

async function timingSafeEqual(a: string, b: string): Promise<boolean> {
  const aBytes = new TextEncoder().encode(a);
  const bBytes = new TextEncoder().encode(b);
  const key = await crypto.subtle.importKey("raw", new Uint8Array(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const [aMac, bMac] = await Promise.all([crypto.subtle.sign("HMAC", key, aBytes), crypto.subtle.sign("HMAC", key, bBytes)]);

  const left = new Uint8Array(aMac);
  const right = new Uint8Array(bMac);
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) diff |= left[i] ^ right[i];
  return diff === 0;
}

export default auth;
