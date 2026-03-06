import { createMiddleware } from "hono/factory";
import type { AppEnv, SessionRow } from "../types";
import { ErrorCode } from "../types";
import { verifyToken } from "../utils/crypto";

export const authMiddleware = createMiddleware<AppEnv>(async (c, next) => {
  const header = c.req.header("Authorization");
  if (!header?.startsWith("Bearer ")) {
    return c.json(
      { error: { code: ErrorCode.UNAUTHORIZED, message: "Missing or invalid Authorization header", status: 401 } },
      401,
    );
  }

  const token = header.slice(7);
  let payload: { sid: string };
  try {
    payload = await verifyToken(token, c.get("jwtSecret"));
  } catch {
    return c.json(
      { error: { code: ErrorCode.UNAUTHORIZED, message: "Invalid or expired token", status: 401 } },
      401,
    );
  }

  const now = Math.floor(Date.now() / 1000);
  const session = await c.env.DB.prepare(
    "SELECT id, user_id, device_id FROM sessions WHERE id = ? AND expires_at > ?",
  )
    .bind(payload.sid, now)
    .first<Pick<SessionRow, "id" | "user_id" | "device_id">>();

  if (!session) {
    return c.json(
      { error: { code: ErrorCode.UNAUTHORIZED, message: "Session expired or revoked", status: 401 } },
      401,
    );
  }

  await c.env.DB.batch([
    c.env.DB.prepare("UPDATE sessions SET last_used_at = ? WHERE id = ?").bind(now, payload.sid),
    c.env.DB.prepare("UPDATE devices SET last_used_at = ? WHERE id = ?").bind(now, session.device_id),
  ]);

  c.set("sessionId", payload.sid);
  c.set("userId", session.user_id);
  c.set("deviceId", session.device_id);
  await next();
});
