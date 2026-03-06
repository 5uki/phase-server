import { Hono } from "hono";
import type { AppEnv, VaultRow, VaultUpdateRequest } from "../types";
import { ErrorCode } from "../types";
import { success, error } from "../utils/response";
import { authMiddleware } from "../middleware/auth";

const vault = new Hono<AppEnv>();

vault.use("/*", authMiddleware);

vault.get("/", async (c) => {
  const row = await c.env.DB.prepare("SELECT * FROM vault WHERE user_id = ?")
    .bind(c.get("userId"))
    .first<VaultRow>();

  if (!row) {
    return error(c, ErrorCode.NOT_FOUND, "Vault not found", 404);
  }

  return success(c, {
    encryptedVault: row.encrypted_data,
    version: row.version,
  });
});

vault.put("/", async (c) => {
  const body = await c.req.json<VaultUpdateRequest>().catch(() => null);
  if (!body?.encryptedVault || typeof body?.expectedVersion !== "number") {
    return error(c, ErrorCode.INVALID_REQUEST, "Missing required fields: encryptedVault, expectedVersion", 400);
  }

  const now = Math.floor(Date.now() / 1000);
  const result = await c.env.DB.prepare(
    "UPDATE vault SET encrypted_data = ?, version = version + 1, updated_at = ? WHERE user_id = ? AND version = ?",
  )
    .bind(body.encryptedVault, now, c.get("userId"), body.expectedVersion)
    .run();

  if (!result.meta.changes) {
    return error(c, ErrorCode.VAULT_VERSION_CONFLICT, "Version conflict", 409);
  }

  const updated = await c.env.DB.prepare("SELECT version FROM vault WHERE user_id = ?")
    .bind(c.get("userId"))
    .first<{ version: number }>();

  return success(c, { version: updated?.version ?? body.expectedVersion + 1 });
});

export default vault;
