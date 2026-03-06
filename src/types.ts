import type { Context } from "hono";

export type Bindings = {
  DB: D1Database;
  JWT_SECRET?: string;
  INSTANCE_TOKEN?: string;
  CORS_ORIGIN: string;
};

export type Variables = {
  jwtSecret: string;
  instanceSalt: string;
  instanceToken: string;
  sessionId: string;
  userId: string;
  deviceId: string;
};

export type AppEnv = { Bindings: Bindings; Variables: Variables };
export type AppContext = Context<AppEnv>;

export interface RegisterRequest {
  email: string;
  authHash: string;
  salt: string;
  encryptedVault: string;
  deviceName?: string;
  deviceId?: string;
}

export interface InitRequest {
  authHash: string;
  encryptedVault: string;
  deviceName?: string;
  deviceId?: string;
}

export interface UnlockRequest {
  authHash: string;
  deviceName?: string;
  deviceId?: string;
}

export interface VaultUpdateRequest {
  encryptedVault: string;
  expectedVersion: number;
}

export interface ChangePasswordRequest {
  currentAuthHash: string;
  newAuthHash: string;
  encryptedVault: string;
  version: number;
}

export interface VaultRow {
  user_id: string;
  encrypted_data: string;
  version: number;
  updated_at: number;
}

export interface SessionRow {
  id: string;
  user_id: string;
  device_id: string;
  ip_address: string | null;
  created_at: number;
  last_used_at: number;
  expires_at: number;
}

export const ErrorCode = {
  INVALID_REQUEST: "INVALID_REQUEST",
  UNAUTHORIZED: "UNAUTHORIZED",
  FORBIDDEN: "FORBIDDEN",
  NOT_FOUND: "NOT_FOUND",
  VAULT_VERSION_CONFLICT: "VAULT_VERSION_CONFLICT",
  ALREADY_INITIALIZED: "ALREADY_INITIALIZED",
  RATE_LIMITED: "RATE_LIMITED",
  INTERNAL_ERROR: "INTERNAL_ERROR",
} as const;
