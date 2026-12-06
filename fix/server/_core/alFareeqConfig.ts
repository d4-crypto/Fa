/**
 * Runtime configuration for the AL FAREEQ admin API.
 *
 * Every secret used to sign sessions must come from the environment. The
 * template shipped with hard-coded defaults ("ChangeMe!2026",
 * "alfareeq-managed-secret-change-me") that were reachable by anyone who could
 * open the app, so production now refuses to boot with them.
 */
import { randomBytes } from "node:crypto";

export interface AlFareeqConfig {
  /** HMAC secret used to sign session tokens. */
  tokenSecret: string;
  /** Login of the bootstrap administrator. */
  adminEmail: string;
  /** Password for the bootstrap administrator. null means "generate one". */
  adminPassword: string | null;
  /** Origins allowed to call the API cross-origin. Empty means same-origin only. */
  corsOrigins: string[];
  /** Lifetime of a session token, in seconds. */
  sessionTtlSeconds: number;
  /** True when NODE_ENV=production. */
  isProduction: boolean;
  /** True when the token secret was generated for this process only. */
  ephemeralSecret: boolean;
  loginWindowMs: number;
  loginMaxAttempts: number;
  ipLoginWindowMs: number;
  ipLoginMaxAttempts: number;
  writeWindowMs: number;
  writeMaxRequests: number;
}

export const DEFAULT_ADMIN_PASSWORD = "ChangeMe!2026";

/** Secrets that shipped with the template and must never protect a session. */
const KNOWN_WEAK_SECRETS = new Set([
  "alfareeq-managed-secret-change-me",
  "change-this-secret-before-production",
  "change-this-secret",
  "change-me",
  "secret",
]);

/** Passwords common enough to be useless as an administrator credential. */
const COMMON_PASSWORDS = new Set([
  "password",
  "password123",
  "12345678",
  "123456789",
  "qwerty123",
  "admin123",
  "alfareeq123",
  "letmein123",
  "welcome123",
]);

export function isWeakSecret(secret: string): boolean {
  const value = secret.trim();
  if (value.length < 32) return true;
  return KNOWN_WEAK_SECRETS.has(value.toLowerCase());
}

/**
 * A password is acceptable when it is long enough, not one of the template
 * defaults and not a well-known password.
 */
export function isWeakPassword(password: string): boolean {
  const value = password.trim();
  if (value.length < 12) return true;
  if (value.toLowerCase() === DEFAULT_ADMIN_PASSWORD.toLowerCase()) return true;
  if (COMMON_PASSWORDS.has(value.toLowerCase())) return true;
  if (/^(.)\1+$/.test(value)) return true;
  return false;
}

function parseOrigins(raw: string): string[] {
  return raw
    .split(",")
    .map(origin => origin.trim().replace(/\/+$/, ""))
    .filter(Boolean);
}

function randomSecret(): string {
  return randomBytes(32).toString("hex");
}

/**
 * Reads the AL FAREEQ configuration from the environment.
 *
 * In production this throws when a secret is missing or still set to one of
 * the template defaults. In development the token secret falls back to an
 * ephemeral random value (sessions do not survive a restart) and the
 * administrator password is generated on first boot.
 */
export function loadAlFareeqConfig(
  env: NodeJS.ProcessEnv = process.env
): AlFareeqConfig {
  const isProduction = (env.NODE_ENV ?? "development") === "production";

  const configuredSecret = (env.AL_FAREEQ_TOKEN_SECRET ?? "").trim();
  let tokenSecret = configuredSecret;
  let ephemeralSecret = false;

  if (isWeakSecret(tokenSecret)) {
    if (isProduction) {
      throw new Error(
        "[AL FAREEQ] AL_FAREEQ_TOKEN_SECRET must be set to a unique secret of at least 32 characters before running in production."
      );
    }
    tokenSecret = randomSecret();
    ephemeralSecret = true;
    console.warn(
      "[AL FAREEQ] AL_FAREEQ_TOKEN_SECRET is not set. Using an ephemeral secret: sessions end when the process restarts."
    );
  }

  const adminEmail = (env.AL_FAREEQ_ADMIN_EMAIL ?? "admin@alfareeq.local")
    .trim()
    .toLowerCase();

  const configuredPassword = (env.AL_FAREEQ_ADMIN_PASSWORD ?? "").trim();
  let adminPassword: string | null = configuredPassword || null;
  if (adminPassword && isWeakPassword(adminPassword)) {
    if (isProduction) {
      throw new Error(
        "[AL FAREEQ] AL_FAREEQ_ADMIN_PASSWORD must be a strong password of at least 12 characters before running in production."
      );
    }
    console.warn(
      "[AL FAREEQ] AL_FAREEQ_ADMIN_PASSWORD is weak. It is accepted in development only."
    );
  }
  if (!adminPassword && isProduction) {
    throw new Error(
      "[AL FAREEQ] AL_FAREEQ_ADMIN_PASSWORD must be set before running in production."
    );
  }

  return {
    tokenSecret,
    adminEmail,
    adminPassword,
    corsOrigins: parseOrigins(env.AL_FAREEQ_CORS_ORIGINS ?? ""),
    sessionTtlSeconds: Number(env.AL_FAREEQ_SESSION_TTL_SECONDS ?? 43200),
    isProduction,
    ephemeralSecret,
    loginWindowMs: Number(env.AL_FAREEQ_LOGIN_WINDOW_MS ?? 15 * 60000),
    loginMaxAttempts: Number(env.AL_FAREEQ_LOGIN_MAX_ATTEMPTS ?? 5),
    ipLoginWindowMs: Number(env.AL_FAREEQ_IP_LOGIN_WINDOW_MS ?? 15 * 60000),
    ipLoginMaxAttempts: Number(env.AL_FAREEQ_IP_LOGIN_MAX_ATTEMPTS ?? 20),
    writeWindowMs: Number(env.AL_FAREEQ_WRITE_WINDOW_MS ?? 60000),
    writeMaxRequests: Number(env.AL_FAREEQ_WRITE_MAX_REQUESTS ?? 300),
  };
}
