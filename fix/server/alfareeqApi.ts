/**
 * AL FAREEQ admin API.
 *
 * Hardening applied over the template version:
 *  - Role based access control on every mutating facility route.
 *  - Server side sessions (app_sessions) so a token can be revoked on logout,
 *    on a password change and when an account is disabled.
 *  - Real server sent events with a single use ticket instead of putting the
 *    session token into the URL.
 *  - Login rate limiting per account and per IP.
 *  - Validated request bodies (zod) with length limits that match the columns.
 *  - Default secrets are rejected in production.
 */
import {
  createHmac,
  pbkdf2Sync,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";
import type { Express, Request, Response } from "express";
import mysql from "mysql2/promise";
import { z } from "zod";
import {
  DEFAULT_ADMIN_PASSWORD,
  isWeakPassword,
  loadAlFareeqConfig,
  type AlFareeqConfig,
} from "./_core/alFareeqConfig";
import { RateLimiter } from "./_core/rateLimit";

export type AlFareeqRole = "admin" | "employee";

export interface AlFareeqUser {
  id: string;
  email: string;
  name: string;
  role: AlFareeqRole;
  active: boolean;
}

/** Minimal surface of the mysql2 pool, so tests can supply a fake. */
export interface AlFareeqPool {
  query(sql: string, values?: unknown[]): Promise<[unknown, unknown]>;
}

/**
 * Role matrix. Reading the facility directory is open to every signed in
 * account; changing, deleting and importing data is reserved for admins.
 */
export const PERMISSIONS = {
  "facilities:read": ["admin", "employee"],
  "facilities:write": ["admin"],
  "facilities:delete": ["admin"],
  "facilities:import": ["admin"],
  "facilities:clear": ["admin"],
  "tasks:write": ["admin", "employee"],
  "logs:write": ["admin", "employee"],
  "users:read": ["admin"],
  "users:write": ["admin"],
} as const;

export type Permission = keyof typeof PERMISSIONS;

export function can(role: string, permission: Permission): boolean {
  const allowed = PERMISSIONS[permission] as readonly string[];
  return allowed.includes(role);
}

const FACILITY_FIELDS = [
  "name",
  "city",
  "sector",
  "priority",
  "status",
  "contactName",
  "contactRole",
  "mobile",
  "phone",
  "email",
  "website",
  "notes",
] as const;

const facilityBodySchema = z.object({
  id: z.string().max(80).optional(),
  name: z.string().max(255),
  city: z.string().max(255).optional(),
  sector: z.string().max(255).optional(),
  priority: z.string().max(20).optional(),
  status: z.string().max(40).optional(),
  contactName: z.string().max(255).optional(),
  contactRole: z.string().max(255).optional(),
  mobile: z.string().max(80).optional(),
  phone: z.string().max(80).optional(),
  email: z.string().max(320).optional(),
  website: z.string().max(500).optional(),
  notes: z.string().max(20000).optional(),
});

const facilityPatchSchema = facilityBodySchema.partial();

const taskBodySchema = z.object({
  id: z.string().max(80).optional(),
  title: z.string().max(500),
  facilityId: z.string().max(80).optional(),
  facilityName: z.string().max(255).optional(),
  due: z.string().max(100).optional(),
  priority: z.string().max(30).optional(),
  completed: z.boolean().optional(),
  createdBy: z.string().max(255).optional(),
  createdAt: z.number().optional(),
});

const loginSchema = z.object({
  identifier: z.string().max(320),
  password: z.string().max(512),
});

const changePasswordSchema = z.object({
  currentPassword: z.string().max(512),
  newPassword: z.string().max(512),
});

const userCreateSchema = z.object({
  name: z.string().max(255),
  email: z.string().max(320),
  role: z.enum(["admin", "employee"]).optional(),
});

const importRowSchema = z.record(
  z.string(),
  z.union([z.string(), z.number(), z.boolean(), z.null()])
);

const importSchema = z.object({
  mode: z.enum(["replace", "upsert"]).optional(),
  rows: z.array(importRowSchema).max(5000),
});

const ALIASES: Record<string, string> = {
  "اسم المنشأة": "name",
  "اسم الشركة": "name",
  "المنشأة": "name",
  "اسم الجهة": "name",
  "الشركة": "name",
  name: "name",
  company: "name",
  companyname: "name",
  "المدينة": "city",
  city: "city",
  "القطاع": "sector",
  sector: "sector",
  "الأولوية": "priority",
  priority: "priority",
  "الحالة": "status",
  status: "status",
  "اسم المسؤول": "contactName",
  contactname: "contactName",
  contact: "contactName",
  "المنصب": "contactRole",
  contactrole: "contactRole",
  "الجوال": "mobile",
  mobile: "mobile",
  phone: "phone",
  "الهاتف": "phone",
  "البريد الإلكتروني": "email",
  email: "email",
  website: "website",
  notes: "notes",
};

const TABLE_STATEMENTS = [
  "CREATE TABLE IF NOT EXISTS app_users (id VARCHAR(80) PRIMARY KEY, email VARCHAR(320) NOT NULL UNIQUE, name VARCHAR(255) NOT NULL, password_hash VARCHAR(255) NOT NULL, role VARCHAR(20) NOT NULL DEFAULT 'employee', active TINYINT NOT NULL DEFAULT 1, created_at BIGINT NOT NULL)",
  "CREATE TABLE IF NOT EXISTS app_facilities (id VARCHAR(80) PRIMARY KEY, name VARCHAR(255) NOT NULL, city VARCHAR(255), sector VARCHAR(255), priority VARCHAR(20), status VARCHAR(40), contactName VARCHAR(255), contactRole VARCHAR(255), mobile VARCHAR(80), phone VARCHAR(80), email VARCHAR(320), website VARCHAR(500), notes TEXT, updatedBy VARCHAR(255), updatedAt BIGINT NOT NULL, INDEX idx_facility_name(name))",
  "CREATE TABLE IF NOT EXISTS app_tasks (id VARCHAR(80) PRIMARY KEY, title VARCHAR(500) NOT NULL, facilityId VARCHAR(80), facilityName VARCHAR(255), due VARCHAR(100), priority VARCHAR(30), completed TINYINT NOT NULL DEFAULT 0, createdBy VARCHAR(255), createdAt BIGINT NOT NULL)",
  "CREATE TABLE IF NOT EXISTS app_logs (id VARCHAR(80) PRIMARY KEY, type VARCHAR(50), title VARCHAR(500), detail TEXT, actor VARCHAR(255), timestamp BIGINT NOT NULL, INDEX idx_logs_timestamp(timestamp))",
  "CREATE TABLE IF NOT EXISTS app_sessions (jti VARCHAR(80) PRIMARY KEY, userId VARCHAR(80) NOT NULL, createdAt BIGINT NOT NULL, expiresAt BIGINT NOT NULL, revokedAt BIGINT NULL, INDEX idx_sessions_user(userId))",
];

interface SessionRow {
  userId: string;
  expiresAt: number;
  revokedAt: number | null;
}

interface TokenPayload {
  uid: string;
  role: string;
  jti: string;
  exp: number;
}

export interface AlFareeqApiOptions {
  pool: AlFareeqPool | null;
  config: AlFareeqConfig;
  now?: () => number;
}

interface SseClient {
  id: string;
  userId: string;
  write: (chunk: string) => void;
  end: () => void;
}

export class AlFareeqApi {
  private readonly pool: AlFareeqPool | null;
  /** Public so the Express layer can reuse the same instance (CORS, ports). */
  readonly config: AlFareeqConfig;
  private readonly now: () => number;

  private readonly loginLimiter: RateLimiter;
  private readonly ipLimiter: RateLimiter;
  private readonly writeLimiter: RateLimiter;

  private readonly sseClients = new Map<string, SseClient>();
  private readonly tickets = new Map<string, { userId: string; expiresAt: number }>();

  constructor(options: AlFareeqApiOptions) {
    this.pool = options.pool;
    this.config = options.config;
    this.now = options.now ?? Date.now;
    this.loginLimiter = new RateLimiter(
      this.config.loginMaxAttempts,
      this.config.loginWindowMs
    );
    this.ipLimiter = new RateLimiter(
      this.config.ipLoginMaxAttempts,
      this.config.ipLoginWindowMs
    );
    this.writeLimiter = new RateLimiter(
      this.config.writeMaxRequests,
      this.config.writeWindowMs
    );
  }

  // ---------------------------------------------------------------- helpers

  private json(res: Response, status: number, data: unknown): void {
    res.status(status).json(data);
  }

  private hashPassword(password: string, salt = randomBytes(16)): string {
    const digest = pbkdf2Sync(password, salt, 180000, 32, "sha256");
    return salt.toString("base64url") + "." + digest.toString("base64url");
  }

  private verifyPassword(password: string, encoded: string): boolean {
    try {
      const [saltText, digestText] = encoded.split(".");
      const expected = Buffer.from(digestText, "base64url");
      const actual = pbkdf2Sync(
        password,
        Buffer.from(saltText, "base64url"),
        180000,
        32,
        "sha256"
      );
      return (
        expected.length === actual.length && timingSafeEqual(expected, actual)
      );
    } catch {
      return false;
    }
  }

  private signToken(payload: TokenPayload): string {
    const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
    const signature = createHmac("sha256", this.config.tokenSecret)
      .update(body)
      .digest("hex");
    return body + "." + signature;
  }

  private parseToken(token: string): TokenPayload | null {
    try {
      const [body, signature] = token.split(".");
      if (!body || !signature) return null;
      const expected = createHmac("sha256", this.config.tokenSecret)
        .update(body)
        .digest("hex");
      if (signature.length !== expected.length) return null;
      if (!timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
        return null;
      }
      const payload = JSON.parse(
        Buffer.from(body, "base64url").toString("utf8")
      ) as TokenPayload;
      if (!payload.uid || !payload.jti || !payload.exp) return null;
      if (payload.exp * 1000 < this.now()) return null;
      return payload;
    } catch {
      return null;
    }
  }

  private clientIp(req: Request): string {
    const forwarded = req.headers["x-forwarded-for"];
    const header = Array.isArray(forwarded) ? forwarded[0] : forwarded;
    if (typeof header === "string" && header.length > 0) {
      return header.split(",")[0].trim();
    }
    return req.socket?.remoteAddress ?? "unknown";
  }

  private async query<T = any>(sql: string, values?: unknown[]): Promise<T[]> {
    if (!this.pool) throw new Error("database_unavailable");
    const [rows] = await this.pool.query(sql, values);
    return (rows ?? []) as T[];
  }

  private async audit(
    actor: string,
    type: string,
    title: string,
    detail = ""
  ): Promise<void> {
    try {
      await this.query(
        "INSERT INTO app_logs (id,type,title,detail,actor,timestamp) VALUES (?,?,?,?,?,?)",
        ["log_" + randomUUID().replace(/-/g, ""), type, title, detail, actor, this.now()]
      );
    } catch (error) {
      console.error("[AL FAREEQ] audit failed", error);
    }
  }

  /** Tells every connected dashboard that data changed. */
  private broadcastRefresh(): void {
    for (const client of this.sseClients.values()) {
      try {
        client.write("event: refresh\ndata: {}\n\n");
      } catch {
        this.sseClients.delete(client.id);
      }
    }
  }

  // ------------------------------------------------------------------- auth

  private async authenticate(req: Request): Promise<AlFareeqUser | null> {
    const header = req.headers.authorization ?? "";
    if (!header.startsWith("Bearer ")) return null;
    const payload = this.parseToken(header.slice(7));
    if (!payload) return null;

    try {
      const sessions = await this.query<SessionRow>(
        "SELECT userId, expiresAt, revokedAt FROM app_sessions WHERE jti=? LIMIT 1",
        [payload.jti]
      );
      const session = sessions[0];
      if (!session) return null;
      if (session.revokedAt) return null;
      if (Number(session.expiresAt) < this.now()) return null;

      const users = await this.query<{
        id: string;
        email: string;
        name: string;
        role: string;
        active: number;
      }>(
        "SELECT id,email,name,role,active FROM app_users WHERE id=? LIMIT 1",
        [payload.uid]
      );
      const row = users[0];
      if (!row || !Number(row.active)) return null;

      return {
        id: String(row.id),
        email: String(row.email),
        name: String(row.name),
        role: row.role === "admin" ? "admin" : "employee",
        active: true,
      };
    } catch {
      return null;
    }
  }

  private async requireUser(
    req: Request,
    res: Response
  ): Promise<AlFareeqUser | null> {
    const user = await this.authenticate(req);
    if (!user) {
      this.json(res, 401, { error: "unauthorized" });
      return null;
    }
    return user;
  }

  private async requirePermission(
    req: Request,
    res: Response,
    permission: Permission
  ): Promise<AlFareeqUser | null> {
    const user = await this.requireUser(req, res);
    if (!user) return null;
    if (!can(user.role, permission)) {
      this.json(res, 403, { error: "forbidden", required: permission });
      return null;
    }
    return user;
  }

  private limitWrite(req: Request, res: Response, userId: string): boolean {
    const decision = this.writeLimiter.check("write:" + userId, this.now());
    if (!decision.allowed) {
      res.setHeader("Retry-After", String(Math.ceil(decision.retryAfterMs / 1000)));
      this.json(res, 429, { error: "rate_limited" });
      return false;
    }
    return true;
  }

  // -------------------------------------------------------------- bootstrap

  async initTables(): Promise<void> {
    if (!this.pool) {
      console.warn(
        "[AL FAREEQ] DATABASE_URL is not configured. The API starts in degraded mode."
      );
      return;
    }
    for (const statement of TABLE_STATEMENTS) {
      await this.pool.query(statement);
    }

    const existing = await this.query<{ id: string }>(
      "SELECT id FROM app_users WHERE email=? LIMIT 1",
      [this.config.adminEmail]
    );
    if (existing.length > 0) return;

    const password = this.config.adminPassword ?? randomBytes(9).toString("base64url");
    await this.query(
      "INSERT INTO app_users VALUES (?,?,?,?,?,?,?)",
      [
        "usr_admin",
        this.config.adminEmail,
        "مدير النظام",
        this.hashPassword(password),
        "admin",
        1,
        this.now(),
      ]
    );
    if (!this.config.adminPassword) {
      console.log(
        "[AL FAREEQ] Administrator account created. Temporary password: " +
          password +
          " - store it now, it is not shown again."
      );
    }
    await this.audit("مدير النظام", "status", "تهيئة النظام", "إنشاء حساب المدير");
  }

  // ----------------------------------------------------------------- routes

  register(app: Express): void {
    app.get("/health", (_req: Request, res: Response) =>
      this.json(res, 200, { ok: true })
    );

    app.post("/auth/login", async (req: Request, res: Response) => {
      if (!this.pool) {
        this.json(res, 503, { error: "database_unavailable" });
        return;
      }

      const identifier = String(req.body?.identifier ?? "")
        .trim()
        .toLowerCase();
      const attemptKey = this.clientIp(req) + "|" + identifier;

      const accountDecision = this.loginLimiter.check(attemptKey, this.now());
      const ipDecision = this.ipLimiter.check(this.clientIp(req), this.now());
      if (!accountDecision.allowed || !ipDecision.allowed) {
        const retryAfter = Math.max(
          accountDecision.retryAfterMs,
          ipDecision.retryAfterMs
        );
        res.setHeader(
          "Retry-After",
          String(Math.ceil(retryAfter / 1000))
        );
        this.json(res, 429, {
          error: "too_many_attempts",
          retryAfterSeconds: Math.ceil(retryAfter / 1000),
        });
        return;
      }

      const parsed = loginSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        this.json(res, 400, { error: "invalid_request" });
        return;
      }

      const rows = await this.query<{
        id: string;
        email: string;
        name: string;
        password_hash: string;
        role: string;
        active: number;
      }>(
        "SELECT * FROM app_users WHERE lower(email)=? OR lower(name)=? LIMIT 1",
        [parsed.data.identifier, parsed.data.identifier]
      );
      const row = rows[0];

      if (
        !row ||
        !Number(row.active) ||
        !this.verifyPassword(parsed.data.password, row.password_hash)
      ) {
        this.json(res, 401, { error: "invalid_credentials" });
        return;
      }

      // The template shipped a well known default password. A session is only
      // granted after the operator replaced it.
      if (this.verifyPassword(DEFAULT_ADMIN_PASSWORD, row.password_hash)) {
        this.json(res, 403, {
          error: "password_change_required",
          message:
            "Change the default administrator password before signing in.",
        });
        return;
      }

      const jti = randomUUID();
      const expiresAt = this.now() + this.config.sessionTtlSeconds * 1000;
      await this.query(
        "INSERT INTO app_sessions (jti,userId,createdAt,expiresAt,revokedAt) VALUES (?,?,?,?,NULL)",
        [jti, String(row.id), this.now(), expiresAt]
      );

      this.loginLimiter.reset(attemptKey);

      const token = this.signToken({
        uid: String(row.id),
        role: String(row.role),
        jti,
        exp: Math.floor(expiresAt / 1000),
      });

      this.json(res, 200, {
        token,
        expiresAt,
        user: {
          id: String(row.id),
          email: row.email,
          name: row.name,
          role: row.role === "admin" ? "admin" : "employee",
        },
      });
    });

    app.post("/auth/logout", async (req: Request, res: Response) => {
      const user = await this.requireUser(req, res);
      if (!user) return;
      const header = req.headers.authorization ?? "";
      const payload = this.parseToken(header.slice(7));
      if (payload) {
        await this.query(
          "UPDATE app_sessions SET revokedAt=? WHERE jti=? AND userId=?",
          [this.now(), payload.jti, user.id]
        );
      }
      await this.audit(user.name, "status", "تسجيل خروج", user.email);
      this.json(res, 200, { ok: true });
    });

    app.post("/auth/change-password", async (req: Request, res: Response) => {
      const user = await this.requireUser(req, res);
      if (!user) return;
      const parsed = changePasswordSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        this.json(res, 400, { error: "invalid_request" });
        return;
      }
      if (isWeakPassword(parsed.data.newPassword)) {
        this.json(res, 400, {
          error: "weak_password",
          message:
            "Use at least 12 characters and avoid common passwords.",
        });
        return;
      }
      const rows = await this.query<{ password_hash: string }>(
        "SELECT password_hash FROM app_users WHERE id=? LIMIT 1",
        [user.id]
      );
      if (
        !rows[0] ||
        !this.verifyPassword(parsed.data.currentPassword, rows[0].password_hash)
      ) {
        this.json(res, 401, { error: "invalid_credentials" });
        return;
      }
      await this.query(
        "UPDATE app_users SET password_hash=? WHERE id=?",
        [this.hashPassword(parsed.data.newPassword), user.id]
      );
      const header = req.headers.authorization ?? "";
      const payload = this.parseToken(header.slice(7));
      await this.query(
        "UPDATE app_sessions SET revokedAt=? WHERE userId=? AND jti<>?",
        [this.now(), user.id, payload?.jti ?? ""]
      );
      await this.audit(user.name, "status", "تغيير كلمة المرور", user.email);
      this.json(res, 200, { ok: true });
    });

    app.get("/bootstrap", async (req: Request, res: Response) => {
      const user = await this.requirePermission(req, res, "facilities:read");
      if (!user) return;
      if (!this.pool) {
        this.json(res, 503, { error: "database_unavailable" });
        return;
      }
      const [facilities, tasks, logs, users] = await Promise.all([
        this.query("SELECT * FROM app_facilities ORDER BY updatedAt DESC"),
        this.query("SELECT * FROM app_tasks ORDER BY createdAt DESC"),
        this.query(
          "SELECT * FROM app_logs ORDER BY timestamp DESC LIMIT 500"
        ),
        user.role === "admin"
          ? this.query(
              "SELECT id,email,name,role,active,created_at FROM app_users ORDER BY name"
            )
          : Promise.resolve([]),
      ]);

      this.json(res, 200, {
        facilities,
        tasks: tasks.map((task: any) => ({
          ...task,
          completed: Boolean(task.completed),
        })),
        logs,
        settings: { userName: user.name, companyName: "الفريق الأمني" },
        users: users.map((entry: any) => ({
          ...entry,
          active: Boolean(entry.active),
        })),
      });
    });

    // A single use ticket lets EventSource authenticate without putting the
    // session token into the URL (and therefore into proxy logs).
    app.post("/events/ticket", async (req: Request, res: Response) => {
      const user = await this.requireUser(req, res);
      if (!user) return;
      const ticket = randomBytes(24).toString("base64url");
      const expiresAt = this.now() + 30000;
      this.pruneTickets();
      this.tickets.set(ticket, { userId: user.id, expiresAt });
      this.json(res, 200, { ticket, expiresIn: 30 });
    });

    app.get("/events", (req: Request, res: Response) => {
      const ticket = String(req.query.ticket ?? "");
      const entry = this.tickets.get(ticket);
      this.tickets.delete(ticket);
      if (!entry || entry.expiresAt < this.now()) {
        this.json(res, 401, { error: "unauthorized" });
        return;
      }

      res.status(200);
      res.setHeader("Content-Type", "text/event-stream");
      res.setHeader("Cache-Control", "no-cache");
      res.setHeader("Connection", "keep-alive");
      res.setHeader("X-Accel-Buffering", "no");
      res.flushHeaders?.();
      res.write(": connected\n\n");

      const id = randomUUID();
      this.sseClients.set(id, {
        id,
        userId: entry.userId,
        write: chunk => res.write(chunk),
        end: () => res.end(),
      });

      const heartbeat = setInterval(() => {
        try {
          res.write(": ping\n\n");
        } catch {
          clearInterval(heartbeat);
        }
      }, 25000);

      req.on("close", () => {
        clearInterval(heartbeat);
        this.sseClients.delete(id);
      });
    });

    app.post("/companies", async (req: Request, res: Response) => {
      const user = await this.requirePermission(req, res, "facilities:write");
      if (!user) return;
      if (!this.limitWrite(req, res, user.id)) return;
      const parsed = facilityBodySchema.safeParse(req.body ?? {});
      if (!parsed.success || !parsed.data.name.trim()) {
        this.json(res, 400, { error: "invalid_request" });
        return;
      }
      const body = parsed.data;
      const facility = {
        id: body.id ?? "fac_" + randomUUID().replace(/-/g, ""),
        name: body.name.trim(),
        city: body.city ?? "",
        sector: body.sector ?? "",
        priority: body.priority ?? "B",
        status: body.status ?? "new",
        contactName: body.contactName ?? "",
        contactRole: body.contactRole ?? "",
        mobile: body.mobile ?? "",
        phone: body.phone ?? "",
        email: body.email ?? "",
        website: body.website ?? "",
        notes: body.notes ?? "",
        updatedBy: user.name,
        updatedAt: this.now(),
      };
      await this.query("INSERT INTO app_facilities SET ?", [facility]);
      await this.audit(user.name, "status", "إضافة شركة", facility.name);
      this.broadcastRefresh();
      this.json(res, 201, facility);
    });

    app.patch("/companies/:id", async (req: Request, res: Response) => {
      const user = await this.requirePermission(req, res, "facilities:write");
      if (!user) return;
      if (!this.limitWrite(req, res, user.id)) return;
      const parsed = facilityPatchSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        this.json(res, 400, { error: "invalid_request" });
        return;
      }
      const updates: Record<string, unknown> = {};
      for (const field of FACILITY_FIELDS) {
        const value = (parsed.data as Record<string, unknown>)[field];
        if (value !== undefined) updates[field] = value;
      }
      if (updates.name !== undefined) {
        updates.name = String(updates.name).trim();
        if (!updates.name) {
          this.json(res, 400, { error: "invalid_request" });
          return;
        }
      }
      updates.updatedBy = user.name;
      updates.updatedAt = this.now();
      await this.query("UPDATE app_facilities SET ? WHERE id=?", [
        updates,
        req.params.id,
      ]);
      await this.audit(user.name, "status", "تعديل شركة", req.params.id);
      this.broadcastRefresh();
      this.json(res, 200, { ok: true });
    });

    app.delete("/companies/:id", async (req: Request, res: Response) => {
      const user = await this.requirePermission(req, res, "facilities:delete");
      if (!user) return;
      if (!this.limitWrite(req, res, user.id)) return;
      await this.query("DELETE FROM app_facilities WHERE id=?", [
        req.params.id,
      ]);
      await this.audit(user.name, "status", "حذف شركة", req.params.id);
      this.broadcastRefresh();
      this.json(res, 200, { ok: true });
    });

    app.post("/admin/companies/import", async (req: Request, res: Response) => {
      const user = await this.requirePermission(req, res, "facilities:import");
      if (!user) return;
      if (!this.limitWrite(req, res, user.id)) return;
      const parsed = importSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        this.json(res, 400, { error: "invalid_request" });
        return;
      }
      const mode = parsed.data.mode ?? "upsert";
      let added = 0;
      let updated = 0;
      let skipped = 0;

      if (mode === "replace") {
        await this.query("DELETE FROM app_facilities");
      }

      for (const raw of parsed.data.rows) {
        const row: Record<string, unknown> = {};
        for (const [key, value] of Object.entries(raw ?? {})) {
          const normalizedKey = String(key).replace(/^\uFEFF/, "").trim();
          const lookupKey = normalizedKey
            .toLowerCase()
            .replace(/[\s_-]+/g, "");
          row[ALIASES[normalizedKey] ?? ALIASES[lookupKey] ?? normalizedKey] =
            value;
        }
        const name = String(row.name ?? "").trim();
        if (!name) {
          skipped += 1;
          continue;
        }
        const existing = await this.query<{ id: string }>(
          "SELECT id FROM app_facilities WHERE lower(name)=lower(?) LIMIT 1",
          [name]
        );
        const record = {
          id: existing[0]?.id ?? "fac_" + randomUUID().replace(/-/g, ""),
          name: name.slice(0, 255),
          city: String(row.city ?? "").slice(0, 255),
          sector: String(row.sector ?? "").slice(0, 255),
          priority: String(row.priority ?? "B").slice(0, 20),
          status: String(row.status ?? "new").slice(0, 40),
          contactName: String(row.contactName ?? "").slice(0, 255),
          contactRole: String(row.contactRole ?? "").slice(0, 255),
          mobile: String(row.mobile ?? "").slice(0, 80),
          phone: String(row.phone ?? "").slice(0, 80),
          email: String(row.email ?? "").slice(0, 320),
          website: String(row.website ?? "").slice(0, 500),
          notes: String(row.notes ?? "").slice(0, 20000),
          updatedBy: user.name,
          updatedAt: this.now(),
        };
        if (existing.length > 0) {
          await this.query(
            "UPDATE app_facilities SET ? WHERE id=?",
            [record, record.id]
          );
          updated += 1;
        } else {
          await this.query("INSERT INTO app_facilities SET ?", [record]);
          added += 1;
        }
      }

      await this.audit(
        user.name,
        "status",
        "استيراد شركات",
        "أضيف " + added + "، حُدّث " + updated + "، تم تجاهل " + skipped
      );
      this.broadcastRefresh();
      this.json(res, 200, { added, updated, skipped });
    });

    app.post("/admin/companies/clear", async (req: Request, res: Response) => {
      const user = await this.requirePermission(req, res, "facilities:clear");
      if (!user) return;
      if (!this.limitWrite(req, res, user.id)) return;
      await this.query("DELETE FROM app_facilities");
      await this.audit(
        user.name,
        "status",
        "حذف جميع المنشآت",
        "تم حذف جميع المنشآت الحالية"
      );
      this.broadcastRefresh();
      this.json(res, 200, { ok: true });
    });

    app.get("/admin/users", async (req: Request, res: Response) => {
      const user = await this.requirePermission(req, res, "users:read");
      if (!user) return;
      const users = await this.query(
        "SELECT id,email,name,role,active,created_at FROM app_users ORDER BY name"
      );
      this.json(res, 200, { users });
    });

    app.post("/admin/users", async (req: Request, res: Response) => {
      const user = await this.requirePermission(req, res, "users:write");
      if (!user) return;
      if (!this.limitWrite(req, res, user.id)) return;
      const parsed = userCreateSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        this.json(res, 400, { error: "invalid_request" });
        return;
      }
      const email = parsed.data.email.trim().toLowerCase();
      const name = parsed.data.name.trim();
      if (!email || !name) {
        this.json(res, 400, { error: "name_email_required" });
        return;
      }
      const temporaryPassword = randomBytes(6).toString("base64url");
      await this.query("INSERT INTO app_users VALUES (?,?,?,?,?,?,?)", [
        "usr_" + randomUUID().replace(/-/g, ""),
        email,
        name,
        this.hashPassword(temporaryPassword),
        parsed.data.role ?? "employee",
        1,
        this.now(),
      ]);
      await this.audit(user.name, "status", "إنشاء حساب موظف", email);
      this.json(res, 201, { temporary_password: temporaryPassword });
    });

    app.post(
      "/admin/users/:id/reset-password",
      async (req: Request, res: Response) => {
        const user = await this.requirePermission(req, res, "users:write");
        if (!user) return;
        if (!this.limitWrite(req, res, user.id)) return;
        const temporaryPassword = randomBytes(6).toString("base64url");
        await this.query(
          "UPDATE app_users SET password_hash=? WHERE id=?",
          [this.hashPassword(temporaryPassword), req.params.id]
        );
        await this.audit(
          user.name,
          "status",
          "إعادة تعيين رمز موظف",
          req.params.id
        );
        this.json(res, 200, { temporary_password: temporaryPassword });
      }
    );

    app.patch("/admin/users/:id", async (req: Request, res: Response) => {
      const user = await this.requirePermission(req, res, "users:write");
      if (!user) return;
      if (!this.limitWrite(req, res, user.id)) return;
      const active = req.body?.active ? 1 : 0;
      await this.query("UPDATE app_users SET active=? WHERE id=?", [
        active,
        req.params.id,
      ]);
      if (!active) {
        // A disabled account loses its sessions immediately.
        await this.query(
          "UPDATE app_sessions SET revokedAt=? WHERE userId=? AND revokedAt IS NULL",
          [this.now(), req.params.id]
        );
      }
      await this.audit(user.name, "status", "تحديث حالة حساب", req.params.id);
      this.json(res, 200, { ok: true });
    });

    app.post("/tasks", async (req: Request, res: Response) => {
      const user = await this.requirePermission(req, res, "tasks:write");
      if (!user) return;
      if (!this.limitWrite(req, res, user.id)) return;
      const parsed = taskBodySchema.safeParse(req.body ?? {});
      if (!parsed.success || !parsed.data.title.trim()) {
        this.json(res, 400, { error: "invalid_request" });
        return;
      }
      const body = parsed.data;
      const task = {
        id: body.id ?? "task_" + randomUUID().replace(/-/g, ""),
        title: body.title.trim(),
        facilityId: body.facilityId ?? "",
        facilityName: body.facilityName ?? "",
        due: body.due ?? "",
        priority: body.priority ?? "medium",
        completed: body.completed ? 1 : 0,
        createdBy: user.name,
        createdAt: body.createdAt ?? this.now(),
      };
      await this.query(
        "INSERT INTO app_tasks SET ? ON DUPLICATE KEY UPDATE title=VALUES(title),facilityId=VALUES(facilityId),facilityName=VALUES(facilityName),due=VALUES(due),priority=VALUES(priority),completed=VALUES(completed)",
        [task]
      );
      await this.audit(
        user.name,
        "task",
        task.completed ? "إتمام مهمة" : "إضافة مهمة",
        task.title
      );
      this.broadcastRefresh();
      this.json(res, 200, { ...task, completed: Boolean(task.completed) });
    });

    app.delete("/tasks/:id", async (req: Request, res: Response) => {
      const user = await this.requirePermission(req, res, "tasks:write");
      if (!user) return;
      if (!this.limitWrite(req, res, user.id)) return;
      await this.query("DELETE FROM app_tasks WHERE id=?", [req.params.id]);
      await this.audit(user.name, "task", "حذف مهمة", req.params.id);
      this.broadcastRefresh();
      this.json(res, 200, { ok: true });
    });

    app.post("/logs", async (req: Request, res: Response) => {
      const user = await this.requirePermission(req, res, "logs:write");
      if (!user) return;
      await this.audit(
        user.name,
        String(req.body?.type ?? "status").slice(0, 50),
        String(req.body?.title ?? "نشاط").slice(0, 500),
        String(req.body?.detail ?? "").slice(0, 20000)
      );
      this.broadcastRefresh();
      this.json(res, 201, { ok: true });
    });
  }

  private pruneTickets(): void {
    const now = this.now();
    for (const [ticket, entry] of this.tickets) {
      if (entry.expiresAt < now) this.tickets.delete(ticket);
    }
  }
}

// ------------------------------------------------------------------ wiring

let defaultPool: AlFareeqPool | null = null;
let defaultApi: AlFareeqApi | null = null;

function createDefaultPool(): AlFareeqPool | null {
  if (!process.env.DATABASE_URL) return null;
  return mysql.createPool({
    uri: process.env.DATABASE_URL,
    connectionLimit: 10,
    maxIdle: 5,
    idleTimeout: 240000,
    enableKeepAlive: true,
    keepAliveInitialDelay: 0,
    waitForConnections: true,
    queueLimit: 0,
    charset: "utf8mb4",
  }) as unknown as AlFareeqPool;
}

/** The API instance used by the Express server. */
export function getAlFareeqApi(): AlFareeqApi {
  if (!defaultApi) {
    defaultApi = new AlFareeqApi({
      pool: defaultPool ?? createDefaultPool(),
      config: loadAlFareeqConfig(),
    });
    defaultPool = defaultApi ? defaultPool : null;
  }
  return defaultApi;
}

export async function initAlFareeqTables(): Promise<void> {
  await getAlFareeqApi().initTables();
}

export function registerAlFareeqApi(app: Express): void {
  getAlFareeqApi().register(app);
}
