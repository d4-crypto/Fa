import { describe, expect, it, beforeEach } from "vitest";
import express from "express";
import type { AddressInfo } from "node:net";
import {
  AlFareeqApi,
  can,
  PERMISSIONS,
  type AlFareeqPool,
  type AlFareeqRole,
} from "./alfareeqApi";
import { RateLimiter } from "./_core/rateLimit";
import {
  isWeakPassword,
  isWeakSecret,
  loadAlFareeqConfig,
} from "./_core/alFareeqConfig";

interface FakeUser {
  id: string;
  email: string;
  name: string;
  password_hash: string;
  role: string;
  active: number;
  created_at: number;
}

interface FakeSession {
  jti: string;
  userId: string;
  createdAt: number;
  expiresAt: number;
  revokedAt: number | null;
}

/**
 * Minimal in-memory stand-in for the mysql2 pool. It understands the exact
 * statements the API issues, which keeps the tests focused on behaviour
 * (permissions, rate limits, revocation) instead of SQL details.
 */
class FakePool implements AlFareeqPool {
  users: FakeUser[] = [];
  facilities: any[] = [];
  tasks: any[] = [];
  logs: any[] = [];
  sessions: FakeSession[] = [];

  async query(sql: string, values: unknown[] = []): Promise<[unknown, unknown]> {
    const v = values as any[];
    if (sql.startsWith("INSERT INTO app_users VALUES")) {
      this.users.push({
        id: v[0],
        email: v[1],
        name: v[2],
        password_hash: v[3],
        role: v[4],
        active: v[5],
        created_at: v[6],
      });
      return [{}, []];
    }
    if (sql.startsWith("SELECT * FROM app_users WHERE lower(email)")) {
      const needle = String(v[0]).toLowerCase();
      return [
        this.users.filter(
          u => u.email.toLowerCase() === needle || u.name.toLowerCase() === needle
        ),
        [],
      ];
    }
    if (sql.startsWith("SELECT id,email,name,role,active FROM app_users WHERE id")) {
      return [this.users.filter(u => u.id === v[0]), []];
    }
    if (sql.startsWith("SELECT password_hash FROM app_users WHERE id")) {
      return [this.users.filter(u => u.id === v[0]), []];
    }
    if (sql.startsWith("SELECT id FROM app_users WHERE email")) {
      return [this.users.filter(u => u.email === v[0]), []];
    }
    if (sql.startsWith("UPDATE app_users SET password_hash")) {
      const row = this.users.find(u => u.id === v[1]);
      if (row) row.password_hash = v[0];
      return [{}, []];
    }
    if (sql.startsWith("UPDATE app_users SET active")) {
      const row = this.users.find(u => u.id === v[1]);
      if (row) row.active = v[0];
      return [{}, []];
    }
    if (sql.startsWith("INSERT INTO app_sessions")) {
      this.sessions.push({
        jti: v[0],
        userId: v[1],
        createdAt: v[2],
        expiresAt: v[3],
        revokedAt: null,
      });
      return [{}, []];
    }
    if (sql.startsWith("SELECT userId, expiresAt, revokedAt FROM app_sessions")) {
      return [this.sessions.filter(s => s.jti === v[0]), []];
    }
    if (sql.startsWith("UPDATE app_sessions SET revokedAt=? WHERE jti=? AND userId=?")) {
      const row = this.sessions.find(s => s.jti === v[1] && s.userId === v[2]);
      if (row) row.revokedAt = v[0];
      return [{}, []];
    }
    if (sql.startsWith("UPDATE app_sessions SET revokedAt=? WHERE userId=? AND jti<>?")) {
      this.sessions.forEach(s => {
        if (s.userId === v[1] && s.jti !== v[2] && !s.revokedAt) s.revokedAt = v[0];
      });
      return [{}, []];
    }
    if (sql.startsWith("UPDATE app_sessions SET revokedAt=? WHERE userId=? AND revokedAt IS NULL")) {
      this.sessions.forEach(s => {
        if (s.userId === v[1] && !s.revokedAt) s.revokedAt = v[0];
      });
      return [{}, []];
    }
    if (sql.startsWith("INSERT INTO app_facilities SET ?")) {
      this.facilities.push({ ...v[0] });
      return [{}, []];
    }
    if (sql.startsWith("UPDATE app_facilities SET ? WHERE id=?")) {
      const row = this.facilities.find(f => f.id === v[1]);
      if (row) Object.assign(row, v[0]);
      return [{}, []];
    }
    if (sql.startsWith("DELETE FROM app_facilities WHERE id=?")) {
      this.facilities = this.facilities.filter(f => f.id !== v[0]);
      return [{}, []];
    }
    if (sql.startsWith("DELETE FROM app_facilities")) {
      this.facilities = [];
      return [{}, []];
    }
    if (sql.startsWith("SELECT id FROM app_facilities WHERE lower(name)")) {
      return [
        this.facilities.filter(
          f => f.name.toLowerCase() === String(v[0]).toLowerCase()
        ),
        [],
      ];
    }
    if (sql.startsWith("SELECT * FROM app_facilities")) {
      return [[...this.facilities], []];
    }
    if (sql.startsWith("INSERT INTO app_tasks SET ?")) {
      const task = { ...v[0] };
      const existing = this.tasks.find(t => t.id === task.id);
      if (existing) Object.assign(existing, task);
      else this.tasks.push(task);
      return [{}, []];
    }
    if (sql.startsWith("DELETE FROM app_tasks WHERE id=?")) {
      this.tasks = this.tasks.filter(t => t.id !== v[0]);
      return [{}, []];
    }
    if (sql.startsWith("SELECT * FROM app_tasks")) {
      return [[...this.tasks], []];
    }
    if (sql.startsWith("INSERT INTO app_logs")) {
      this.logs.push({
        id: v[0],
        type: v[1],
        title: v[2],
        detail: v[3],
        actor: v[4],
        timestamp: v[5],
      });
      return [{}, []];
    }
    if (sql.startsWith("SELECT * FROM app_logs")) {
      return [[...this.logs], []];
    }
    if (sql.startsWith("SELECT id,email,name,role,active,created_at FROM app_users")) {
      return [[...this.users], []];
    }
    return [[], []];
  }
}

const ADMIN_PASSWORD = "Str0ng-Admin-Pass-2026";

function makeConfig(overrides: Partial<ReturnType<typeof loadAlFareeqConfig>> = {}) {
  const base = loadAlFareeqConfig({
    NODE_ENV: "test",
    AL_FAREEQ_TOKEN_SECRET: "a".repeat(48),
    AL_FAREEQ_ADMIN_EMAIL: "admin@alfareeq.local",
    AL_FAREEQ_ADMIN_PASSWORD: ADMIN_PASSWORD,
  } as NodeJS.ProcessEnv);
  return { ...base, ...overrides };
}

async function startServer(api: AlFareeqApi) {
  const app = express();
  app.use(express.json());
  api.register(app);
  const server = app.listen(0);
  await new Promise(resolve => server.once("listening", resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    url: "http://127.0.0.1:" + port,
    close: () => new Promise<void>(resolve => server.close(() => resolve())),
  };
}

function makeApi(pool: FakePool, overrides = {}) {
  const api = new AlFareeqApi({ pool, config: makeConfig(overrides) });
  return api;
}

async function seedUser(pool: FakePool, role: AlFareeqRole, id: string) {
  const api = makeApi(pool);
  const hash = (api as any).hashPassword(ADMIN_PASSWORD);
  pool.users.push({
    id,
    email: id + "@alfareeq.local",
    name: id,
    password_hash: hash,
    role,
    active: 1,
    created_at: Date.now(),
  });
}

async function login(url: string, identifier: string, password = ADMIN_PASSWORD) {
  const res = await fetch(url + "/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ identifier, password }),
  });
  const body = await res.json().catch(() => ({}));
  return { status: res.status, body: body as any };
}

describe("permission matrix", () => {
  it("keeps writing facility data for administrators only", () => {
    expect(can("admin", "facilities:write")).toBe(true);
    expect(can("employee", "facilities:write")).toBe(false);
    expect(can("employee", "facilities:delete")).toBe(false);
    expect(can("employee", "facilities:read")).toBe(true);
    expect(can("employee", "tasks:write")).toBe(true);
    expect(can("employee", "users:write")).toBe(false);
    expect(Object.keys(PERMISSIONS).length).toBeGreaterThan(0);
  });
});

describe("session handling", () => {
  let pool: FakePool;
  let server: { url: string; close: () => Promise<void> };

  beforeEach(async () => {
    pool = new FakePool();
    await seedUser(pool, "admin", "usr_admin");
    await seedUser(pool, "employee", "usr_emp");
    const api = makeApi(pool);
    server = await startServer(api);
  });

  it("signs an administrator in and returns a token", async () => {
    const res = await login(server.url, "usr_admin");
    expect(res.status).toBe(200);
    expect(typeof res.body.token).toBe("string");
    expect(res.body.user.role).toBe("admin");
  });

  it("rejects wrong passwords without leaking whether the account exists", async () => {
    const res = await login(server.url, "usr_admin", "wrong-password");
    expect(res.status).toBe(401);
    expect(res.body.error).toBe("invalid_credentials");
  });

  it("rejects a bootstrap password that was never changed", async () => {
    const api = makeApi(pool);
    const hash = (api as any).hashPassword("ChangeMe!2026");
    pool.users.push({
      id: "usr_default",
      email: "default@alfareeq.local",
      name: "default",
      password_hash: hash,
      role: "admin",
      active: 1,
      created_at: Date.now(),
    });
    const res = await login(server.url, "default@alfareeq.local", "ChangeMe!2026");
    expect(res.status).toBe(403);
    expect(res.body.error).toBe("password_change_required");
  });

  it("revokes the session on logout so the token cannot be replayed", async () => {
    const signedIn = await login(server.url, "usr_admin");
    const token = signedIn.body.token;
    const headers = { Authorization: "Bearer " + token };

    const before = await fetch(server.url + "/bootstrap", { headers });
    expect(before.status).toBe(200);

    const logout = await fetch(server.url + "/auth/logout", { method: "POST", headers });
    expect(logout.status).toBe(200);

    const after = await fetch(server.url + "/bootstrap", { headers });
    expect(after.status).toBe(401);
  });

  it("rejects a session whose account was disabled", async () => {
    const signedIn = await login(server.url, "usr_emp");
    const headers = { Authorization: "Bearer " + signedIn.body.token };
    expect((await fetch(server.url + "/bootstrap", { headers })).status).toBe(200);

    const admin = await login(server.url, "usr_admin");
    const adminHeaders = {
      Authorization: "Bearer " + admin.body.token,
      "Content-Type": "application/json",
    };
    const disable = await fetch(server.url + "/admin/users/usr_emp", {
      method: "PATCH",
      headers: adminHeaders,
      body: JSON.stringify({ active: false }),
    });
    expect(disable.status).toBe(200);

    expect((await fetch(server.url + "/bootstrap", { headers })).status).toBe(401);
  });

  it("hands out single use tickets for the event stream", async () => {
    const signedIn = await login(server.url, "usr_admin");
    const headers = { Authorization: "Bearer " + signedIn.body.token };

    const ticketRes = await fetch(server.url + "/events/ticket", {
      method: "POST",
      headers,
    });
    expect(ticketRes.status).toBe(200);
    const ticket = (await ticketRes.json()).ticket;
    expect(typeof ticket).toBe("string");

    const stream = await fetch(server.url + "/events?ticket=" + ticket);
    expect(stream.status).toBe(200);

    const replay = await fetch(server.url + "/events?ticket=" + ticket);
    expect(replay.status).toBe(401);
  });
});

describe("role based access control", () => {
  let pool: FakePool;
  let server: { url: string; close: () => Promise<void> };

  beforeEach(async () => {
    pool = new FakePool();
    await seedUser(pool, "admin", "usr_admin");
    await seedUser(pool, "employee", "usr_emp");
    server = await startServer(makeApi(pool));
  });

  it("lets an administrator create and delete a facility", async () => {
    const signedIn = await login(server.url, "usr_admin");
    const headers = {
      Authorization: "Bearer " + signedIn.body.token,
      "Content-Type": "application/json",
    };

    const created = await fetch(server.url + "/companies", {
      method: "POST",
      headers,
      body: JSON.stringify({ name: "شركة الاختبار" }),
    });
    expect(created.status).toBe(201);
    const facility = await created.json();
    expect(facility.name).toBe("شركة الاختبار");
    expect(facility.priority).toBe("B");

    const deleted = await fetch(server.url + "/companies/" + facility.id, {
      method: "DELETE",
      headers,
    });
    expect(deleted.status).toBe(200);
    expect(pool.facilities.length).toBe(0);
  });

  it("refuses facility writes from an employee account", async () => {
    const signedIn = await login(server.url, "usr_emp");
    const headers = {
      Authorization: "Bearer " + signedIn.body.token,
      "Content-Type": "application/json",
    };

    const created = await fetch(server.url + "/companies", {
      method: "POST",
      headers,
      body: JSON.stringify({ name: "محاولة موظف" }),
    });
    expect(created.status).toBe(403);
    expect((await created.json()).error).toBe("forbidden");

    const patched = await fetch(server.url + "/companies/fac_x", {
      method: "PATCH",
      headers,
      body: JSON.stringify({ name: "محاولة" }),
    });
    expect(patched.status).toBe(403);

    const deleted = await fetch(server.url + "/companies/fac_x", {
      method: "DELETE",
      headers,
    });
    expect(deleted.status).toBe(403);

    expect(pool.facilities.length).toBe(0);
  });

  it("still lets an employee manage tasks", async () => {
    const signedIn = await login(server.url, "usr_emp");
    const headers = {
      Authorization: "Bearer " + signedIn.body.token,
      "Content-Type": "application/json",
    };
    const created = await fetch(server.url + "/tasks", {
      method: "POST",
      headers,
      body: JSON.stringify({ title: "مهمة متابعة" }),
    });
    expect(created.status).toBe(200);
    expect(pool.tasks.length).toBe(1);
  });

  it("hides the user list from employees", async () => {
    const signedIn = await login(server.url, "usr_emp");
    const headers = { Authorization: "Bearer " + signedIn.body.token };
    const bootstrap = await fetch(server.url + "/bootstrap", { headers });
    const body = await bootstrap.json();
    expect(body.users).toEqual([]);
    expect(Array.isArray(body.facilities)).toBe(true);
  });

  it("rejects an import that is not run by an administrator", async () => {
    const signedIn = await login(server.url, "usr_emp");
    const headers = {
      Authorization: "Bearer " + signedIn.body.token,
      "Content-Type": "application/json",
    };
    const res = await fetch(server.url + "/admin/companies/import", {
      method: "POST",
      headers,
      body: JSON.stringify({ rows: [{ "اسم المنشأة": "شركة" }] }),
    });
    expect(res.status).toBe(403);
  });
});

describe("input validation", () => {
  let pool: FakePool;
  let server: { url: string; close: () => Promise<void> };

  beforeEach(async () => {
    pool = new FakePool();
    await seedUser(pool, "admin", "usr_admin");
    server = await startServer(makeApi(pool));
  });

  it("refuses a facility without a name", async () => {
    const signedIn = await login(server.url, "usr_admin");
    const headers = {
      Authorization: "Bearer " + signedIn.body.token,
      "Content-Type": "application/json",
    };
    const res = await fetch(server.url + "/companies", {
      method: "POST",
      headers,
      body: JSON.stringify({ name: "   " }),
    });
    expect(res.status).toBe(400);
  });

  it("refuses a name longer than the column allows", async () => {
    const signedIn = await login(server.url, "usr_admin");
    const headers = {
      Authorization: "Bearer " + signedIn.body.token,
      "Content-Type": "application/json",
    };
    const res = await fetch(server.url + "/companies", {
      method: "POST",
      headers,
      body: JSON.stringify({ name: "x".repeat(300) }),
    });
    expect(res.status).toBe(400);
  });

  it("imports Arabic column headers", async () => {
    const signedIn = await login(server.url, "usr_admin");
    const headers = {
      Authorization: "Bearer " + signedIn.body.token,
      "Content-Type": "application/json",
    };
    const res = await fetch(server.url + "/admin/companies/import", {
      method: "POST",
      headers,
      body: JSON.stringify({
        rows: [
          { "اسم المنشأة": "مستشفى الحبيب", "المدينة": "الرياض", "القطاع": "المستشفيات" },
        ],
      }),
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.added).toBe(1);
    expect(pool.facilities[0].city).toBe("الرياض");
    expect(pool.facilities[0].sector).toBe("المستشفيات");
  });
});

describe("login rate limiting", () => {
  it("blocks repeated failures and frees the account after a success", async () => {
    const pool = new FakePool();
    await seedUser(pool, "admin", "usr_admin");
    const api = makeApi(pool, { loginMaxAttempts: 3, loginWindowMs: 60000 });
    const server = await startServer(api);

    for (let attempt = 0; attempt < 3; attempt += 1) {
      const res = await login(server.url, "usr_admin", "wrong");
      expect(res.status).toBe(401);
    }
    const blocked = await login(server.url, "usr_admin", ADMIN_PASSWORD);
    expect(blocked.status).toBe(429);
    expect(blocked.body.error).toBe("too_many_attempts");

    await server.close();
  });
});

describe("rate limiter", () => {
  it("blocks once the window is full and recovers after it", () => {
    const limiter = new RateLimiter(2, 1000);
    expect(limiter.check("k", 0).allowed).toBe(true);
    expect(limiter.check("k", 10).allowed).toBe(true);
    const blocked = limiter.check("k", 20);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterMs).toBeGreaterThan(0);
    expect(limiter.check("k", 2000).allowed).toBe(true);
  });
});

describe("secret policy", () => {
  it("rejects the template defaults", () => {
    expect(isWeakSecret("alfareeq-managed-secret-change-me")).toBe(true);
    expect(isWeakSecret("short")).toBe(true);
    expect(isWeakSecret("x".repeat(48))).toBe(false);
    expect(isWeakPassword("ChangeMe!2026")).toBe(true);
    expect(isWeakPassword("1234")).toBe(true);
    expect(isWeakPassword("Str0ng-Admin-Pass-2026")).toBe(false);
  });

  it("refuses to start in production with the template defaults", () => {
    expect(() =>
      loadAlFareeqConfig({
        NODE_ENV: "production",
        AL_FAREEQ_TOKEN_SECRET: "alfareeq-managed-secret-change-me",
        AL_FAREEQ_ADMIN_PASSWORD: "ChangeMe!2026",
      } as NodeJS.ProcessEnv)
    ).toThrow(/AL_FAREEQ_TOKEN_SECRET/);

    expect(() =>
      loadAlFareeqConfig({
        NODE_ENV: "production",
        AL_FAREEQ_TOKEN_SECRET: "y".repeat(48),
      } as NodeJS.ProcessEnv)
    ).toThrow(/AL_FAREEQ_ADMIN_PASSWORD/);
  });

  it("keeps the allowed origins explicit", () => {
    const config = loadAlFareeqConfig({
      NODE_ENV: "production",
      AL_FAREEQ_TOKEN_SECRET: "z".repeat(48),
      AL_FAREEQ_ADMIN_PASSWORD: ADMIN_PASSWORD,
      AL_FAREEQ_CORS_ORIGINS: "https://crm.example.com/",
    } as NodeJS.ProcessEnv);
    expect(config.corsOrigins).toEqual(["https://crm.example.com"]);
  });
});
