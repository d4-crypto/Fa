/**
 * Development smoke server: runs the dashboard and the API against an
 * in-memory database so the interface can be exercised without MySQL.
 * Not part of the shipped application.
 */
import { pbkdf2Sync, randomBytes } from "node:crypto";
import express from "express";
import path from "node:path";
import { AlFareeqApi, type AlFareeqPool } from "../server/alfareeqApi";
import { loadAlFareeqConfig } from "../server/_core/alFareeqConfig";

const ADMIN_PASSWORD = "Smoke-Test-Pass-2026";

function hashPassword(password: string, salt = randomBytes(16)): string {
  const digest = pbkdf2Sync(password, salt, 180000, 32, "sha256");
  return salt.toString("base64url") + "." + digest.toString("base64url");
}

const users: any[] = [
  {
    id: "usr_admin",
    email: "admin@alfareeq.local",
    name: "مدير النظام",
    password_hash: hashPassword(ADMIN_PASSWORD),
    role: "admin",
    active: 1,
    created_at: Date.now(),
  },
  {
    id: "usr_emp",
    email: "emp@alfareeq.local",
    name: "موظف ميداني",
    password_hash: hashPassword(ADMIN_PASSWORD),
    role: "employee",
    active: 1,
    created_at: Date.now(),
  },
];

const facilities: any[] = [];
const tasks: any[] = [];
const logs: any[] = [];
const sessions: any[] = [];

const pool: AlFareeqPool = {
  async query(sql: string, values: unknown[] = []): Promise<[unknown, unknown]> {
    const v = values as any[];
    if (sql.startsWith("SELECT * FROM app_users WHERE lower(email)")) {
      const needle = String(v[0]).toLowerCase();
      return [users.filter(u => u.email.toLowerCase() === needle || u.name.toLowerCase() === needle), []];
    }
    if (sql.startsWith("SELECT id,email,name,role,active FROM app_users WHERE id")) {
      return [users.filter(u => u.id === v[0]), []];
    }
    if (sql.startsWith("SELECT password_hash FROM app_users WHERE id")) {
      return [users.filter(u => u.id === v[0]), []];
    }
    if (sql.startsWith("UPDATE app_users SET active")) {
      const row = users.find(u => u.id === v[1]);
      if (row) row.active = v[0];
      return [{}, []];
    }
    if (sql.startsWith("INSERT INTO app_sessions")) {
      sessions.push({ jti: v[0], userId: v[1], createdAt: v[2], expiresAt: v[3], revokedAt: null });
      return [{}, []];
    }
    if (sql.startsWith("SELECT userId, expiresAt, revokedAt FROM app_sessions")) {
      return [sessions.filter(s => s.jti === v[0]), []];
    }
    if (sql.startsWith("UPDATE app_sessions SET revokedAt=? WHERE jti=? AND userId=?")) {
      const row = sessions.find(s => s.jti === v[1]);
      if (row) row.revokedAt = v[0];
      return [{}, []];
    }
    if (sql.startsWith("UPDATE app_sessions SET revokedAt=? WHERE userId=? AND jti<>?")) {
      sessions.forEach(s => { if (s.userId === v[1] && s.jti !== v[2] && !s.revokedAt) s.revokedAt = v[0]; });
      return [{}, []];
    }
    if (sql.startsWith("UPDATE app_sessions SET revokedAt=? WHERE userId=? AND revokedAt IS NULL")) {
      sessions.forEach(s => { if (s.userId === v[1] && !s.revokedAt) s.revokedAt = v[0]; });
      return [{}, []];
    }
    if (sql.startsWith("INSERT INTO app_facilities SET ?")) {
      facilities.push({ ...v[0] });
      return [{}, []];
    }
    if (sql.startsWith("UPDATE app_facilities SET ? WHERE id=?")) {
      const row = facilities.find(f => f.id === v[1]);
      if (row) Object.assign(row, v[0]);
      return [{}, []];
    }
    if (sql.startsWith("DELETE FROM app_facilities WHERE id=?")) {
      const index = facilities.findIndex(f => f.id === v[0]);
      if (index >= 0) facilities.splice(index, 1);
      return [{}, []];
    }
    if (sql.startsWith("SELECT id FROM app_facilities WHERE lower(name)")) {
      return [facilities.filter(f => f.name.toLowerCase() === String(v[0]).toLowerCase()), []];
    }
    if (sql.startsWith("SELECT * FROM app_facilities")) {
      return [[...facilities], []];
    }
    if (sql.startsWith("INSERT INTO app_tasks SET ?")) {
      const task = { ...v[0] };
      const existing = tasks.find(t => t.id === task.id);
      if (existing) Object.assign(existing, task);
      else tasks.push(task);
      return [{}, []];
    }
    if (sql.startsWith("DELETE FROM app_tasks WHERE id=?")) {
      const index = tasks.findIndex(t => t.id === v[0]);
      if (index >= 0) tasks.splice(index, 1);
      return [{}, []];
    }
    if (sql.startsWith("SELECT * FROM app_tasks")) {
      return [[...tasks], []];
    }
    if (sql.startsWith("INSERT INTO app_logs")) {
      logs.push({ id: v[0], type: v[1], title: v[2], detail: v[3], actor: v[4], timestamp: v[5] });
      return [{}, []];
    }
    if (sql.startsWith("SELECT * FROM app_logs")) {
      return [[...logs], []];
    }
    if (sql.startsWith("SELECT id,email,name,role,active,created_at FROM app_users")) {
      return [[...users], []];
    }
    return [[], []];
  },
};

const config = loadAlFareeqConfig({
  NODE_ENV: "development",
  AL_FAREEQ_TOKEN_SECRET: "smoke-test-secret-that-is-long-enough-123456",
  AL_FAREEQ_ADMIN_EMAIL: "admin@alfareeq.local",
  AL_FAREEQ_ADMIN_PASSWORD: ADMIN_PASSWORD,
} as NodeJS.ProcessEnv);

const app = express();
app.use(express.json());
new AlFareeqApi({ pool, config }).register(app);
app.use(express.static(path.resolve(import.meta.dirname, "..", "client", "public")));
app.use(express.static(path.resolve(import.meta.dirname, "..", "client")));
app.get("/AlFareeq_Admin_Dashboard.html", (_req, res) => {
  res.sendFile(path.resolve(import.meta.dirname, "..", "client", "index.html"));
});

const port = Number(process.env.SMOKE_PORT ?? 8099);
app.listen(port, "127.0.0.1", () => {
  console.log("smoke server on http://127.0.0.1:" + port);
  console.log("admin login: admin@alfareeq.local / " + ADMIN_PASSWORD);
});
