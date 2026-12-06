import {
  bigint,
  index,
  int,
  mysqlEnum,
  mysqlTable,
  text,
  timestamp,
  tinyint,
  varchar,
} from "drizzle-orm/mysql-core";

/**
 * Core user table backing auth flow.
 * Extend this file with additional tables as your product grows.
 * Columns use camelCase to match both database fields and generated types.
 */
export const users = mysqlTable("users", {
  /**
   * Surrogate primary key. Auto-incremented numeric value managed by the database.
   * Use this for relations between tables.
   */
  id: int("id").autoincrement().primaryKey(),
  /** Manus OAuth identifier (openId) returned from the OAuth callback. Unique per user. */
  openId: varchar("openId", { length: 64 }).notNull().unique(),
  name: text("name"),
  email: varchar("email", { length: 320 }),
  loginMethod: varchar("loginMethod", { length: 64 }),
  role: mysqlEnum("role", ["user", "admin"]).default("user").notNull(),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
  updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  lastSignedIn: timestamp("lastSignedIn").defaultNow().notNull(),
});

export type User = typeof users.$inferSelect;
export type InsertUser = typeof users.$inferInsert;

// ---------------------------------------------------------------------------
// AL FAREEQ domain tables
//
// The dashboard authenticates against app_users (its own accounts with a
// password) while the tables above belong to the platform OAuth flow. The
// runtime bootstrap in server/alfareeqApi.ts creates the same tables when a
// deployment has not applied the migrations yet, so both paths converge.
// ---------------------------------------------------------------------------

export const appUsers = mysqlTable("app_users", {
  id: varchar("id", { length: 80 }).primaryKey(),
  email: varchar("email", { length: 320 }).notNull().unique(),
  name: varchar("name", { length: 255 }).notNull(),
  passwordHash: varchar("password_hash", { length: 255 }).notNull(),
  role: varchar("role", { length: 20 }).notNull().default("employee"),
  active: tinyint("active").notNull().default(1),
  createdAt: bigint("created_at", { mode: "number" }).notNull(),
});

export const appFacilities = mysqlTable(
  "app_facilities",
  {
    id: varchar("id", { length: 80 }).primaryKey(),
    name: varchar("name", { length: 255 }).notNull(),
    city: varchar("city", { length: 255 }),
    sector: varchar("sector", { length: 255 }),
    priority: varchar("priority", { length: 20 }),
    status: varchar("status", { length: 40 }),
    contactName: varchar("contactName", { length: 255 }),
    contactRole: varchar("contactRole", { length: 255 }),
    mobile: varchar("mobile", { length: 80 }),
    phone: varchar("phone", { length: 80 }),
    email: varchar("email", { length: 320 }),
    website: varchar("website", { length: 500 }),
    notes: text("notes"),
    updatedBy: varchar("updatedBy", { length: 255 }),
    updatedAt: bigint("updatedAt", { mode: "number" }).notNull(),
  },
  t => [index("idx_facility_name").on(t.name)],
);

export const appTasks = mysqlTable("app_tasks", {
  id: varchar("id", { length: 80 }).primaryKey(),
  title: varchar("title", { length: 500 }).notNull(),
  facilityId: varchar("facilityId", { length: 80 }),
  facilityName: varchar("facilityName", { length: 255 }),
  due: varchar("due", { length: 100 }),
  priority: varchar("priority", { length: 30 }),
  completed: tinyint("completed").notNull().default(0),
  createdBy: varchar("createdBy", { length: 255 }),
  createdAt: bigint("createdAt", { mode: "number" }).notNull(),
});

export const appLogs = mysqlTable(
  "app_logs",
  {
    id: varchar("id", { length: 80 }).primaryKey(),
    type: varchar("type", { length: 50 }),
    title: varchar("title", { length: 500 }),
    detail: text("detail"),
    actor: varchar("actor", { length: 255 }),
    timestamp: bigint("timestamp", { mode: "number" }).notNull(),
  },
  t => [index("idx_logs_timestamp").on(t.timestamp)],
);

/** Server side sessions: a token is only valid while its row is alive. */
export const appSessions = mysqlTable(
  "app_sessions",
  {
    jti: varchar("jti", { length: 80 }).primaryKey(),
    userId: varchar("userId", { length: 80 }).notNull(),
    createdAt: bigint("createdAt", { mode: "number" }).notNull(),
    expiresAt: bigint("expiresAt", { mode: "number" }).notNull(),
    revokedAt: bigint("revokedAt", { mode: "number" }),
  },
  t => [index("idx_sessions_user").on(t.userId)],
);

export type AppUser = typeof appUsers.$inferSelect;
export type AppFacility = typeof appFacilities.$inferSelect;
export type AppTask = typeof appTasks.$inferSelect;
export type AppLog = typeof appLogs.$inferSelect;
export type AppSession = typeof appSessions.$inferSelect;