import "dotenv/config";
import express from "express";
import { createServer } from "http";
import { createExpressMiddleware } from "@trpc/server/adapters/express";
import { registerOAuthRoutes } from "./oauth";
import { publicPlatformScript } from "./publicConfig";
import { appRouter } from "../routers";
import { createContext } from "./context";
import { serveStatic, setupVite } from "./vite";
import {
  getAlFareeqApi,
  initAlFareeqTables,
  registerAlFareeqApi,
} from "../alfareeqApi";
import { createCorsMiddleware } from "./cors";

/**
 * Content Security Policy for the dashboard.
 *
 * The dashboard loads Tailwind, Chart.js, SheetJS, Phosphor icons and the
 * Rubik font from CDNs, so those origins are pinned explicitly instead of
 * allowing every host.
 */
const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com https://cdn.jsdelivr.net https://unpkg.com",
  "style-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://fonts.googleapis.com",
  "font-src 'self' data: https://fonts.gstatic.com https://unpkg.com",
  "img-src 'self' data: blob:",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "object-src 'none'",
].join("; ");

function securityHeaders() {
  return (_req: express.Request, res: express.Response, next: express.NextFunction) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Content-Security-Policy", CONTENT_SECURITY_POLICY);
    next();
  };
}

async function startServer() {
  const app = express();
  const server = createServer(app);

  // Only proxies running on this host may set X-Forwarded-For, so the login
  // rate limiter cannot be bypassed by a forged header.
  app.set("trust proxy", process.env.AL_FAREEQ_TRUST_PROXY ?? "loopback");

  app.use(securityHeaders());

  const api = getAlFareeqApi();
  app.use(createCorsMiddleware(api.config.corsOrigins));

  app.use(express.json({ limit: "10mb" }));
  app.use(express.urlencoded({ limit: "10mb", extended: true }));
  app.get("/api/health", (_req, res) => res.json({ status: "ok" }));
  app.get("/api/platform/config.js", (_req, res) => {
    res.set("Cache-Control", "no-store").type("application/javascript").send(publicPlatformScript());
  });
  await initAlFareeqTables();
  registerAlFareeqApi(app);
  registerOAuthRoutes(app);
  // tRPC API
  app.use(
    "/api/trpc",
    createExpressMiddleware({
      router: appRouter,
      createContext,
    })
  );
  // development mode uses Vite, production mode uses static files
  if (process.env.NODE_ENV === "development") {
    await setupVite(app, server);
  } else {
    serveStatic(app);
  }

  const port = Number(process.env.PORT || "3000");
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid PORT");
  server.on("error", error => { console.error("Server failed:", error.message); process.exit(1); });
  server.listen(port, "0.0.0.0", () => console.log(`Server listening on port ${port}`));
}

startServer().catch(error => {
  console.error("Server failed to start:", error instanceof Error ? error.message : error);
  process.exit(1);
});
