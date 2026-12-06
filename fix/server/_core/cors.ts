/**
 * Cross-origin policy for the AL FAREEQ API.
 *
 * The template reflected any Origin header back to the caller. The dashboard
 * is served from the same origin as the API, so no CORS header is needed at
 * all; extra origins have to be listed explicitly in AL_FAREEQ_CORS_ORIGINS.
 */
import type { RequestHandler } from "express";

function normalize(origin: string): string {
  return origin.trim().replace(/\/+$/, "").toLowerCase();
}

export function createCorsMiddleware(allowedOrigins: string[]): RequestHandler {
  const allowed = new Set(allowedOrigins.map(normalize));

  return (req, res, next) => {
    const origin = req.headers.origin;
    const isAllowed = typeof origin === "string" && allowed.has(normalize(origin));

    if (isAllowed) {
      res.setHeader("Access-Control-Allow-Origin", origin as string);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Credentials", "true");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
      res.setHeader(
        "Access-Control-Allow-Methods",
        "GET, POST, PATCH, DELETE, OPTIONS"
      );
      res.setHeader("Access-Control-Max-Age", "600");
    }

    if (req.method === "OPTIONS") {
      if (!isAllowed) {
        res.status(403).json({ error: "origin_not_allowed" });
        return;
      }
      res.status(204).end();
      return;
    }

    next();
  };
}
