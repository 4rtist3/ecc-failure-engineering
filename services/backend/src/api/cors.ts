import type { FastifyInstance } from "fastify";
import { sendError } from "./errors.js";

/** Lab-only CORS: reflect a loopback dev origin (vite at 5173, etc.) so the browser DApp can
 * call the API cross-origin. Never reflects a non-localhost origin, so this stays safe to leave
 * on in the lab — a real deployment would front the API behind a same-origin proxy instead. */
const LOOPBACK_ORIGIN = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/;

export function corsLocal(app: FastifyInstance): void {
  app.addHook("onRequest", async (req, reply) => {
    const origin = req.headers.origin;
    const allowed = typeof origin === "string" && LOOPBACK_ORIGIN.test(origin);
    if (allowed) {
      reply.header("Access-Control-Allow-Origin", origin);
      reply.header("Vary", "Origin");
      reply.header("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
      reply.header("Access-Control-Allow-Headers", "content-type, authorization");
      reply.header("Access-Control-Max-Age", "600");
    }
    if (req.method !== "OPTIONS") return;
    // Every preflight is answered here, before routing: an allowed origin gets 204 with the headers above, any
    // other origin (or none at all) a plain 403 — never the 404 of an unmatched route, and never an
    // Access-Control-* header for an origin that was refused (14B-117).
    if (allowed) return reply.code(204).send();
    return sendError(req, reply, 403, "FORBIDDEN", "cross-origin preflight refused");
  });
}
