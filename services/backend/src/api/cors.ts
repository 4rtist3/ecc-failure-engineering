import type { FastifyInstance } from "fastify";

/** Lab-only CORS: reflect a loopback dev origin (vite at 5173, etc.) so the browser DApp can
 * call the API cross-origin. Never reflects a non-localhost origin, so this stays safe to leave
 * on in the lab — a real deployment would front the API behind a same-origin proxy instead. */
const LOOPBACK_ORIGIN = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/;

export function corsLocal(app: FastifyInstance): void {
  app.addHook("onRequest", async (req, reply) => {
    const origin = req.headers.origin;
    if (!origin || !LOOPBACK_ORIGIN.test(origin)) return;
    reply.header("Access-Control-Allow-Origin", origin);
    reply.header("Vary", "Origin");
    reply.header("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
    reply.header("Access-Control-Allow-Headers", "content-type, authorization");
    reply.header("Access-Control-Max-Age", "600");
    if (req.method === "OPTIONS") {
      await reply.code(204).send();
    }
  });
}
