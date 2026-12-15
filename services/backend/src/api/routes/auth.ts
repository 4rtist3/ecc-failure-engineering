import type { FastifyInstance } from "fastify";
import { recoverMessageAddress } from "viem";
import { challengeMessage, type ChallengeStore } from "../../auth/challenge.js";
import { issueToken } from "../../auth/token.js";
import type { AuthDeps } from "../../auth/verify.js";
import { isAddress } from "../../util/uint.js";
import { sendError } from "../errors.js";

export function authRoutes(app: FastifyInstance, store: ChallengeStore, auth: AuthDeps) {
  app.post("/auth/challenge", async (req, reply) => {
    const { address } = (req.body ?? {}) as { address?: unknown };
    if (!isAddress(address)) return sendError(req, reply, 400, "INVALID_REQUEST", "address must be 0x + 40 hex");
    const c = await store.issue(address, auth.now());
    return { nonce: c.nonce, exp: c.exp };
  });

  app.post("/auth/token", async (req, reply) => {
    const { address, signature } = (req.body ?? {}) as { address?: unknown; signature?: unknown };
    if (!isAddress(address) || typeof signature !== "string" || !/^0x[0-9a-fA-F]{130}$/.test(signature)) {
      return sendError(req, reply, 400, "INVALID_REQUEST", "address and 65-byte signature required");
    }
    const now = auth.now();
    const c = await store.peek(address, now);
    const bad = () => sendError(req, reply, 401, "UNAUTHORIZED", "challenge or signature invalid");
    if (!c) return bad();
    let who: string;
    try {
      who = await recoverMessageAddress({ message: challengeMessage(address, c), signature: signature as `0x${string}` });
    } catch {
      return bad();
    }
    if (who.toLowerCase() !== address.toLowerCase()) return bad(); // a bad signature does not burn the victim's challenge
    if (!(await store.consume(address, c.nonce, now))) return bad(); // single use
    return { token: await issueToken(auth.ring, address, now) };
  });
}
