import type { FastifyReply, FastifyRequest } from "fastify";

export type ErrorCode = "INVALID_REQUEST" | "ENVELOPE_REJECTED" | "ORDER_REJECTED" | "ORDER_ALREADY_REJECTED" | "RATE_LIMITED" | "NOT_FOUND" | "UNAUTHORIZED" | "FORBIDDEN" | "TEMPORARILY_UNAVAILABLE";

export function sendError(req: FastifyRequest, reply: FastifyReply, status: number, code: ErrorCode, message: string) {
  return reply.status(status).send({ requestId: req.id, code, message });
}
