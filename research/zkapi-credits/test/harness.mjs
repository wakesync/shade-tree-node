// Shared by the two credit selftests: a member's side of a spend, and the check printer.

import { randomBytes } from "node:crypto";
import { buildTicketBook, sessionInitFields } from "../../../packages/node/lib/session-tickets.mjs";
import { buildCreditEnvelope, claimSignal, creditDigest, proveTicket, termOf } from "../lib/credit.mjs";

export function makeChecks() {
  let failures = 0;
  return {
    ok(cond, msg) {
      console.log(`  ${cond ? "ok  " : "FAIL"} ${msg}`);
      if (!cond) failures++;
    },
    failures: () => failures,
  };
}

export function newSession(onion) {
  const book = buildTicketBook(Array.from({ length: 6 }, () => new Uint8Array(randomBytes(32))));
  return sessionInitFields({
    classId: "research-v2",
    gateway: onion,
    nonce: randomBytes(16).toString("hex"),
    commitments: book.commitments,
    ticketBookDigest: book.ticketBookDigest,
  });
}

/// One ticket of `note` ({ secret, tickets }) spent at the node described by `config`.
export async function spend({ config, note, index, leaves, expires, session = newSession(config.onion) }) {
  const digest = creditDigest({ session, expires });
  const ticket = await proveTicket({ ...note, index, leaves, term: termOf(config), x: claimSignal({ ...config, digest }) });
  return buildCreditEnvelope({ ...config, session, expires, ticket });
}
