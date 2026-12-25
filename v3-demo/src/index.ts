// @cealis/v3-demo — public surface.
//
// APPEND-ONLY DISCIPLINE — modules append round + cross-round exports
// below their boundary lines. Foundations: errors, m{1..7}-imports,
// m6-sdk-imports, setup, assert, verify, cli dispatch.

// Error catalog ----------------------------------------------------
export * from "./errors/index.js";

// M-facade re-exports (typed, no inventions) ---------------------
export * as M1 from "./m1-imports.js";
export * as M2 from "./m2-imports.js";
export * as M3 from "./m3-imports.js";
export * as M4 from "./m4-imports.js";
export * as M5 from "./m5-imports.js";
export * as M6 from "./m6-imports.js";
export * as M6SDK from "./m6-sdk-imports.js";
export * as M7 from "./m7-imports.js";

// Setup + assertion primitives + verify wrapper ------------------
export * from "./setup.js";
export * from "./assert.js";
export * from "./verify.js";

// CLI dispatch surface (slots filled in cli.ts) --------
export {
  DEMO_ROUNDS,
  ROUND_DISPATCH,
  dispatch,
  printHelp,
  printVersion,
  type DemoRound,
} from "./cli.js";

// Round 1:
export {
  runRound1,
  synthesizeSigmaBlock,
  synthesizeChainProofs,
  synthesizeRevealAuthorizedEvent,
  bundleJcsCanonicalBytes,
  ROUND1_BUNDLE_15_KEYS,
} from "./rounds/round1.js";
export type { RunRound1Options, Round1Result } from "./rounds/round1.js";

// Round 2 + Round 2b:
export {
  runRound2,
  makeDefaultRound2Dependencies,
  makeInMemoryG4Phase1MockSpy,
  makeCombinerSpy,
  makeChainEventLog,
  makeInMemoryRound2ChainClient,
  assertRound2AbsenceOfEventOnChain,
} from "./rounds/round2.js";
export type {
  Round2Result,
  Round2Dependencies,
  Round2ContractAddresses,
  Round2Fixture,
  ShredChainState,
  G4Phase1MockSpy,
  CombinerSpy,
  ChainEventLog,
  ChainLoggedEvent,
} from "./rounds/round2.js";

export {
  runRound2b,
  makeDefaultRound2bDependencies,
  makeG4RefusalMockSpy,
  makeCombinerInvocationSpy,
  simulateCombinerFailClosedOnRefusal,
  invokeCombineAndDecrypt,
  verifyRecipientRefusalPayload,
} from "./rounds/round2b.js";
export type {
  Round2bResult,
  Round2bDependencies,
  G4RefusalMockSpy,
  CombinerInvocationSpy,
  WebhookEventCapture,
  RecipientVerifyResult,
} from "./rounds/round2b.js";

// Round 3:

// Cross-round:
