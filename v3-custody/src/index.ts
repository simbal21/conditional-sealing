// @cealis/v3-custody — public surface.
//
// APPEND-ONLY DISCIPLINE.
// New exports go below their section boundary.
// Foundations: m1-imports, types, errors, redaction, refusal, chain,
// adapters interface, access-structure helpers.

// M1 re-export facade.
export * from "./m1-imports.js";

// Typed registry / σ-bundle / access-structure shapes.
export * from "./types/index.js";

// Operational error catalog (37 codes).
export * from "./errors.js";

// Abstract adapter interface.
export * from "./adapters/index.js";

// Chain-read SDK (at-commit-block discipline).
export * from "./chain/index.js";

// Redaction + zeroize + log-sanitize.
export * from "./redaction/index.js";

// Refusal-code helpers (10-code enum runtime guard).
export * from "./refusal/index.js";

// Access-structure profile decode helper.
export * from "./access-structure/index.js";

// G3-drand + g3-dcipher:
export { createDrandAdapter } from "./g3-drand/index.js";
export type { DrandAdapter, DrandAdapterConfig, DrandRequestExtras, DrandPrepareExtras } from "./g3-drand/index.js";
export { createDcipherAdapter } from "./g3-dcipher/index.js";
export type { DcipherAdapter, DcipherRequestExtras, DcipherPrepareExtras } from "./g3-dcipher/index.js";
export { dispatchG3, readG3Choice } from "./g3-dispatch/index.js";
export type { G3Adapters, G3Choice, G3DispatchOperation, G3DispatchResult } from "./g3-dispatch/index.js";

// G2-lit:
export { createLitAdapter } from "./g2-lit/index.js";
export type { LitAdapterConfig, LitRequestExtras, LitPrepareExtras } from "./g2-lit/index.js";

// G4-phase1 + g4-phase2 + g4-shared:
export { G4Phase1Adapter } from "./g4-phase1/adapter.js";
export type { G4Phase1AdapterConfig } from "./g4-phase1/adapter.js";
export { G4Phase2Adapter } from "./g4-phase2/adapter.js";
export type { G4Phase2RequestExtras, G4Phase2PrepareExtras } from "./g4-phase2/adapter.js";
export { G4Phase } from "./g4-shared/index.js";

// Orchestrator-facing daemon
// transport + refusal-claim verifier so v3-api can consume them as a public surface.
export { MtlsHttpsTransport } from "./g4-phase1/mtls-https-transport.js";
export type { MtlsHttpsTransportConfig } from "./g4-phase1/mtls-https-transport.js";
export {
  verifyRefusalClaim,
  refusalClaimHexToBytes,
  RefusalClaimVerifyError,
} from "./g4-phase1/refusal-claim-verify.js";
export type {
  RefusalClaimVerifyResult,
  RefusalClaimVerifyInput,
  ParsedRefusalClaim,
  RefusalClaimVerifyErrorCode,
} from "./g4-phase1/refusal-claim-verify.js";

import { G4Phase1Adapter, type G4Phase1AdapterConfig } from "./g4-phase1/adapter.js";
import { G4Phase2Adapter } from "./g4-phase2/adapter.js";

export function createG4Phase1Adapter(config: G4Phase1AdapterConfig): G4Phase1Adapter {
  return new G4Phase1Adapter(config);
}

export function createG4Phase2Adapter(): G4Phase2Adapter {
  return new G4Phase2Adapter();
}

// Combiner + integration:
export * from "./combiner/index.js";
