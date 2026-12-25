// @cealis/v3-api — public surface.
//
// APPEND-ONLY DISCIPLINE.
// New exports go below their section boundary.
// Foundations: m-imports facades, types catalog, errors, redaction,
// auth canonical-request, db schema (table-name list only), OpenAPI
// scaffold.

// M-facade re-exports for inspection / debug.
export * as M1 from "./m1-imports.js";
export * as M2 from "./m2-imports.js";
export * as M3 from "./m3-imports.js";
export * as M4 from "./m4-imports.js";

// Typed catalogs (29 operationIds, 18 webhook events, 10 refusal codes,
// 12 error categories, 8 scopes, 15 bundle keys, 12-axis × 4-class tier matrix).
export * from "./types/index.js";

// Error catalog + Problem+JSON formatter.
export * from "./errors/index.js";

// Redaction + safe-refs allow-list.
export * from "./redaction/index.js";

// HMAC canonical-request signatures (signature only).
export * from "./auth/canonical-request.js";

// DB schema (table names + relations; columns live in the schema extensions).
export * from "./db/index.js";

// OpenAPI scaffold + route registry.
export * from "./openapi/scaffold.js";

// Ingest + G4 + h_commit + chain-anchor:
export * as HCommit from "./h-commit/index.js";
export * as G4 from "./g4/index.js";
export * from "./chain-anchor/index.js";
export * from "./ingest/index.js";
export * as PhaseBIngestDb from "./db/schema-extensions/ingestions.js";

// Reveal + combiner-orchestrator + bundle + manifest:
export * from "./reveal/index.js";
export * from "./combiner-orchestrator/index.js";
export * from "./bundle/index.js";
export * from "./manifest/index.js";
export * from "./db/schema-extensions/reveals.js";

// Partner API (partner + subject + pre-σ + webauthn + auth middleware + webhooks +
// vault + verify route):
export * from "./auth/index.js";
export * from "./partner/index.js";
export * from "./subject/index.js";
export * from "./pre-sigma/index.js";
export * from "./webauthn/index.js";
export * from "./webhooks/index.js";
export * from "./vault/index.js";
export * from "./verify/index.js";
export * from "./db/schema-extensions/auth.js";

// Resolve star-export name collisions introduced by B/C append-only exports.
export type { G3Choice, G4Phase } from "./types/combiner-manifest.js";
export type { Hex, Hex32, RegistrySnapshotRef } from "./types/reveal-artifact-bundle.js";

// Cross-surface integration tests add no public exports.
