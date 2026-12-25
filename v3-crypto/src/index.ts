// @cealis/v3-crypto — public surface.
//
// IMPORTANT — APPEND-ONLY DISCIPLINE:
// New exports are appended below. Do not
// delete or rename existing exports.
//
// Foundations:
export type { Bytes, Bytes32 } from "./types.js";
export * from "./tags.js";
export * from "./codecs/pda-root.js";
export * from "./codecs/share-record.js";
export * from "./envelope/stanza-mac.js";

// Codecs + σ_subject:
export * from "./codecs/commit-aad.js";
export * from "./codecs/commit-context.js";
export * from "./signatures/sigma-subject.js";

// Gate σ verifiers:
export * from "./signatures/sigma-lit.js";
export * from "./signatures/sigma-g3.js";
export * from "./signatures/sigma-g4.js";

// Shamir typed access-structure combiner:
export * from "./crypto/shamir.js";

// Commit-time DEK dealer (inverse of the §6.3 combiner):
export * from "./crypto/deal-dek.js";

// Hybrid PQ wrap, payload AEAD, and age envelope:
export * from "./crypto/hybrid-wrap.js";
export * from "./crypto/aead.js";
export * from "./envelope/conditional-recipient-mac.js";
export * from "./envelope/encode.js";
export * from "./envelope/decode.js";
