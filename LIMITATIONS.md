# Limitations

Conditional Sealing is a prototype and is no longer developed. The parts were
built and tested separately. They are not connected into a running service.
This page lists what to know before reusing a part. It is based on a review of
the code in December 2026. The code was read; apart from the tests on GitHub
it was not run. There has been no external audit.

## Key holders and release

- In the server, the key holders are local stand-ins. They run inside the
  server process, which holds their keys, and their approvals are placeholder
  values that are accepted without a real check
  (`v3-api/src/server/composition-root.ts`, `local-gate-keys.ts`).
- The clients for Lit Protocol and drand in `v3-custody` are not used by any
  program. The Lit client has no network transport. The operator service in
  `v3-custody/g4-phase1` and its client do not agree on the request fields.
- The code that rebuilds the key relies on its caller to have verified the
  approvals (`v3-custody/src/combiner/sigma-orchestrator.ts`).

## Encryption (`v3-crypto`)

- Key splitting: the top coefficient of each polynomial is forced to be
  non-zero, so fewer shares than required reveal a very small amount about
  the key (`src/crypto/deal-dek.ts`). Remove that restriction before reuse.
- drand: the signature check runs over the raw round number. A drand network
  signs a hash of it, so real beacons would be rejected
  (`src/signatures/sigma-g3.ts`). The `tlock` code in `v3-custody/src/g3-drand`
  is not timelock encryption.
- The checks for dcipher, second-phase operator and QES signatures are stubs
  that reject every input.
- The test vectors were produced by this code, not taken from another
  implementation.

## Smart contracts (`contracts`)

- Conditions not connected: the engine only calls `evaluate` on a condition
  module. The functions that record a loan default, an oracle report, a
  consent, a multi-party signal or an action of the subject can only be
  called by the engine, and the engine does not call them. These five
  condition types stay false. For the same reason the heartbeat and dead-man
  conditions cannot record a sign of life and behave as timers.
- Admin account: the deploy scripts leave the deploying account as admin of
  the timelock that controls all upgradeable contracts.
- The state machine takes the final state from the caller's proof, and two of
  the three deletion functions do not check who may delete.
- The contracts were deployed to a test network only (`deployments`).

## Server (`v3-api`)

- The build does not copy the database migration files, the intake route and
  the storage layer disagree on one required field, and the release path
  reads empty registry snapshots. One migration recreates the table of
  wrapped shares on every start.
- The authentication code is not attached to the routes.

## Selective disclosure (`v3-sd`)

- The proof setup in this repository is for development only. Its setup value
  is known, so the verifier contracts and keys have to be regenerated before
  any real use.
- The producing side does not yet create proofs from records.

## Tools and tests

- `verify-sdk` checks the structure and consistency of a released record, not
  the signatures in it. `v3-ops` runs in dry-run mode only. `v3-demo` uses
  stand-in values and connects to no service.
- The tests on GitHub cover all packages except `v3-demo` and most of `v3-sd`. They
  test the parts separately. The end-to-end test in
  `v3-demo/tests/integration` needs a local chain, Postgres and Redis and is
  not part of the automatic run.
