# `@cealis/v3-custody`

The release protocol: clients for the key holders (gates) and the code that rebuilds the key. The design is described in [DESIGN](../docs/DESIGN.md).

## Contents

- **Gate clients** (`src/g2-lit/`, `src/g3-drand/`, `src/g3-dcipher/`, `src/g4-phase1/`, `src/g4-phase2/`). They are written to ask a gate for its signature. dcipher and G4 phase 2 are stubs.
- **Registry reader** (`src/chain/`). Reads the state of the on-chain registries.
- **Combiner** (`src/combiner/`). Checks formats, order, digests and the registry values it is given, then rebuilds the key and decrypts.
- **G4 phase 1 server** (`g4-phase1/server/`). A small separate server for the operator's gate. It signs approvals and, when asked, refusals. It does not read the chain and does not handle a share.
- **Refusal check** ([`audit-cli/`](audit-cli/README.md)). A command line tool that checks signed refusals.

## Tests

```bash
pnpm --filter @cealis/v3-custody run test
```

The tests run in CI. The combiner tests use simplified shares. Splitting and rebuilding a key is tested in `v3-crypto`. The test files under `src/` are not part of the test configuration.

## Status

- The gate clients are not used by any program in this repository. The Lit client has no network transport, the drand check does not accept real beacons, and the G4 client and server do not agree on the request fields.
- The combiner relies on its caller to have verified the gate signatures.
- The `tlock` code is not timelock encryption.
- The image built from `g4-phase1/Dockerfile` is a bundle of the source files, not a runnable server.

See [LIMITATIONS](../LIMITATIONS.md).
