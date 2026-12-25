# Getting Started

This file explains how to install the repository, build it and run its tests. There is no running service to start.

## Requirements

- Node.js 20 or newer (CI uses 20)
- pnpm 9 (the workspace pins `pnpm@9.15.0`)
- Foundry (`forge`) for the contracts

## Build and test

Build the contracts first. The tests of `v3-api` load a file from `contracts/out/`.

```bash
cd contracts
CHAIN_RPC_URL=http://localhost:8545 forge build
CHAIN_RPC_URL=http://localhost:8545 forge test
cd ..
```

The address is a placeholder that the configuration needs. No contract test talks to a live chain. The libraries are included in `contracts/lib/`, so `forge install` is not needed.

Then install, build and test the TypeScript packages. The build has to come before the type check, because the packages use each other's compiled files.

```bash
pnpm install --frozen-lockfile
pnpm -r run build
pnpm -r run typecheck
pnpm -r --filter '!@cealis/v3-sd' --filter '!@cealis/v3-demo' run test
```

CI uses the same commands (`.github/workflows/ci.yml`).

## Tests in CI

| Tests | In CI |
|---|---|
| `contracts` | yes |
| `v3-crypto`, `v3-custody`, `v3-configurator`, `v3-api`, `v3-ops`, `verify-sdk` | yes |
| `v3-sd/sdk` (package `@cealis/v3-sd-verify`) | yes |
| `v3-sd`, including its contract tests | no |
| `v3-demo` | no |

On 25 December 2026 the CI run passed with 1,538 TypeScript tests and 328 contract tests. Another 69 TypeScript tests were skipped. CI has no database, so tests that need Postgres are skipped. The tests cover the parts separately.

## Tests outside CI

- **`v3-sd`.** Some tests need compiled circuits. The circuit compiler is not among the dependencies, so the script `setup:circuits` does not work without further setup.
- **`v3-demo`.** `pnpm --filter @cealis/v3-demo run test` runs the tests of the scripted rounds. Some need the output of `forge build`.
- **Integration tests.** `v3-demo/tests/integration/event-driven-e2e.test.ts` is written to go from a contract event on a local chain to decrypted data. It needs Postgres, Redis and Foundry, and it is skipped unless `INTEGRATION_REAL_STACK=1` is set. It uses its own wiring, stand-in gates and a condition that is always true.

## Single packages

Tests of one package, here the encryption package:

```bash
pnpm --filter @cealis/v3-crypto run test
```

A scripted demo round, after the build:

```bash
pnpm --filter @cealis/v3-demo run demo round1
```

The rounds are `round1`, `round2`, `round2b` and `round3`. They run in one process with stand-in values and connect to no service.

## Status

The server in `v3-api` does not start from its own build, because the build does not copy the database migration files. See [LIMITATIONS](LIMITATIONS.md) before reusing a part. The contracts on Base Sepolia are described in [`deployments/README.md`](deployments/README.md).
