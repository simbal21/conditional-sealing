# @cealis/v3-demo

Four scripted rounds that illustrate the intended flow, and the integration tests of the project.

## The rounds

| Round | Illustrates | What it does |
|---|---|---|
| `round1` | sealing and a later release | Accepts a document, builds the result bundle and checks its format. The decryption step is a stand-in that returns the input document. |
| `round2` | destruction prevents a release | Runs as a dry run. It does not try to open the record. |
| `round2b` | a refusal by the operator stops a release | Records a refusal. The stopped release is a fixed value. |
| `round3` | selective disclosure | Builds and checks a Merkle tree. The proofs and the proof check are stand-ins. |

## Run

From the repository root, after `forge build` in `contracts/`, `pnpm install` and `pnpm -r run build`:

```bash
pnpm --filter @cealis/v3-demo run demo round1
```

The help text lists environment variables for Postgres, Redis, a G4 server, wallet keys and a `live-base-sepolia` mode. The rounds do not connect to any of these.

## Files

- `src/rounds/`: the four rounds.
- `src/cli.ts`: the command line.
- `src/setup.ts`: settings for modes, addresses and services.
- `src/verify.ts`: calls `verify-sdk`.
- `src/assert.ts`, `src/errors/`: shared checks and errors.

## Tests

```bash
pnpm --filter @cealis/v3-demo run test
```

These tests do not run in CI.

`tests/integration/event-driven-e2e.test.ts` and `tests/integration/real-stack-e2e.test.ts` are written to use a real Postgres database and real encryption. The first one also starts a local chain and waits for a contract event. Its condition is always true. Both use their own wiring and stand-in gates. They need Postgres and Foundry, the first one also Redis, and they are skipped unless `INTEGRATION_REAL_STACK=1` is set.

## Status

Illustration only. The rounds run in one process with stand-in signatures and events, and connect to no service. A finished round does not show a working system. See [LIMITATIONS](../LIMITATIONS.md).

## License

Apache-2.0 (see the repository root `LICENSE`).
