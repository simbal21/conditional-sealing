# @cealis/v3-ops

A command line tool and runbooks for admin steps, called ceremonies, such as changing a key or pausing a contract. The design is described in [DESIGN](../docs/DESIGN.md).

## Contents

- `src/ceremony/`: one class per admin step. Each checks its input, computes an id and goes through the steps propose, queue, execute and verify.
- `src/catalog/`: the list of admin steps and registries.
- `src/cli/`: the command line.
- `src/registry/`: helpers for reading a registry at a given block.
- `src/multisig/`: data formats for multisig proposals.
- `src/logging/`, `src/errors/`, `src/types/`: log, errors and types. The log accepts only field names from a fixed list.
- `src/adapters/`: interfaces for outside services, without an implementation.
- [`runbooks/`](runbooks/README.md): written instructions.

## Commands

From the repository root, after `pnpm install` and `pnpm -r run build`:

```bash
node v3-ops/dist/cli/bin.js --help
node v3-ops/dist/cli/bin.js oracle-onboarding --dry-run --input proposal.json
```

Nine of the 19 commands run, as a dry run and with a JSON file as `--input`: `g4-binary-hash-update`, `g4-authority-rotation`, `plugin-version-update`, `oracle-onboarding`, `oracle-rotation`, `qtsp-onboarding`, `qtsp-root-rotation`, `dsl-version-update`, `wasm-predicate-whitelist-update`. The other ten report "not yet implemented".

## Tests

```bash
pnpm --filter @cealis/v3-ops run test
```

The tests run in CI. They use a simulated chain.

## Status

Dry run only. The tool has no connection to a blockchain and changes nothing outside the program. The events and transaction numbers in a dry run are simulated. See [LIMITATIONS](../LIMITATIONS.md).

## License

Apache-2.0 (see the repository root `LICENSE`).
