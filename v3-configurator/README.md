# @cealis/v3-configurator

Turns the terms of an agreement (called PDA in the code) into a checked configuration with a hash. The design is described in [DESIGN](../docs/DESIGN.md).

## Contents

- `src/cli/`: five offline commands: `init`, `validate`, `emit`, `verify` and `diff`.
- `src/validate/`: the checks, from syntax to rules across fields.
- `src/defaults/`: default values and templates.
- `src/simulation/`: a simulation step for a configuration.
- `src/pda/`: hashing and output of the configuration.

## Tests

```bash
pnpm --filter @cealis/v3-configurator run test
```

The tests run in CI. The test files under `src/` are not part of the test configuration.

## Status

- Some input fields are filled in or replaced with fixed values before the checks run, without a message. A "valid" result does not cover the raw input.
- The simulation uses fixed answers. On-chain registration and IPFS storage are placeholders, and the field named `signature` is a hash without a key.
- `src/index.ts` exports a placeholder of `classifySurface`. The full version is exported by `src/validate/boundary/index.ts`.

For the project as a whole see [LIMITATIONS](../LIMITATIONS.md).
