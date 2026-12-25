# @cealis/v3-api

Server code for sealing, storage, chain events and release. It is designed to take in a document, seal it, store the wrapped shares in Postgres, watch the blockchain, and start the release when the contract reports the condition. The design is described in [DESIGN](../docs/DESIGN.md).

The API definition (`src/openapi/canonical.yaml`) has 29 operations. The package also defines webhook events, the format of the result bundle and ten refusal reasons.

## Packages it uses

| Package | For | Imported in |
|---|---|---|
| `@cealis/v3-crypto` | encryption, key split, encodings | `src/m1-imports.ts` |
| Foundry output in `contracts/out/` | contract interfaces | `src/m2-imports.ts` |
| `@cealis/v3-custody` | combiner and gate types | `src/m3-imports.ts` |
| `@cealis/v3-configurator` | types and examples for configurations | `src/m4-imports.ts` |

`src/server/composition-root.ts` puts the server together.

## Tests

Run `forge build` in `contracts/` first (see [GETTING-STARTED](../GETTING-STARTED.md)), then:

```bash
pnpm --filter @cealis/v3-api run test
```

The tests run in CI. Tests that need Postgres are skipped there.

## Status

The package does not run as a service. The gates are local stand-ins inside the server process, intake and release are not connected end to end, and the authentication code is not attached to the routes. See [LIMITATIONS](../LIMITATIONS.md).
