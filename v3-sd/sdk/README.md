# @cealis/v3-sd-verify

The checker for someone who receives selected facts from a sealed record. It recalculates the Merkle tree and does not depend on other Cealis packages. The design is described in [DESIGN](../../docs/DESIGN.md).

## Functions

- `verifySdBundle(input)` checks a whole bundle.
- `verifyClaim(input)` checks expiry, revocation, public inputs and a proof.
- `verifyCleartextField(input)` checks a shown field.
- `verifyBindingMode(input)` reads how the bundle is tied to the sealed record.
- `InMemoryRevocationRegistryClient` is a stand-in for tests.

The proof check and the access to the revocation list come from the caller. The package makes no network requests of its own.

## Tests

```bash
pnpm --filter @cealis/v3-sd-verify run test
```

These tests run in CI.

## Status

Prototype. A positive result is not proof that a fact is true:

- The verification keys in this repository come from a development setup with a known setup value.
- The public inputs computed by `verifyClaim` do not match the circuits in `v3-sd/circuits`.
- In the mode `cleartext_attested`, `verifyCleartextField` does not compare the shown value with the commitment.

See [LIMITATIONS](../../LIMITATIONS.md).

## License

Apache-2.0 (see the repository root `LICENSE`).
