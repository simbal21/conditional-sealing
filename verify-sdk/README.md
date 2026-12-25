# @cealis/verify-sdk

Checks the structure and consistency of a released record. It is meant for a recipient who wants to check a record without asking the operator. The design is described in [DESIGN](../docs/DESIGN.md).

## Functions

```ts
import { verifyArtifactBundle, verifySdOutput, verifyWebhook } from "@cealis/verify-sdk";

const result = await verifyArtifactBundle(bundle, { chainRpcUrl: "https://..." });
const sdResult = await verifySdOutput(sd);
const webhookResult = await verifyWebhook(rawBody, headers, secret);
```

- `verifyArtifactBundle` runs 16 named checks on the format, the fields and the checksum. For signatures and attestations it checks only that a value is there and has the right form. With a `chainRpcUrl` it also looks up the block and whether a log exists at the given position. It does not read the content of the log.
- `verifySdOutput` reads status fields and the form of some values. It does not check proofs. If the options ask for expiry or revocation, it returns "pass" without a check.
- `verifyWebhook` checks the signature of a notification with the shared secret, and its age.

The package does not contact a Cealis server.

## Tests

```bash
pnpm --filter @cealis/verify-sdk run test
```

The tests run in CI. They use placeholder values as signatures.

## Status

The package does not check the signatures in a record, so a passing result does not show that a record is authentic. See [LIMITATIONS](../LIMITATIONS.md).
