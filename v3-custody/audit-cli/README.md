# G4 refusal check (audit-cli)

A small command line tool that checks the signature on a G4 refusal, the signed statement in which the operator declines a release. It uses only Node and `@noble/curves` and makes no network requests.

## What it shows

When the G4 phase 1 server receives a `POST /refuse`, it returns a refusal of 138 bytes with an Ed25519 signature. This tool checks that the holder of the given public key signed exactly these bytes.

It does not show that the refusal was justified, and it does not read the chain. The user has to look up the right public key and compare the refusal with the `G4RefusalRegistry` contract. For the state of the project see [LIMITATIONS](../../LIMITATIONS.md).

## Usage

```bash
# By hex pubkey + file
node verify-refusal-claim.mjs --pubkey-hex 0xabc...def --claim-file claim.json

# By PEM pubkey + stdin
node verify-refusal-claim.mjs --pubkey-pem signing.pub < claim.json
```

### Input format

The CLI accepts both wrapped and flat shapes:

```json
{
  "refusalClaim": {
    "canonicalBytes": "0x<138-byte-hex>",
    "ed25519Sig":     "0x<64-byte-hex>",
    "domainLabel":    "CEALIS_V3_G4_REFUSAL_CLAIM_V1"
  }
}
```

```json
{
  "canonicalBytes": "0x...",
  "ed25519Sig":     "0x...",
  "domainLabel":    "CEALIS_V3_G4_REFUSAL_CLAIM_V1"
}
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0    | Verified; parsed fields on stdout |
| 1    | Verification failed; typed error code + detail on stderr |
| 2    | Usage error |

### Output (verified)

```json
{
  "ok": true,
  "verified": "the daemon at this authority pubkey signed these exact canonical bytes",
  "parsed": {
    "authorizationId":       "0x1111...1111",
    "hCommit":               "0x2222...2222",
    "reasonCode":            6,
    "reasonName":            "PLUGIN_DEPRECATED",
    "encryptedReasonPresent": false,
    "encryptedBlobHash":     null,
    "timestamp":             "1716183600",
    "timestamp_iso":         "2024-05-20T05:40:00.000Z"
  },
  "domainLabel": "CEALIS_V3_G4_REFUSAL_CLAIM_V1"
}
```

### Output (failed)

```json
{
  "ok": false,
  "error": "ERR_CLAIM_SIG_VERIFY",
  "detail": "Ed25519 signature does not verify against authority pubkey"
}
```

## Error codes (7 typed)

| Code | Meaning |
|------|---------|
| `ERR_CLAIM_CANONICAL_LEN`         | canonical bytes ≠ 138 |
| `ERR_CLAIM_SIG_LEN`               | Ed25519 signature ≠ 64 bytes |
| `ERR_CLAIM_AUTHORITY_PUBKEY_LEN`  | authority pubkey ≠ 32 raw Ed25519 bytes |
| `ERR_CLAIM_DOMAIN_TAG_MISMATCH`   | first 32 bytes ≠ SHA-256("CEALIS_V3_G4_REFUSAL_CLAIM_V1") |
| `ERR_CLAIM_REASON_OUT_OF_RANGE`   | reasonCode outside [0x01..0x0A] |
| `ERR_CLAIM_ENC_PRESENT_INVALID`   | encryptedReasonPresent byte ≠ 0x00 or 0x01 |
| `ERR_CLAIM_SIG_VERIFY`            | Ed25519 verification rejected the signature |

## Reason codes (10, per G4RefusalRegistry.sol)

| Code | Name | Type |
|------|------|------|
| 0x01 | LEGAL_COMPEL | per-commit blocking |
| 0x02 | ART_17_ERASURE | per-commit blocking (encrypted reason) |
| 0x03 | ART_18_RESTRICTION | per-commit blocking (encrypted reason) |
| 0x04 | INTEGRITY_FAIL | per-commit blocking |
| 0x05 | CHAIN_MISMATCH | per-commit blocking |
| 0x06 | PLUGIN_DEPRECATED | class-wide blocking |
| 0x07 | AUTHORITY_DEPRECATED | class-wide blocking |
| 0x08 | DSL_DEPRECATED | class-wide blocking |
| 0x09 | ORACLE_DEPRECATED | class-wide blocking |
| 0x0A | OPT_OUT_ACTIVE | advisory non-blocking |

## Dependencies

- Node.js 20 or newer
- `@noble/curves`, a dependency of `v3-custody`
