# @cealis/v3-crypto

This package encrypts data under a fresh key, splits that key into shares, wraps each share for its holder, and rebuilds the key from the shares. It also defines the byte formats.

## Modules

- `src/crypto/`: the core primitives.
  - `shamir.ts`: Shamir arithmetic over GF(2^8) with the AES polynomial (0x11b), and `combineDek`, which rebuilds the key and requires the fixed shares.
  - `deal-dek.ts`: `dealDek`, which splits the key.
  - `hybrid-wrap.ts`: share wrapping with X25519 and ML-KEM-768 (FIPS 203): `wrapShareForRecipient`, `unwrapShareForRecipient`.
  - `aead.ts`: payload encryption with ChaCha20-Poly1305 (RFC 8439): `encryptPayload`, `decryptPayload`.
- `src/envelope/`: the envelope, a format of this project. The names contain "age", but `age` tools cannot read it. The "MACs" are checksums without a key.
- `src/signatures/`: signature checks.
  - `sigma-subject.ts`: consent of the data subject by WebAuthn or EIP-712. The WebAuthn check covers the signature and the challenge, not the origin.
  - `sigma-lit.ts`: a BLS signature in the form expected from Lit Protocol, tested with test keys.
  - `sigma-g3.ts`: drand, and a stub for dcipher.
  - `sigma-g4.ts`: Ed25519 for G4 phase 1, and a stub for phase 2.
- `src/codecs/`: byte encodings.
- `src/tags.ts`: 30 fixed keccak256 tags that keep hashes for different purposes apart.
- `src/index.ts`: the public exports.

## Data flow

To seal, `encryptPayload` encrypts the data under a fresh key. `dealDek` splits that key into shares. In the basic profile there are three, for Lit, G3 and G4, and all three are needed. `wrapShareForRecipient` wraps each share. `encodeAgeEnvelope` packs the result.

To open, `unwrapShareForRecipient` recovers each share, `combineDek` rebuilds the key, and `decryptPayload` decrypts the data. The signature checks are separate functions. The caller has to run them before the shares are joined.

## Tests

From the repository root:

```bash
pnpm --filter @cealis/v3-crypto run test
```

The tests run in CI. The 16 fixture files in `test/fixtures/` cover encryption, key splitting, wrapping, the envelope, the encodings and the signature checks. They were produced by this code with test keys. They detect changes in the output and do not show agreement with another implementation.

## Status

Prototype without an external audit. Points to know before reuse, with details in [LIMITATIONS](../LIMITATIONS.md):

- Fewer shares than required reveal a very small amount about the key.
- The drand check does not accept beacons of a real drand network.
- The checks for dcipher, G4 phase 2 and qualified electronic signatures (QES) are stubs that reject every input.
- The field arithmetic avoids branches and table lookups that depend on secrets, but JavaScript gives no timing guarantee.
