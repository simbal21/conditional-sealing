# Conditional Sealing

Encrypt something once, and let a smart contract decide if it is ever opened.

Conditional Sealing is a research prototype. In the design, data is encrypted
and the key is split between independent parties. They may only release their
shares after a condition on a public blockchain has been met. Until then, no
single party should be able to open the sealed data, including the company that
runs the service.

It was my first project, built in spring 2026 under the name Cealis. I developed
the idea and directed the build, and AI coding agents wrote the code.

## The problem

Someone lends money on a blockchain. The lender wants to know who to go after if
the loan is not repaid. The borrower does not want to hand over a passport to a
stranger just in case.

With a sealed identity, both can agree:

1. An identity provider checks the borrower. The result is encrypted and sealed.
2. The loan runs. The lender knows that a verified identity exists, but cannot
   see it.
3. If the loan is repaid, the seal stays closed. If it defaults, the contract
   reports it, the parties release their shares, and the lender gets the name.

The same pattern fits other cases where data should stay closed until something
happens, for example documents held for an heir.

## How it is designed

```mermaid
flowchart LR
  D[Data] --> E[Encrypt]
  E --> V[(Sealed record)]
  E --> S[Split key]
  S --> A[Share 1<br/>Lit Protocol]
  S --> B[Share 2<br/>drand or dcipher]
  S --> C[Share 3<br/>operator]
  K[Smart contract<br/>checks condition] -- condition met --> A & B & C
  A & B & C --> R[Rebuild key]
  V --> R
  R --> O[Recipient]
```

- **All three shares are needed.** No party is meant to be able to open a
  record alone. The operator can refuse a release but cannot force one.
- **The contract triggers, it holds no key.** Everyone can check on chain
  whether a release was authorized.
- **There is time to object.** A challenge period can sit between the condition
  and the release.
- **Sealed data has to last.** Each share is wrapped with a classical and a
  post-quantum method together, so a record that stays closed for years is
  still protected if one of the two is broken.

## What is in the repository

| Part | What it contains |
|---|---|
| `v3-crypto` | Encryption, key splitting and share wrapping: ChaCha20-Poly1305, Shamir secret sharing, X25519 with ML-KEM-768 |
| `contracts` | Solidity contracts: condition engine, nine condition types, a small rule language, a state machine, challenge and deletion logic |
| `v3-custody` | Release protocol: clients for the key holders and the code that rebuilds the key |
| `v3-api` | Server code for sealing, storage, chain events and release |
| `v3-sd` | Zero-knowledge circuits for proving a fact about one field without opening the record |
| `v3-configurator` | Turns the terms of an agreement into a checked configuration |
| `docs/DESIGN.md` | The design: who takes part, how sealing and release work, and why it is built this way |

Around 56,000 lines of code and 40,000 lines of tests, not counting third-party
code. 1,538 TypeScript tests and 328 contract tests pass on GitHub.

Good places to start: [the design document](docs/DESIGN.md), the key splitting
in `v3-crypto/src/crypto`, and the engine in `contracts/src/engine`.

## Status

This is a prototype and no longer in development. The parts are built and tested
separately. They are not connected into a running service: the key holders are
local stand-ins, and several conditions, including loan default, are not
wired to the engine. The code has had no external audit, so please do not use it
to protect real data. Details are in [LIMITATIONS](LIMITATIONS.md).

## Open questions

Two parts of the problem go beyond this prototype:

- **Long-lived secrets.** A store of sealed records gets more valuable every
  year, while the encryption around it gets older. Who should hold the records,
  and how do you renew their protection without opening them?
- **Facts from outside.** A contract can see a missed payment on chain. For
  anything else, someone has to report it. How much trust does that bring back?

## License

Code Apache-2.0, except the Solidity contracts (MIT, as their file headers say)
and eight generated verifier files (GPL-3.0). Docs CC BY 4.0. See
[NOTICE](NOTICE).
