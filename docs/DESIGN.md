# Design

This document describes the design of Conditional Sealing: who takes part, what
happens when data is sealed and released, and why the main decisions were made.
It describes the design, not a running system. What the prototype implements is
in the [README](../README.md), and its gaps are in
[LIMITATIONS](../LIMITATIONS.md).

The code uses the working name Cealis and some short names of its own. The most
common ones are explained in [Terms used in the code](#terms-used-in-the-code).
Comments in the code refer to sections of internal specifications (for example
"S2-1 §3.4"). Those specifications are not part of this repository.

## The goal

Some data should stay closed until something specific happens, and then open
for a named recipient. Usually a trusted middleman holds it: a notary, an
escrow agent, a platform. The middleman can read the data, lose it or be forced
to hand it over.

The design replaces the middleman's promise with three things:

1. The data is encrypted once, and nobody keeps the key.
2. The key is split into shares that separate parties hold.
3. The parties release their shares only after a smart contract has recorded
   that the agreed condition is met.

## Who takes part

| Party | Role in the design |
|---|---|
| Subject | The person or organisation whose data is sealed. Signs the terms at sealing. Can ask for deletion where the terms allow it. |
| Partner | The business that uses the service, for example a lending platform. Chooses the terms of an agreement within the limits the platform sets. |
| Recipient | Gets the data after a release. Named at sealing. |
| Operator | Runs the service: intake, storage and one key holder. Can refuse a release, cannot open a record alone. |
| Key holders | Three parties that each hold one required share: Lit Protocol, a second network chosen per agreement (dcipher or drand), and the operator. |
| Oracles | Report facts from outside the blockchain, for example a court decision. Each agreement names the oracles it accepts. |
| Issuer | Optional. Checks a fact about the subject before sealing, for example an identity, and signs that it did. |

The second network works in one of two ways. dcipher reads the chain and signs
once the release event exists. drand cannot read a chain. It publishes a
signature for each point in time, so with drand an agreement fixes at sealing
the earliest time at which a release is possible.

The blockchain is the fourth gate. A contract decides whether the condition is
met and publishes that decision as an event. It holds no share. Everyone can
read the event, and the key holders are meant to act only on it.

### Who has to trust whom

- The recipient trusts that the three key holders do not all refuse.
- The subject trusts that the three key holders do not all work together. One
  or two of them cannot open a record.
- Everyone trusts the blockchain to record the condition correctly. For facts
  from outside the chain they also trust the named oracles.
- At intake, the subject trusts the place where the data is encrypted. See
  [Sealing](#sealing).

The design does not remove trust. It splits it between parties that are run by
different organisations, and it makes each step visible on chain.

## Sealing

1. **Terms.** The partner's agreement fixes the condition, the recipients, the
   key holders, a challenge period and the rules for deletion. The terms are
   hashed. Changing them later would change the hash.
2. **Intake.** The design has two modes. In the default mode the data is sent
   to an isolated environment at the operator that proves which code it runs
   (remote attestation). The data is encrypted there and the plain copy is
   destroyed. In the second mode the subject's own device encrypts, and the
   operator never sees the data. The second mode is designed but was not
   planned for the first version.
3. **Encryption.** A fresh random key encrypts the data once with
   ChaCha20-Poly1305.
4. **Key split.** The key is split with Shamir secret sharing. The shares of
   the three key holders are always required. An agreement can add recipients
   as further required shares.
5. **Wrapping.** Each share is encrypted for its holder with X25519 and
   ML-KEM-768 together. The wrapped shares and the encrypted data form one
   sealed record.
6. **Commitment.** A hash that binds the terms and the sealed record is
   written to the contract, and the subject signs it. The sealed record itself
   is stored off chain.

Only hashes go on chain. Encrypted data on a public chain would stay there
forever, and encryption that is safe today may not be safe in twenty years.

## Conditions

A condition is evaluated by a contract, the condition engine. An agreement can
use one of nine built-in condition types:

- a time lock
- a payment obligation, for example a loan that was not repaid
- a report from an oracle
- consent of a named party
- signals from several parties (k of n)
- a missed heartbeat
- a dead-man switch
- an action of the subject
- a combination of other conditions

Conditions that do not fit these can be written in a small rule language with
comparison, boolean and time operators, or as a state machine that moves
through stages, each with its own rule.

The design sorts conditions by where their facts come from:

- **Chain-native.** The fact is on the chain itself, such as a time or the
  state of a loan contract. No one has to be believed.
- **Established oracle.** A known data provider signs the fact.
- **Special-purpose oracle.** A single provider for a narrow field. For cases
  that cannot be undone, such as a will, the default is that several
  independent oracles have to agree.

An oracle that stays silent does not trigger anything. If a fallback is wanted,
the agreement has to say so, for example "oracle report, or this date".

## Challenge period

Between the moment a condition is recorded and the moment the key holders act,
an agreement can set a challenge period. During that time a party named in the
terms, for example the subject or the partner, can dispute the condition on
chain. A dispute needs a signed statement. Most kinds of agreement also ask for
a deposit, which is lost if the dispute turns out to be unfounded.

For chain-native conditions the period is zero by default, since there is
nothing to dispute. For conditions that rest on an oracle a period is required.

Each agreement names a resolver. During the period the resolver can stop the
release, let it continue, or extend the period within fixed limits. It cannot
start a release, cannot force a key holder to approve, and cannot change what
is released.

## Release

1. The condition engine records that the condition is met and emits the
   release event.
2. The key holders wait until the block is final and the challenge period is
   over.
3. Each key holder checks the event and approves. The operator checks in
   addition that the record was not deleted and that no legal reason blocks the
   release. It can refuse, and a refusal is recorded on chain with a reason
   code.
4. The shares are unwrapped and joined, and the data is decrypted. In the
   design this happens on the recipient's side, not at the operator. The place
   where the shares meet is the one place that sees the key, so it should not
   belong to one of the key holders.
5. The recipient gets the data with the evidence: the event, the approvals and
   the state of the registries at that block. A recipient can be limited to
   selected fields of a record.

## Deletion

A sealed record can be destroyed before it is ever released. The terms fix who
may ask for this (the subject, subject and partner together, the operator, a
timer, or nobody) and under which condition.

A deletion has three effects. The contract never reports the condition as met
again. The operator refuses its approval. The stored record is erased.

Deletion is blocked in one window: after the challenge period has ended and
while the key holders are approving. Otherwise a deletion could race a release
that is already under way.

## Selective disclosure

Sometimes the other side needs one fact right away, for example that the
borrower lives in a certain country, without getting the record. The design has
a separate path for this. At sealing, each field of the record gets its own
commitment, and the commitments form a Merkle tree. A single field can then be
shown, or a statement about it can be proven with a zero-knowledge proof
(equal, not equal, in a range, in a set). This path is off by default and works
only with the default intake mode.

## Configuration and governance

There are two levels of configuration. The platform sets the outer limits, for
example the shortest challenge period for a kind of agreement. Within these
limits each agreement sets its own terms. The configurator checks an agreement
against the limits before it can be used.

Contract upgrades and new registry entries pass a timelock of seven days, so a
change is visible on chain before it takes effect. A security council, with two
of its three members, can mark a registry entry, such as a compromised oracle,
as no longer valid: at once if no agreement uses the entry, after 24 hours if
agreements do. It can stop things. It cannot release anything.

## Decisions and alternatives

**Shamir secret sharing instead of a timelock scheme.** Timelock encryption, as
drand offers it, needs no separate key holders. It supports only one kind of
condition, the passing of time. Witness encryption would fit the idea exactly
and is not practical yet. Shamir sharing is old, short enough to read in full,
and not tied to one network.

**Approvals are permission, not key material.** An earlier version of the
design derived the key from the key holders' signatures. Then everyone who saw
all signatures could compute the key, and signatures would have had to stay
secret in transit and in logs. In the final design a signature only shows that
a share may be released. Signatures can be published as evidence.

**Required branches in the key split.** A first version used one flat split.
Extra recipient shares could then take the place of a required key holder. The
final split has fixed branches for the three key holders that are always
needed.

**Several existing networks instead of an own one.** A dedicated network of key
holders needs many independent operators and a large stake to be credible. One
existing network alone would mean that a single group of operators could open
everything. With several networks run by separate organisations, an attacker
has to get into all of them.

**An operator that can refuse.** Data held for years can become subject to an
erasure request or a court order. Without a way to stop a release, the operator
could not follow either. So the operator holds one share and can withhold it.
The other side of this is stated openly in the design: whoever can refuse can
also be forced to refuse.

**Classical and post-quantum wrapping together.** A sealed record can be copied
today and attacked much later. With both methods combined, both have to be
broken. Shares can also be wrapped again with newer methods without encrypting
the data again.

**Sealed records off chain.** See [Sealing](#sealing). The price is that
someone has to store the records, and in the design that is the operator.

**An own record format.** The idea of one header entry per recipient comes from
the `age` file format. In `age` every entry can recover the whole file key.
Here every entry holds one share, and there are several kinds of entry, so the
format is not compatible with `age`.

## What the design does not solve

- All key holders working together, or being forced at the same time.
- A copy of a sealed record that is kept until its encryption can be broken.
  Wrapping shares again does not help for copies made earlier.
- A compromised program at the place where the shares are joined. It sees the
  key.
- A compromised intake environment or device at the moment of sealing. It sees
  the data.
- A wrong report from an oracle that nobody disputes in time.
- A recipient who passes the data on after a release.

Two of these became the open questions in the README: who should hold sealed
records over many years, and how much trust outside facts bring back.

## Terms used in the code

| In the code | Meaning |
|---|---|
| G1, G2, G3, G4 | The four gates: the contract (G1), Lit Protocol (G2), drand or dcipher (G3), the operator (G4) |
| DEK | The data key that encrypts a record |
| stanza | One header entry of a sealed record, holding one wrapped share |
| σ (sigma) | A gate's signature that approves a release |
| PDA | The terms of one agreement. PDA+ is the platform-wide limits |
| commit, `h_commit` | Sealing, and the hash written to the contract at sealing |
| reveal | Release |
| shred | Deletion |
| combiner | The code that joins the shares and decrypts |
| SD | Selective disclosure |
| M1 to M8 | Build stages, one per package: crypto, contracts, custody, configurator, API, selective disclosure, ops, demo |
| S2-1 to S2-7 | The internal specifications, in the same order as M1 to M7 |
| Phase A to H | Steps within one build stage |
| Phase 1, Phase 2 | Two versions of the operator's gate: a signing server (built as a prototype) and one that runs in an isolated environment (designed only) |
