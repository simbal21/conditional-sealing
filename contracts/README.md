# Contracts

Solidity contracts for Conditional Sealing, as a Foundry workspace. The main contract, `ConditionEngine`, registers a sealed record, evaluates its condition and emits the event that authorizes a release. The design is described in [DESIGN](../docs/DESIGN.md).

## Contents

| Folder in `src/` | What it contains |
|---|---|
| `engine` | `ConditionEngine` |
| `modules` | Nine condition types: time lock, missed heartbeat, dead-man switch, payment obligation (loan default), oracle attestation, multi-party signal, consent, action of the subject, and a combination of conditions |
| `dsl`, `fsm` | A small rule language and a state machine |
| `challenge`, `shred`, `g4-refusal` | Challenge period, deletion and operator refusal |
| `registries`, `gate-recipient`, `lit`, `passkey`, `superseded` | Registries for oracles, plugins, keys and versions |
| `attestation`, `disclosure` | Attestation checks and records of disclosures |
| `governance` | Timelock and emergency contracts |

Deploy scripts are in `script/`. [`GLOSSARY.md`](GLOSSARY.md) explains the terms used in the contracts.

## Tests

```bash
cd contracts
CHAIN_RPC_URL=http://localhost:8545 forge test
```

The address is a placeholder that the configuration needs. On 25 December 2026 the CI run passed with 328 tests, including fuzz and invariant tests. They cover the contracts separately.

## Status

- Prototype without an external audit.
- Five condition types, including loan default, are not wired to the engine and stay false. The heartbeat and dead-man conditions act as timers.
- The combined condition and the rule language read values that an admin enters.
- The deploy scripts leave the deploying account as admin of the timelock.
- The contracts were deployed to a test network only, from an older version of this source, see [`deployments`](../deployments/README.md).

See [LIMITATIONS](../LIMITATIONS.md).
