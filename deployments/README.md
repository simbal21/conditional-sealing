# Deployments: Base Sepolia (test network only)

This folder records one deployment of the contracts to the Base Sepolia test network on 2026-05-14, under the working name Cealis.

## Files

- `base-sepolia.json` lists the addresses of 32 contracts. Thirty of them sit behind upgradeable proxies, and the listed addresses are the proxies. The other two, `identifierHelpers` and `timelock`, were deployed directly. `revealAuthorizedEmitter` is the zero address, a placeholder that was never deployed. `temporaryAdmin` is the admin account of the deployment. The file contains addresses only, no keys.
- `base-sepolia-verification.json` maps each proxy to the contract behind it, with its status on Sourcify (looked up on 2026-09-30). `exact_match` means that the deployed code matches the source that was uploaded to Sourcify. It does not mean that it matches the source in this repository, and it is not a security check.

The main contract is the `conditionEngine` proxy at `0xb09a8300423CA3BD0E028bAB6A6245A248520D02`.

`contracts/deployments/e2e-anvil.json` comes from a local test chain and is not a public deployment.

## Status

- The deployed code is older than the source in this repository. Later changes were not deployed.
- There is no deployment on a main network and no external audit.
- Do not send value to these contracts and do not build on them.

See [LIMITATIONS](../LIMITATIONS.md).
