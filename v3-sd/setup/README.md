# Proof setup files (development only)

The verification keys and generated verifier contracts for the four circuits in `v3-sd/circuits`.

- `<name>/vkey.json` and `<name>/verification_key.sol`: the verification key and the verifier contract of each circuit.
- `ptau-pin.json`: the public setup files that the design names. The files here were made from a local development file instead, which the entry `phase_c_actual_consumed` records.

## Status

The setup value is known, so proofs for false statements can be made. Do not use the keys or the verifier contracts. They have to be regenerated before any real use. See [LIMITATIONS](../../LIMITATIONS.md).

The script `setup:circuits` in `v3-sd` is meant to build these files. It does not work in this repository as it is, because the circuit compiler is not among the dependencies.
