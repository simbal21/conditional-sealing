# Conformance status of `v3-sd`

This note records what the selective-disclosure package does not claim. One test, `tests/conformance/app-f-matrix.test.ts`, reads this file.

## §21 Conformance vectors

**Status: App. F conformance is DEFERRED to M7/M8**, two later build stages that were not carried out.

- The 28 vector files in `test-vectors/` have the right structure, but their values are placeholders. They were not produced by the code in this package. Every file carries `"status": "PLACEHOLDER_M6_AWAITING_PRODUCTION_REGEN"`.
- The specification lists 54 conformance rows (SD-CFG-001 to SD-TEST-004). None of them is checked against a real fixture.
- `tests/conformance/app-f-matrix.test.ts` is therefore not a conformance test. It checks that every vector file still carries the placeholder marker and that this note still states the deferral.

To change this, the vectors would have to be regenerated from the package's own code, the marker removed, and the test replaced by one that checks each row against its fixture.

The package does not claim conformance with the selective-disclosure specification.
