# Task9f4a public cross-language fixtures

Generated with the existing Task15 DSSE/canonicalization/signing code in
TrackAI's `apps/api/src/features/fleet/testing/generate-public-vectors.ts`.
The ephemeral test-only private keys exist only in the generator process.
This directory contains public roots, signatures and synthetic configuration;
it contains no native machine credentials or live private key material.

Run from the TrackAI 4a branch to regenerate (keys/signatures change):

```bash
node --import tsx apps/api/src/features/fleet/testing/generate-public-vectors.ts /absolute/path/to/gitai/tests/fixtures/task9f4a
```

Then rerun `task test CARGO_TEST_ARGS=--lib TEST_FILTER=fleet::` with Rust 1.93
in GitAI. These vectors exercise real Rust P-256 verification, purpose,
tenant/machine binding, expiry, revocation/root rollback, higher-epoch deliberate
rollback, refresh and renewable v3 lease references across retained state.
They are engineering fixtures, not live KMS or native managed-install evidence.
Existing `tests/fixtures/kms-live/` independently covers the actual Task15n
KMS signature encoding/low-S compatibility for policy bundles and leases.
