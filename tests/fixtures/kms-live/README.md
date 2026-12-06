# IT-T20f-02 live KMS fixtures

Public bytes only. Signed inside Google Cloud KMS through the TrackAI production
signer path (`securitySignerFromEnv`, production mode); no private key was read or written.

- signed_at: 2026-12-06T06:21:17.090Z
- root pin(s): sha256:1a04c0b4ae4429fb81a2682653cba1b75d54f8628879360d5cd85ec57c7e105d
- root documents: 1 (versions 1..1)
- policy_bundle keyid: sha256:ba2d7a652d95167b88706df1f1c2ffb79e9d8b28569fa7cf0c7348e6a0fb7cf6
- bundle payload sha256 (bundle_digest): b8bac9c900536c14994a52d3c21ba2549503c5f73f9e097048e99d2649b502cf
- activation_lease keyid: sha256:798d56cf1082c59f43443e869afbeb63db848374ca84ce46d355949aa49e8f16
- lease payload sha256: 783bfa563497b9d381328afcdf3d12a4999c1b7e2b78d19e1fd02d7e502af286
- tenant_id / machine_id: synthetic (00000000-0000-4000-8000-000000000a20 / 00000000-0000-4000-8000-000000000b20)

Both envelopes passed TypeScript `verifyTrusted` (audience platform, production) before
these files were written.
