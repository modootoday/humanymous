# Tier 2B Mobile FFI Binding Contract (`mobile-contract`)

This directory declares the canonical ABI binding contract for Android
(`PlayIntegrity`) and iOS (`AppAttest`) hosts targeting `humanymous_native_abi_v1`.

## Honest Qualification Boundary

- **Qualified here**: Canonical `key=value\n` `SurfaceEnvelope` framing,
  `Command::VALIDATE_ENVELOPE` scalar packing, and A11y non-blocking invariants
  (`accessibility_active=1` never refuses).
- **Unqualified (requires dedicated real-device runners)**:
  - `android-real-device-play-integrity` (Google Play Integrity signed JWT verification on physical Android hardware)
  - `ios-real-device-app-attest` (Apple App Attest CBOR/COSE hardware assertion on physical iOS hardware)
  - `unity-il2cpp-editor-build` and `unreal-editor-plugin-build`

No policy or scoring logic may be duplicated into Kotlin, Java, Swift, or
Objective-C wrappers.
