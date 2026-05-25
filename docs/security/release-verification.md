# Release Verification

Users and reviewers should be able to connect a release artifact to source.

## Required release evidence

- Source tag.
- Android APK version name and version code.
- macOS version and build number.
- SHA-256 checksums for artifacts.
- Android signing certificate fingerprint for official APK releases.
- macOS signing and notarization status for production distribution.
- Security scanner status for the release candidate.
- Release notes that call out security fixes and limitations.

## Release gate

Before a beta or stable release, run:

```bash
npm run test:emergency-trust-gate
```

Production release packaging should also run release-governance checks and fail if signing or approval inputs are missing.

## App artifact convention

After every Android or macOS app change, refresh the standard local artifacts in `dist/` with the Android and macOS packaging scripts before handing off the build. Future official Android releases should include signed APKs from the production signing configuration once the signing inputs are available. Local debug/ad-hoc artifacts are not a substitute for official signing.

## Boundary

Local ad-hoc builds and CI test artifacts are not equivalent to a notarized macOS release or an officially signed Android release.
