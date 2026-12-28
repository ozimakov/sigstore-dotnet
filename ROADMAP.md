# Roadmap

Ranked by user value. Each item lands as its own change with tests, docs, and a CHANGELOG entry.

| # | Goal | Why | Status |
|---|------|-----|--------|
| 1 | **Sign from the TUF signing config** — the library `Signer` picks Fulcio, Rekor (v1 or v2), and TSA from `signing_config.v0.2.json` (validity window, API version), with explicit URLs as an override | Today `Signer` only uses fixed Fulcio + Rekor v1 URLs: production bundles never get an RFC 3161 timestamp, and the library will not follow Sigstore's move to Rekor v2 (already in staging). sigstore-python, sigstore-go, and cosign 3 sign from the signing config. The logic exists only in the conformance CLI. | Done (unreleased) |
| 2 | **Dependency and action updates** — Dependabot for NuGet and GitHub Actions | The last red build came from vulnerable packages (NU1902/NU1903 as errors) and a stale action tag; nothing flags these early. | Done (unreleased) |
| 3 | **Certificate extension policies** — match Fulcio extensions (source repository, ref, digest, workflow, trigger, runner environment); chained requirements must all match | Verifying GitHub artifact attestations and npm provenance needs more than issuer + SAN; sigstore-python and sigstore-go offer these matchers. | Done (unreleased) |
| 4 | **Friendlier CLI** — `sigstore-dotnet verify` / `sign` with cosign-like flags on top of the conformance protocol | Lets people try the library and script it without writing C#. | Done (unreleased) |
| 5 | **Benchmarks** — BenchmarkDotNet for bundle verification and TUF refresh | No performance baseline exists; regressions would go unnoticed. | Done (unreleased), see [benchmarks](benchmarks/README.md) |

Not planned: KMS key management and OCI registry access (use cosign; bundles are interoperable).

Have a use case that should move up? [Open an issue](https://github.com/ozimakov/sigstore-dotnet/issues/new/choose).
