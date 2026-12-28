# Contributing to sigstore-dotnet

Thank you for your interest in contributing. All forms of contribution are welcome — bug reports, feature requests, documentation improvements, and pull requests.

## Code of conduct

Please be respectful and constructive in all interactions. This project follows the [Contributor Covenant](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).

## Reporting bugs and requesting features

Open an issue using the appropriate template. For bugs, include a minimal reproduction, the package version, target framework, and operating system. For feature requests, describe the motivation and sketch the desired API.

To report a **security vulnerability**, use [GitHub's private advisory system](https://github.com/ozimakov/sigstore-dotnet/security/advisories/new). Do not open a public issue. See [SECURITY.md](SECURITY.md) for the full policy.

## Development setup

**Prerequisites:** .NET SDK 11 (pinned in `global.json`) plus the .NET 8, 9, and 10 runtimes to run the tests for every target framework.

```bash
git clone https://github.com/ozimakov/sigstore-dotnet.git
cd sigstore-dotnet
dotnet restore sigstore-dotnet.sln
dotnet build sigstore-dotnet.sln -c Release
```

## Running tests

### Unit tests (all TFMs)

```bash
bash scripts/test-all-frameworks.sh
```

This builds the solution once in Release mode and then runs the test suite against net8.0, net9.0, net10.0, and net11.0 in sequence. It exits with a non-zero status if any framework fails.

### Single framework

```bash
dotnet test sigstore-dotnet.sln -c Release --framework net10.0 --nologo
```

### Integration tests

The `Sigstore.Integration.Tests` project contains tests against the live Sigstore Public Good Instance. They are skipped by default because they require network access and are non-deterministic. To run them, remove the `Skip` attribute from the test and run:

```bash
dotnet test tests/Sigstore.Integration.Tests --framework net10.0 --nologo
```

### Conformance tests

The [sigstore-conformance](https://github.com/sigstore/sigstore-conformance) suite and the cosign/sigstore-python interop tests run from the CI workflow on every push to this repository and on same-repo pull requests (they need a GitHub OIDC token, so they are skipped for forks). To run the verification tests locally:

```bash
# Build the conformance CLI
dotnet publish src/Sigstore.Conformance -c Release -f net10.0 -o ./sigstore-tool

# Install and run the suite (Python 3)
git clone --branch v0.0.30 https://github.com/sigstore/sigstore-conformance
pip install -r sigstore-conformance/requirements.txt
pytest sigstore-conformance/test --entrypoint "$PWD/sigstore-tool/sigstore-dotnet" --skip-signing
```

Signing tests need a live identity token and are easiest to run in CI.

## Code style

All formatting rules are defined in `.editorconfig` at the repository root. The project enforces `TreatWarningsAsErrors=true` — all compiler warnings are errors. Run `dotnet build` before opening a PR to confirm there are no warnings.

Key conventions:
- C# 12 language version (`LangVersion=12.0`)
- Nullable reference types enabled everywhere
- Implicit usings enabled
- No native cryptographic dependencies — stay within `System.Security.Cryptography`

## Pull requests

1. Fork the repository and create a branch from `main`
2. Make your changes with tests
3. Run `scripts/test-all-frameworks.sh` to verify all TFMs pass
4. Update `CHANGELOG.md` under the `[Unreleased]` section
5. For changes on the verification or TUF hot paths, compare [benchmarks](benchmarks/README.md) before and after.
6. Update `docs/` if your change affects the public API or verification behaviour. Code shown in the docs lives in `samples/Sigstore.Samples` (compiled in CI) and is included by region — edit it there.
7. Open a pull request — the PR template will guide you through the checklist

**Cryptographic and protocol changes** must reference the relevant specification (RFC, Sigstore client spec, protobuf definitions, or Rekor API documentation) in code comments where the rationale is not obvious.

## Commit messages

Use the imperative mood and keep the subject line under 72 characters. Reference related issues where applicable:

```
fix: wrap InvalidJsonException in BundleParseException (#42)
feat: add ForOciArtifact verification policy
docs: document RFC 3161 timestamp validation in architecture.md
```

## Release process

Releases are automatic. To release `X.Y.Z`:

1. Update `CHANGELOG.md`: move items from `[Unreleased]` to a new `## [X.Y.Z] — YYYY-MM-DD` section and update the diff links at the bottom
2. Set `<Version>X.Y.Z</Version>` in `Directory.Build.props` (semver: no public API removed → minor or patch)
3. Merge to `main`

The [release workflow](.github/workflows/release.yml) sees a version without a `vX.Y.Z` tag, builds and tests every target, packs and attests both packages, pushes them to NuGet (trusted publishing), and creates the `vX.Y.Z` tag and GitHub Release with the CHANGELOG section as notes. It fails without publishing if the CHANGELOG section is missing. Publishing a GitHub Release by hand still triggers the same workflow
