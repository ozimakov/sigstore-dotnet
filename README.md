# sigstore-dotnet

Managed .NET client library for [Sigstore](https://www.sigstore.dev/): keyless signing and bundle verification. Pure managed code on `System.Security.Cryptography` (+ [BouncyCastle](https://www.bouncycastle.org/csharp/) for Ed25519) — no native binaries, no `unsafe`. Targets .NET 8, 9, 10, and 11.

[![NuGet](https://img.shields.io/nuget/v/Sigstore.Net?label=NuGet&color=004880)](https://www.nuget.org/packages/Sigstore.Net)
[![CI + conformance + interop](https://img.shields.io/github/actions/workflow/status/ozimakov/sigstore-dotnet/ci.yml?branch=main&label=CI%20%2B%20conformance%20%2B%20interop)](https://github.com/ozimakov/sigstore-dotnet/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/ozimakov/sigstore-dotnet)](https://github.com/ozimakov/sigstore-dotnet/blob/main/LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8%20%7C%209%20%7C%2010%20%7C%2011-512BD4)](https://dotnet.microsoft.com)

**Documentation:** [sigstore.zimakov.net](https://sigstore.zimakov.net) · [Getting started](https://sigstore.zimakov.net/articles/getting-started.html) · [Verification](https://sigstore.zimakov.net/articles/verification.html) · [API reference](https://sigstore.zimakov.net/api/index.html)

## What is Sigstore?

[Sigstore](https://www.sigstore.dev/) makes software signing transparent and keyless. Signers prove who they are with an OIDC token (GitHub Actions, Google, Microsoft, …) and receive a short-lived certificate from [Fulcio](https://github.com/sigstore/fulcio); every signature is recorded in the [Rekor](https://github.com/sigstore/rekor) transparency log; clients get their trust roots via [TUF](https://theupdateframework.io/). Verifiers check *what* was signed and *who* signed it — no long-lived keys to manage or leak.

## Features

- **Verification** of Sigstore bundles v0.1–v0.3: `messageSignature` and DSSE (in-toto attestations), keyless or managed key, by artifact bytes or by `sha256`/`sha384`/`sha512` digest.
- **Strict checks** per the [client specification](https://github.com/sigstore/architecture-docs/blob/main/client-spec.md): Fulcio chain and SCT, identity policy on the certificate SAN, signing time (Rekor integrated time + SET, RFC 3161 timestamps), Rekor v1/v2 inclusion proofs and checkpoints, log-entry body cross-check, and signature.
- **Keyless signing**: OIDC → Fulcio → Rekor v1 or v2 → RFC 3161 timestamp → bundle v0.3, with endpoints selected from the Sigstore signing config. Blobs, DSSE attestations, and batches.
- **TUF client** following the TUF specification, bootstrapped from an embedded Sigstore root, with on-disk caching; or pin a `trusted_root.json` for offline use.
- **Algorithms**: ECDSA P-256/P-384/P-521, RSA PKCS#1 v1.5 and PSS, Ed25519.
- **.NET integration**: `AddSigstore()` / `AddSigstoreSigning()`, `IHttpClientFactory`, `ILogger`, cancellation, nullable annotations.
- **Conformance**: passes the [sigstore-conformance](https://github.com/sigstore/sigstore-conformance) v0.0.30 suite (157 tests) on .NET 8, 9, 10, and 11, and interoperates with cosign and sigstore-python in both directions — on every push.

## Install

```shell
dotnet add package Sigstore.Net
```

## Verify

```csharp
// Program.cs
builder.Services.AddSigstore();
```

```csharp
public sealed class ReleaseVerifier(Verifier verifier)
{
    public async Task VerifyAsync(string bundleJson, byte[] artifact, CancellationToken ct)
    {
        // Accept only bundles signed by any workflow of my-org/my-repo running on main.
        VerificationPolicy policy = VerificationPolicy.ForGitHubActions(
            repository: "my-org/my-repo",
            gitRef: "refs/heads/main");

        VerificationResult result = await verifier.VerifyAsync(bundleJson, artifact, policy, ct);

        Console.WriteLine($"Signed by {result.SignerIdentity.Subject} ({result.SignerIdentity.OidcIssuer})");
    }
}
```

`VerifyAsync` throws a `SigstoreException` subclass on any failure. Other policies:

| Policy | Matches |
|---|---|
| `VerificationPolicy.ForGitHubActions(repository, gitRef, workflow?)` | `https://github.com/{repository}/.github/workflows/{workflow}@{gitRef}` from GitHub Actions |
| `VerificationPolicy.ForExact(issuer, identity)` | Exact issuer and certificate identity (e-mail, URI) |
| `VerificationPolicy.ForRegexSubject(issuer, pattern)` | Exact issuer, regex on the identity |
| `policy.RequireExtension(FulcioOids.SourceRepositoryDigest, sha)` | Also require a Fulcio build/source claim (commit, ref, trigger, runner, …); chainable |

Without a host:

```csharp
using ServiceProvider provider = new ServiceCollection().AddSigstore().BuildServiceProvider();
Verifier verifier = provider.GetRequiredService<Verifier>();
```

Digest-only, managed-key, and offline verification: see [Verification](https://sigstore.zimakov.net/articles/verification.html).

```csharp
ArtifactDigest digest = ArtifactDigest.Parse("sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08");
VerificationResult result = await verifier.VerifyAsync(bundleJson, digest, policy, ct);

VerificationResult keyed = await verifier.VerifyWithKeyAsync(bundleJson, artifact, publicKeyPem, trustedRootJson: null, ct);
```

## Sign

```csharp
// Without a TokenProvider, the token comes from GitHub Actions (id-token: write)
// or the SIGSTORE_ID_TOKEN environment variable.
builder.Services.AddSigstoreSigning();
```

```csharp
public sealed class ReleaseSigner(Signer signer)
{
    public async Task SignAsync(byte[] artifact, CancellationToken ct)
    {
        SigningResult result = await signer.SignAsync(artifact, ct);
        await File.WriteAllTextAsync("artifact.sigstore.json", result.BundleJson, ct);
    }
}
```

Endpoints come from the Sigstore signing config in TUF (Fulcio, Rekor v1 or v2, and an RFC 3161 timestamp authority), like sigstore-python, sigstore-go, and cosign; set `options.Services` (or `FulcioUrl`/`RekorUrl`/`TsaUrl`) to pin them. `SignDsseAsync(payload, payloadType, ct)` signs in-toto attestations; `SignBatchAsync(artifacts, ct)` signs many artifacts with one certificate. Token providers: `GitHubActionsTokenProvider`, `EnvVarTokenProvider` (`SIGSTORE_ID_TOKEN`), `AmbientTokenProvider` (both, the default), `StaticTokenProvider`.

Bundles verify with `cosign verify-blob --bundle` and `sigstore-python verify`; see [Cosign Integration](https://sigstore.zimakov.net/articles/cosign-integration.html) for container images.

## Command line

```bash
dotnet tool install --global Sigstore.Net.Conformance
sigstore-dotnet sign release.tar.gz
sigstore-dotnet verify release.tar.gz --github-repository my-org/my-repo --certificate-github-workflow-sha "$SHA"
```

Flags follow `cosign verify-blob`; see [Command-line tool](https://sigstore.zimakov.net/articles/cli.html).

## Trusted root

By default the trusted root is fetched from the Sigstore public-good TUF repository and cached (`LocalApplicationData/sigstore-dotnet/tuf`). Configure or replace it:

```csharp
services.AddSigstore(tuf =>
{
    tuf.CacheDirectory = "/var/cache/sigstore";
    tuf.RefreshInterval = TimeSpan.FromHours(1);
    // tuf.MetadataUrl = TufClientOptions.StagingMetadataUrl;  // staging
});

// Air-gapped: pass a trusted_root.json explicitly.
VerificationResult result = await verifier.VerifyAsync(bundleJson, artifact, policy, trustedRootJson, ct);
```

## Testing

| Suite | Scope | Runs |
|---|---|---|
| Unit tests | Parsers, crypto, TUF client (offline fixtures), log-entry checks, signing round trips | Every push; Linux, Windows, macOS × .NET 8–11 |
| [sigstore-conformance](https://github.com/sigstore/sigstore-conformance) v0.0.30 | 157 cross-client sign/verify tests against production and staging | Every push (same-repo), weekly |
| Interop | .NET ↔ sigstore-python ↔ cosign: blobs, DSSE, digests, tampering, wrong identity, CLI with GitHub claims and TSA | Every push (same-repo), weekly |

All three run from the [CI workflow](https://github.com/ozimakov/sigstore-dotnet/actions/workflows/ci.yml); macOS unit tests run in a [separate workflow](https://github.com/ozimakov/sigstore-dotnet/actions/workflows/macos.yml) because hosted macOS runners are capacity-limited.

## Architecture

See [Architecture](https://sigstore.zimakov.net/articles/architecture.html) for the verification and signing pipelines step by step, and [CHANGELOG.md](https://github.com/ozimakov/sigstore-dotnet/blob/main/CHANGELOG.md) for release history.

## Contributing

Bug reports, features, docs, and conformance coverage are welcome — see [CONTRIBUTING.md](https://github.com/ozimakov/sigstore-dotnet/blob/main/CONTRIBUTING.md) and the [roadmap](https://github.com/ozimakov/sigstore-dotnet/blob/main/ROADMAP.md).

## Security

Report vulnerabilities through [GitHub private advisories](https://github.com/ozimakov/sigstore-dotnet/security/advisories/new), not public issues. See [SECURITY.md](https://github.com/ozimakov/sigstore-dotnet/blob/main/SECURITY.md).

## License

[Apache License 2.0](https://github.com/ozimakov/sigstore-dotnet/blob/main/LICENSE)
