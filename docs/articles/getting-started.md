---
title: Getting Started with sigstore-dotnet
description: Install Sigstore.Net, verify a Sigstore bundle, and sign artifacts keylessly from .NET. Dependency injection setup, identity policies, digests, managed keys, staging, and offline trust roots.
---

# Getting Started

## Install

```shell
dotnet add package Sigstore.Net
```

The package targets .NET 8, 9, 10, and 11 and has no native dependencies.

## Verify a bundle

Register the services once:

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#register-verification)]

Inject `Verifier` and verify a bundle (`*.sigstore.json`) against the artifact and an identity policy:

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#verify-github-actions)]

On success `VerifyAsync` returns a `VerificationResult`; on any failure it throws a subclass of `SigstoreException` — there is no "soft fail" result to forget to check.

The trusted root (Fulcio CAs, Rekor and CT log keys, TSAs) is fetched from the Sigstore [TUF](https://theupdateframework.io/) repository on first use, verified from the root embedded in the package, and cached on disk. See [Verification](verification.md) for policies, digests, managed keys, and offline use.

## Sign an artifact

Signing needs an OIDC identity token. In GitHub Actions (with `permissions: id-token: write`) the token is obtained automatically, and the `SIGSTORE_ID_TOKEN` environment variable is honored everywhere; otherwise supply one:

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#register-signing)]

Sign bytes and write the bundle:

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#sign-blob)]

Sign an in-toto attestation as a DSSE envelope:

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#sign-dsse)]

Sign several artifacts with one token and one certificate:

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#sign-batch)]

The signer reads the Sigstore *signing config* from TUF and uses the Fulcio, Rekor (v1 or v2), and timestamp authority endpoints it lists, so bundles carry an RFC 3161 timestamp and follow Sigstore's infrastructure changes without code changes. To pin endpoints instead (for example a private deployment):

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#register-pinned)]

Bundles are standard Sigstore bundles (v0.3): `cosign verify-blob --bundle`, `sigstore-python verify`, and every other conformant client accept them. See [Cosign Integration](cosign-integration.md).

## Staging

Use the Sigstore staging instance for tests that must not write to the production transparency log. Pointing TUF at staging switches both the trusted root and the signing config:

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#register-staging)]

## Next steps

- [Verification](verification.md) — policies, digest and managed-key modes, offline trust roots, error handling
- [Architecture](architecture.md) — what each verification and signing step checks
- [API reference](xref:Sigstore.Verification.Verifier)
