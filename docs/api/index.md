---
title: API reference — Sigstore.Net
description: API reference for the Sigstore.Net NuGet package — Verifier, Signer, VerificationPolicy, ArtifactDigest, TUF client options, OIDC token providers, and exceptions.
---

# API reference

Generated from the XML documentation of the [Sigstore.Net](https://www.nuget.org/packages/Sigstore.Net) package.

## Start here

| Type | Purpose |
|---|---|
| <xref:Sigstore.Verification.Verifier> | Verify a bundle against an artifact or digest |
| <xref:Sigstore.Verification.VerificationPolicy> | Expected OIDC issuer and certificate identity |
| <xref:Sigstore.Verification.ArtifactDigest> | `sha256:` / `sha384:` / `sha512:` artifact digests |
| <xref:Sigstore.Verification.VerificationResult> | Signer identity, certificate chain, and log entry of a verified bundle |
| <xref:Sigstore.Signing.Signer> | Keyless signing of blobs and DSSE attestations |
| <xref:Sigstore.Signing.SigstoreSigningOptions> | Fulcio, Rekor, and OIDC settings for signing |
| <xref:Sigstore.Tuf.TufClientOptions> | TUF repository, cache, and refresh settings |
| <xref:Microsoft.Extensions.DependencyInjection.ServiceCollectionExtensions> | `AddSigstore()` and `AddSigstoreSigning()` |
| <xref:Sigstore.Exceptions.SigstoreException> | Base type of all failures |

## Namespaces

- <xref:Sigstore.Verification> — verification entry points and policies
- <xref:Sigstore.Signing> — signing entry points and options
- <xref:Sigstore.Oidc> — OIDC token providers (GitHub Actions, `SIGSTORE_ID_TOKEN`, static)
- <xref:Sigstore.Tuf> — trusted root and TUF client
- <xref:Sigstore.Exceptions> — typed failures
- `Dev.Sigstore.*`, `Io.Intoto` — generated [protobuf-specs](https://github.com/sigstore/protobuf-specs) message types
