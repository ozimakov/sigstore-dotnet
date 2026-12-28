---
title: Cosign Integration — sign with cosign, verify with .NET
description: Use cosign to sign container images and artifacts, then verify those bundles with sigstore-dotnet. Bundles are fully interoperable across clients.
---

# Cosign Integration

Like [sigstore-java](https://github.com/sigstore/sigstore-java) and [sigstore-python](https://github.com/sigstore/sigstore-python), sigstore-dotnet focuses on **artifact signing and verification**. Container image signing is handled by [cosign](https://github.com/sigstore/cosign) — the bundles are fully interoperable.

The examples use the `sigstore-dotnet` command-line tool (the conformance CLI built on this library):

```shell
dotnet tool install --global Sigstore.Net.Conformance
```

In application code, use `Verifier` and `Signer` as shown in [Getting Started](getting-started.md); a cosign bundle is verified exactly like any other bundle.

## Sign with cosign, verify with .NET

```bash
# Sign a blob with cosign and write a Sigstore bundle
# (--new-bundle-format is the default in cosign 3)
cosign sign-blob --yes --bundle bundle.sigstore.json --new-bundle-format artifact.tar.gz

# Verify the bundle with sigstore-dotnet
sigstore-dotnet verify-bundle \
  --bundle bundle.sigstore.json \
  --certificate-identity "..." \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  artifact.tar.gz
```

## Sign with .NET, verify with cosign

```bash
# Sign with sigstore-dotnet
sigstore-dotnet sign-bundle \
  --identity-token "$TOKEN" \
  --bundle artifact.sigstore.json \
  artifact.tar.gz

# Verify with cosign
cosign verify-blob \
  --bundle artifact.sigstore.json \
  --new-bundle-format \
  --certificate-identity "..." \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  artifact.tar.gz
```

## Interop guarantee

Cross-client compatibility is verified on every push by [interop tests](https://github.com/ozimakov/sigstore-dotnet/blob/main/.github/workflows/interop.yml) that sign and verify across cosign, sigstore-python, and sigstore-dotnet in both directions.
