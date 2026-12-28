---
title: Architecture — verification and signing pipelines
description: How sigstore-dotnet is organized internally — the verification pipeline, signing pipeline, trust-root model, and Rekor v1/v2 entry handling.
---

# Architecture

## Verification pipeline (v0.1)

Verification is implemented as an ordered pipeline with typed failures at each step:

```
                    +----------------+
                    |  Bundle JSON   |
                    +--------+-------+
                             |
                             v
               +-------------+-------------+
               | 1. Parse bundle (proto) |
               +-------------+-------------+
                             |
                             v
               +-------------+-------------+
               | 2. Trusted root (TUF)   |
               +-------------+-------------+
                             |
                             v
               +-------------+-------------+
               | 3. Fulcio chain build   |
               +-------------+-------------+
                             |
                             v
               +-------------+-------------+
               | 4. Identity policy        |
               +-------------+-------------+
                             |
                             v
               +-------------+-------------+
               | 5. Validity window        |
               |    (Rekor time / RFC3161)|
               +-------------+-------------+
                             |
                             v
               +-------------+-------------+
               | 6. Rekor inclusion proof|
               |    + checkpoint / SET    |
               +-------------+-------------+
                             |
                             v
               +-------------+-------------+
               | 7. (implicit in 6)       |
               +-------------+-------------+
                             |
                             v
               +-------------+-------------+
               | 8. Artifact signature    |
               +-------------+-------------+
                             |
                             v
                    +--------+---------+
                    | VerificationResult |
                    +--------------------+
```

Steps map to exceptions rooted at `SigstoreException` (for example `TrustedRootException`, `InclusionProofException`).

## Managed cryptography

Enterprise .NET deployments often disallow native/P-Invoke cryptographic libraries. This project uses `System.Security.Cryptography` for ECDSA and RSA, and **BouncyCastle.Cryptography** (pure managed .NET) for Ed25519 signature verification. No native or P/Invoke crypto dependencies are used.

## TUF trust bootstrap

The trusted root (`trusted_root.json`) and signing config (`signing_config.v0.2.json`) are TUF targets of the Sigstore repository (`tuf-repo-cdn.sigstore.dev`, or staging). `TufClient` implements the [TUF client workflow](https://theupdateframework.github.io/specification/latest/#detailed-client-workflow):

1. Load trusted root metadata: the newest cached root that verifies, else the root embedded in the package (`Tuf/Embedded/*.root.json`) or `TufClientOptions.InitialRootJson`.
2. Walk `N+1.root.json` updates, each signed by a threshold of both the old and the new root keys; reject expired final roots; discard cached timestamp/snapshot after key rotation.
3. Fetch `timestamp.json`, then the snapshot and targets versions it names (consistent snapshots), checking thresholds, expiry, version rollback, and the hashes and lengths of each role.
4. Download the target by hash and verify its length and digests.

Verified metadata is cached under `TufClientOptions.CacheDirectory` and re-checked after `RefreshInterval`.

## Conformance runner

`Sigstore.Conformance` is packaged as a .NET global tool (`PackAsTool`) with command name `sigstore-dotnet`. It wires CLI flags to `Verifier` and is the binary exercised by `sigstore/sigstore-conformance`.

## Not in scope

- **KMS** integrations and key management.
- **OCI** registry access — use [cosign](cosign-integration.md) for container images; bundles are interoperable.
