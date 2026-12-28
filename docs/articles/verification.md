---
title: Verifying Sigstore bundles in .NET
description: How sigstore-dotnet verifies Sigstore bundles — identity policies (GitHub Actions, exact, regex), artifact bytes or sha256/sha384/sha512 digests, managed keys, offline trusted roots, TUF, and typed failures.
---

# Verification

`Verifier` checks that a Sigstore bundle is a valid signature over your artifact **and** that the signer is who you expect. Every check is mandatory; any failure throws.

## Identity policies

A keyless signature is only meaningful together with *who* signed. `VerificationPolicy` pins the OIDC issuer exactly and matches the certificate identity (the Subject Alternative Name: e-mail, URI, or Fulcio `otherName`).

- **`ForGitHubActions(repository, gitRef, workflow?)`** — release artifacts built in GitHub Actions. Issuer `https://token.actions.githubusercontent.com`; identity `https://github.com/{repository}/.github/workflows/{workflow}@{gitRef}`, any workflow when `workflow` is omitted.
- **`ForExact(issuer, identity)`** — a service account or a single person: exact issuer and exact identity.
- **`ForRegexSubject(issuer, pattern)`** — several workflows, branches, or tags: exact issuer, regular expression on the identity.

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#verify-exact)]

For regex policies, anchor the pattern (`^...$`) and escape dots — an unanchored pattern can match an attacker-controlled identity that merely *contains* yours.

`VerificationResult.SignerIdentity` reports the issuer, the primary SAN (`Subject`), all SAN values (`SubjectAlternativeNames`), and the Fulcio certificate extensions (`Extensions`, keyed by OID).

### Build and source claims

Fulcio certificates for CI workloads also record *how* the artifact was built: source repository and commit, ref, trigger, runner environment, workflow run. `RequireExtension(oid, value)` adds an exact-match requirement and returns a new policy; chain it to require several (all must match, as with cosign's `--certificate-github-workflow-*` flags). `FulcioOids` names every [Fulcio extension](https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md).

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#verify-extensions)]

## What is verified

For a keyless bundle, in order:

1. **Bundle** — parsed as a Sigstore bundle v0.1, v0.2, or v0.3 (protobuf JSON).
2. **Trusted root** — from TUF (default) or supplied by you.
3. **Certificate chain** — the Fulcio leaf chains to a CA in the trusted root that was valid at signing time; the embedded SCT is verified against a CT log key.
4. **Identity policy** — issuer and SAN, as above.
5. **Signing time** — from the transparency log entry (Rekor v1 `integratedTime`, authenticated by its SET) or RFC 3161 timestamps; it must fall inside the certificate's validity window and the validity periods of the CA, log, and TSA keys.
6. **Transparency log** — the entry is from a log in the trusted root (matched by log ID); the inclusion proof and signed checkpoint verify; and the logged body (`hashedrekord`, `dsse`, `intoto`; Rekor v1 and v2) names the same artifact digest, signature, and certificate as the bundle.
7. **Signature** — over the artifact (`messageSignature`) or over the DSSE pre-authentication encoding (`dsseEnvelope`), with the leaf certificate's key.

Supported keys: ECDSA P-256 / P-384 / P-521, RSA (PKCS#1 v1.5 and PSS), and Ed25519.

## Artifact bytes or a digest

Pass the artifact bytes, or — when you only have its digest, for example from a container registry or an in-toto subject — an `ArtifactDigest`:

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#verify-digest)]

`ArtifactDigest.Parse` accepts `sha256:`, `sha384:`, and `sha512:` hex digests. For `messageSignature` bundles the digest must equal the bundle's message digest and the signature is verified over it; for DSSE in-toto bundles it must match one of the statement's subjects.

## Managed keys

Bundles signed with a long-lived key (for example `cosign sign-blob --key`) carry a public-key hint instead of a certificate. Verify them against the PEM public key; there is no identity policy:

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#verify-key)]

## Trusted root and TUF

By default the trusted root is fetched from the Sigstore public-good TUF repository (`https://tuf-repo-cdn.sigstore.dev`). The client follows the TUF specification: it starts from the root metadata embedded in the package, walks root rotations, checks signature thresholds, expiry, rollback, and target hashes, and caches metadata on disk. Configure it with `AddSigstore(tuf => ...)`:

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#register-tuf)]

`TufClientOptions` also accepts another repository (`MetadataUrl`, `TargetsUrl`) with its initial root (`InitialRootJson`).

For air-gapped systems or reproducible tests, pin the trusted root instead:

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#verify-offline)]

## Failures

All failures derive from `SigstoreException`:

| Exception | Meaning |
|---|---|
| `BundleParseException` | Not a valid Sigstore bundle, or unsupported media type |
| `TrustedRootException` | TUF update or trusted-root parsing failed |
| `CertificateValidationException` | Chain, SCT, or validity-window failure |
| `IdentityPolicyException` | Signed by a different issuer or identity |
| `TransparencyLogException` | Unknown log, bad inclusion proof, checkpoint, SET, or a log entry that doesn't match the bundle |
| `SignatureVerificationException` | Signature or digest mismatch, unsupported algorithm |

[!code-csharp[](../../samples/Sigstore.Samples/Snippets.cs#verify-errors)]
