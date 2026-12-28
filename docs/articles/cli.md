---
title: Command-line tool — sign and verify Sigstore bundles from the shell
description: Install the sigstore-dotnet .NET tool to sign files with keyless Sigstore signatures and verify bundles by identity, GitHub repository, commit, and trigger — with cosign-style flags.
---

# Command-line tool

`sigstore-dotnet` is a [.NET tool](https://learn.microsoft.com/dotnet/core/tools/global-tools) built on the library. It signs and verifies Sigstore bundles with flags modeled on `cosign sign-blob` / `cosign verify-blob`, and it is the client the [sigstore-conformance](https://github.com/sigstore/sigstore-conformance) suite runs.

```bash
dotnet tool install --global Sigstore.Net.Conformance
sigstore-dotnet --help
```

## Sign

```bash
sigstore-dotnet sign release.tar.gz            # writes release.tar.gz.sigstore.json
sigstore-dotnet sign statement.json --in-toto  # DSSE attestation of an in-toto statement
```

The OIDC token comes from GitHub Actions (job needs `permissions: id-token: write`), then `SIGSTORE_ID_TOKEN`, or `--identity-token`. Fulcio, Rekor, and the timestamp authority are selected from the Sigstore signing config, so production bundles carry an RFC 3161 timestamp. `--staging` signs against the staging instance.

## Verify

```bash
# Signed by a workflow of my-org/my-repo on a tag, from a specific commit, on push
sigstore-dotnet verify release.tar.gz \
  --github-repository my-org/my-repo \
  --github-ref refs/tags/v1.2.0 \
  --certificate-github-workflow-sha 4f1c7e0b9a2d3c5e6f708192a3b4c5d6e7f80912 \
  --certificate-github-workflow-trigger push

# Signed by a person or service account
sigstore-dotnet verify release.tar.gz \
  --certificate-identity release-bot@my-org.example \
  --certificate-oidc-issuer https://accounts.google.com

# Only the digest is available
sigstore-dotnet verify sha256:9f86d0... --bundle release.tar.gz.sigstore.json --github-repository my-org/my-repo
```

| Option | Meaning |
|---|---|
| `--bundle PATH` | Bundle to verify (default `FILE.sigstore.json`) |
| `--certificate-identity ID` / `--certificate-identity-regexp RE` | Signer identity (SAN), exact or regex; needs `--certificate-oidc-issuer` |
| `--github-repository OWNER/REPO` | Signed by GitHub Actions in this repository; `--github-ref` and `--github-workflow` narrow it |
| `--certificate-github-workflow-sha`, `-trigger`, `-ref`, `-repository` | Require the commit, event, ref, or source repository recorded by Fulcio |
| `--require-extension OID=VALUE` | Require any [Fulcio extension](https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md) (repeatable) |
| `--key PATH` | Verify a managed-key bundle with a PEM public key |
| `--trusted-root PATH` | Use this `trusted_root.json` instead of TUF (offline) |
| `--staging` | Use the Sigstore staging trust root |
| `--json` | Print the verified identity, extensions, and log index as JSON |

Exit codes: `0` verified or signed, `1` verification or signing failed (reason on stderr), `2` usage error. The policy options map to `VerificationPolicy` and `RequireExtension` in the library; see [Verification](verification.md).
