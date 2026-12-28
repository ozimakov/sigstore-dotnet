---
_layout: landing
_disableToc: true
_disableAffix: true
_disableContribution: true
title: sigstore-dotnet — Sigstore signing and verification for .NET
description: Pure managed .NET library for Sigstore keyless signing and bundle verification. Fulcio, Rekor v1/v2, TUF, DSSE/in-toto, RFC 3161. Passes the sigstore-conformance suite and interoperates with cosign and sigstore-python. .NET 8–11.
---

# sigstore-dotnet

<div class="sd-hero">
  <div class="sd-eyebrow">Sigstore client for .NET</div>
  <h2 class="sd-title">Keyless signing and verification, <span>pure managed .NET</span></h2>
  <p class="sd-lead">Sign artifacts with your CI identity and verify Sigstore bundles from cosign, sigstore-python, GitHub attestations, and npm provenance — no private keys to manage, no native binaries to ship.</p>
  <div class="sd-actions">
    <a class="sd-btn sd-btn-primary" href="articles/getting-started.md"><i class="bi bi-rocket-takeoff"></i> Get started</a>
    <a class="sd-btn sd-btn-ghost" href="api/index.md"><i class="bi bi-book"></i> API reference</a>
    <a class="sd-btn sd-btn-ghost" href="https://github.com/ozimakov/sigstore-dotnet"><i class="bi bi-github"></i> GitHub</a>
  </div>
  <div class="sd-install"><span class="sd-prompt">$</span> dotnet add package Sigstore.Net</div>
  <div class="sd-badges">
    <a href="https://www.nuget.org/packages/Sigstore.Net"><img alt="NuGet version" src="https://img.shields.io/nuget/v/Sigstore.Net?color=5b3fd6&amp;label=NuGet"></a>
    <a href="https://www.nuget.org/packages/Sigstore.Net"><img alt="NuGet downloads" src="https://img.shields.io/nuget/dt/Sigstore.Net?color=5b3fd6&amp;label=downloads"></a>
    <a href="https://github.com/ozimakov/sigstore-dotnet/actions/workflows/ci.yml"><img alt="CI, conformance and interop" src="https://img.shields.io/github/actions/workflow/status/ozimakov/sigstore-dotnet/ci.yml?branch=main&amp;label=CI%20%2B%20conformance"></a>
    <a href="https://scorecard.dev/viewer/?uri=github.com/ozimakov/sigstore-dotnet"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/ozimakov/sigstore-dotnet/badge"></a>
  </div>
</div>

<div class="sd-section">
  <div class="sd-stats">
    <div class="sd-stat"><strong>100%</strong><span>sigstore-conformance v0.0.30</span></div>
    <div class="sd-stat"><strong>.NET 8–11</strong><span>one package, four runtimes</span></div>
    <div class="sd-stat"><strong>0</strong><span>native dependencies or <code>unsafe</code></span></div>
    <div class="sd-stat"><strong>Interop</strong><span>cosign and sigstore-python, both directions</span></div>
  </div>
</div>

<div class="sd-section">
  <h2>Why sigstore-dotnet</h2>
  <p class="sd-sub">A complete Sigstore client that follows the client specification, tested against the same suite as the Go, Python, Java, and JavaScript clients.</p>
  <div class="sd-grid">
    <div class="sd-card"><span class="sd-icon"><i class="bi bi-shield-check"></i></span><h3>Strict verification</h3><p>Certificate chain and SCT, identity policy, signing time, Rekor inclusion proof, checkpoint and entry body, and signature — every step mandatory, every failure typed.</p></div>
    <div class="sd-card"><span class="sd-icon"><i class="bi bi-key"></i></span><h3>Keyless signing</h3><p>Exchange a GitHub Actions or other OIDC token for a short-lived Fulcio certificate, log to Rekor v1 or v2, add RFC 3161 timestamps, and emit a v0.3 bundle.</p></div>
    <div class="sd-card"><span class="sd-icon"><i class="bi bi-diagram-3"></i></span><h3>Spec-compliant TUF</h3><p>Trust roots come from the Sigstore TUF repository, bootstrapped from an embedded root with rotation, threshold, rollback, and expiry checks, cached on disk.</p></div>
    <div class="sd-card"><span class="sd-icon"><i class="bi bi-file-earmark-lock"></i></span><h3>Attestations</h3><p>Sign and verify DSSE envelopes with in-toto statements; match artifacts by bytes or by sha256, sha384, or sha512 digest.</p></div>
    <div class="sd-card"><span class="sd-icon"><i class="bi bi-boxes"></i></span><h3>Built for .NET apps</h3><p><code>AddSigstore()</code> for dependency injection, <code>IHttpClientFactory</code>, <code>ILogger</code>, cancellation everywhere, and nullable-annotated APIs.</p></div>
    <div class="sd-card"><span class="sd-icon"><i class="bi bi-cpu"></i></span><h3>Runs anywhere</h3><p>Pure managed code on BCL cryptography (BouncyCastle only for Ed25519): Windows, Linux, macOS, containers, and ARM64.</p></div>
  </div>
</div>

<div class="sd-section">
  <h2>Verify in a few lines</h2>
  <p class="sd-sub">Check that a release was signed by your GitHub Actions workflow — and nobody else.</p>

```csharp
builder.Services.AddSigstore();

// ...
public sealed class ReleaseVerifier(Verifier verifier)
{
    public Task<VerificationResult> VerifyAsync(string bundleJson, byte[] artifact, CancellationToken ct) =>
        verifier.VerifyAsync(bundleJson, artifact,
            VerificationPolicy.ForGitHubActions("my-org/my-repo", "refs/heads/main"), ct);
}
```

</div>

<div class="sd-section">
  <h2>Learn more</h2>
  <div class="sd-grid">
    <a class="sd-card" href="articles/introduction.md"><span class="sd-icon"><i class="bi bi-lightbulb"></i></span><h3>Introduction to Sigstore</h3><p>Fulcio, Rekor, TUF, and bundles — the concepts in ten minutes.</p></a>
    <a class="sd-card" href="articles/getting-started.md"><span class="sd-icon"><i class="bi bi-play-circle"></i></span><h3>Getting started</h3><p>Install, register, verify, and sign.</p></a>
    <a class="sd-card" href="articles/verification.md"><span class="sd-icon"><i class="bi bi-patch-check"></i></span><h3>Verification</h3><p>Identity and build-claim policies, digests, managed keys, offline trust roots.</p></a>
    <a class="sd-card" href="articles/cli.md"><span class="sd-icon"><i class="bi bi-terminal"></i></span><h3>Command-line tool</h3><p>Sign and verify from the shell with cosign-style flags.</p></a>
    <a class="sd-card" href="articles/cosign-integration.md"><span class="sd-icon"><i class="bi bi-box-seam"></i></span><h3>Cosign integration</h3><p>Verify cosign bundles from .NET and vice versa.</p></a>
    <a class="sd-card" href="articles/architecture.md"><span class="sd-icon"><i class="bi bi-layers"></i></span><h3>Architecture</h3><p>The verification and signing pipelines step by step.</p></a>
    <a class="sd-card" href="stats.md"><span class="sd-icon"><i class="bi bi-graph-up"></i></span><h3>Project stats</h3><p>Downloads, releases, OpenSSF Scorecard, and contributors.</p></a>
  </div>
</div>
