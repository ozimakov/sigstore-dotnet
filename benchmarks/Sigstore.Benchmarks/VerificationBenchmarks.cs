using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Dev.Sigstore.Trustroot.V1;
using Microsoft.Extensions.Logging.Abstractions;
using Sigstore.Bundle;
using Sigstore.Crypto;
using Sigstore.Fulcio;
using Sigstore.Rekor;
using Sigstore.Time;
using Sigstore.Tuf;
using Sigstore.Verification;

namespace Sigstore.Benchmarks;

/// <summary>
/// Offline verification of keyless bundles (Fulcio chain, SCT, Rekor SET and inclusion proof, signature) against a
/// test trusted root. Fixtures were produced by the library's signing pipeline with test Fulcio/Rekor keys.
/// </summary>
[MemoryDiagnoser]
public class VerificationBenchmarks
{
    private const string Issuer = "https://accounts.example.com";
    private const string Identity = "signer@test.example.com";

    private Verifier _verifier = null!;
    private VerificationPolicy _policy = null!;
    private string _trustedRootJson = null!;
    private string _bundleJson = null!;
    private string _dsseBundleJson = null!;
    private byte[] _artifact = null!;
    private byte[] _statement = null!;
    private ArtifactDigest _digest = null!;

    [GlobalSetup]
    public void Setup()
    {
        string dir = Path.Combine(AppContext.BaseDirectory, "Fixtures");
        _trustedRootJson = File.ReadAllText(Path.Combine(dir, "trusted_root.json"));
        _bundleJson = File.ReadAllText(Path.Combine(dir, "artifact.bin.sigstore.json"));
        _dsseBundleJson = File.ReadAllText(Path.Combine(dir, "statement.sigstore.json"));
        _statement = File.ReadAllBytes(Path.Combine(dir, "statement.json"));

        // The 1 MiB artifact is regenerated (seeded) instead of committed.
        _artifact = new byte[1024 * 1024];
        new Random(42).NextBytes(_artifact);
        _digest = ArtifactDigest.Compute(HashAlgorithmName.SHA256, _artifact);

        _policy = VerificationPolicy.ForExact(Issuer, Identity);
        _verifier = new Verifier(
            new VerificationPipeline(
                new BundleParser(),
                new CertificateVerifier(),
                new TransparencyLogVerifier(),
                new SignatureVerifier(),
                new DefaultSystemClock(),
                NullLogger<VerificationPipeline>.Instance),
            new NoTufClient(),
            NullLogger<Verifier>.Instance);

        // Fail fast if a fixture no longer verifies.
        if (!VerifyMessageSignature().GetAwaiter().GetResult().IsSuccess || !VerifyDsse().GetAwaiter().GetResult().IsSuccess)
        {
            throw new InvalidOperationException("Fixture bundle did not verify.");
        }
    }

    [Benchmark(Description = "SHA-256 of the 1 MiB artifact (reference)")]
    public byte[] HashArtifact() => SHA256.HashData(_artifact);

    [Benchmark(Description = "Parse bundle JSON")]
    public SigstoreBundle ParseBundle() => new BundleParser().Parse(_bundleJson);

    [Benchmark(Description = "Parse trusted root JSON")]
    public TrustedRoot ParseTrustedRoot() => TrustedRootLoader.Parse(_trustedRootJson);

    [Benchmark(Baseline = true, Description = "Verify message signature (1 MiB artifact)")]
    public Task<VerificationResult> VerifyMessageSignature() =>
        _verifier.VerifyAsync(_bundleJson, _artifact, _policy, _trustedRootJson, CancellationToken.None);

    [Benchmark(Description = "Verify message signature (digest only)")]
    public Task<VerificationResult> VerifyDigest() =>
        _verifier.VerifyAsync(_bundleJson, _digest, _policy, _trustedRootJson, CancellationToken.None);

    [Benchmark(Description = "Verify DSSE in-toto attestation")]
    public Task<VerificationResult> VerifyDsse() =>
        _verifier.VerifyAsync(_dsseBundleJson, _statement, _policy, _trustedRootJson, CancellationToken.None);

    private sealed class NoTufClient : ITufClient
    {
        public Task<TrustedRoot> FetchPublicGoodTrustedRootAsync(CancellationToken cancellationToken) =>
            throw new InvalidOperationException("Benchmarks pass the trusted root explicitly.");
    }
}
