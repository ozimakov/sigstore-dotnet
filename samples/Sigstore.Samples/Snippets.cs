// Code samples shown on https://sigstore.zimakov.net. Regions are referenced from docs/articles/*.md;
// keep region names stable. This project is compiled in CI but never run.
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Sigstore.Oidc;
using Sigstore.Signing;
using Sigstore.Tuf;
using Sigstore.Verification;

namespace Sigstore.Samples;

public static class Registration
{
    public static void Verification(IServiceCollection services)
    {
        #region register-verification
        // Program.cs
        services.AddSigstore();
        #endregion
    }

    public static void Signing(IServiceCollection services, string oidcToken)
    {
        #region register-signing
        // Registers Signer and Verifier. Without a TokenProvider, the token comes from
        // GitHub Actions or the SIGSTORE_ID_TOKEN environment variable at signing time.
        services.AddSigstoreSigning(options =>
        {
            options.TokenProvider = new StaticTokenProvider(oidcToken);
        });
        #endregion
    }

    public static void Staging(IServiceCollection services)
    {
        #region register-staging
        // Trust root, signing config, and services of the Sigstore staging instance
        // (signing then uses staging Fulcio, Rekor v2, and the staging timestamp authority).
        services.AddSigstore(tuf =>
        {
            tuf.MetadataUrl = TufClientOptions.StagingMetadataUrl;
        });
        services.AddSigstoreSigning();
        #endregion
    }

    public static void PinnedEndpoints(IServiceCollection services)
    {
        #region register-pinned
        // Private deployment: pin the endpoints instead of reading the signing config.
        services.AddSigstoreSigning(options =>
        {
            options.Services = new SigningServices(
                FulcioUrl: new Uri("https://fulcio.internal.example/"),
                RekorUrl: new Uri("https://rekor.internal.example/"),
                RekorMajorApiVersion: 2,
                TsaUrl: new Uri("https://tsa.internal.example/api/v1/timestamp"));
        });
        #endregion
    }

    public static void TufCache(IServiceCollection services)
    {
        #region register-tuf
        services.AddSigstore(tuf =>
        {
            tuf.CacheDirectory = "/var/cache/sigstore";   // default: LocalApplicationData/sigstore-dotnet/tuf
            tuf.RefreshInterval = TimeSpan.FromHours(1);  // default: 10 minutes
        });
        #endregion
    }
}

public static class Standalone
{
    public static async Task RunAsync(CancellationToken ct)
    {
        #region verify-standalone
        // Console apps and scripts: build a container just for Sigstore.
        using ServiceProvider provider = new ServiceCollection().AddSigstore().BuildServiceProvider();
        Verifier verifier = provider.GetRequiredService<Verifier>();

        string bundleJson = await File.ReadAllTextAsync("artifact.tar.gz.sigstore.json", ct);
        byte[] artifact = await File.ReadAllBytesAsync("artifact.tar.gz", ct);

        VerificationResult result = await verifier.VerifyAsync(
            bundleJson, artifact,
            VerificationPolicy.ForGitHubActions("my-org/my-repo", "refs/tags/v1.2.3"), ct);
        #endregion
        _ = result;
    }
}

#region verify-github-actions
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
#endregion

public sealed class VerificationSamples(Verifier verifier)
{
    public async Task<VerificationResult> GitHubCommitAsync(string bundleJson, byte[] artifact, string commitSha, CancellationToken ct)
    {
        #region verify-extensions
        // Built by the release workflow from a tag, from this exact commit, on a GitHub-hosted runner.
        VerificationPolicy policy = VerificationPolicy
            .ForGitHubActions("my-org/my-repo", "refs/tags/v1.2.0", workflow: "release.yml")
            .RequireExtension(FulcioOids.SourceRepositoryDigest, commitSha)
            .RequireExtension(FulcioOids.BuildTrigger, "push")
            .RequireExtension(FulcioOids.RunnerEnvironment, "github-hosted");

        VerificationResult result = await verifier.VerifyAsync(bundleJson, artifact, policy, ct);
        string runUrl = result.SignerIdentity.Extensions[FulcioOids.RunInvocationUri];
        #endregion
        Console.WriteLine(runUrl);
        return result;
    }

    public async Task<VerificationResult> ExactIdentityAsync(string bundleJson, byte[] artifact, CancellationToken ct)
    {
        #region verify-exact
        VerificationPolicy policy = VerificationPolicy.ForExact(
            issuer: "https://accounts.google.com",
            identity: "release-bot@my-project.iam.gserviceaccount.com");

        VerificationResult result = await verifier.VerifyAsync(bundleJson, artifact, policy, ct);
        #endregion
        return result;
    }

    public async Task<VerificationResult> DigestAsync(string bundleJson, VerificationPolicy policy, CancellationToken ct)
    {
        #region verify-digest
        // Verify without the artifact bytes, e.g. a digest from a registry or an in-toto subject.
        ArtifactDigest digest = ArtifactDigest.Parse(
            "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08");

        VerificationResult result = await verifier.VerifyAsync(bundleJson, digest, policy, ct);
        #endregion
        return result;
    }

    public async Task<VerificationResult> ManagedKeyAsync(string bundleJson, byte[] artifact, CancellationToken ct)
    {
        #region verify-key
        string publicKeyPem = await File.ReadAllTextAsync("cosign.pub", ct);

        VerificationResult result = await verifier.VerifyWithKeyAsync(
            bundleJson, artifact, publicKeyPem, trustedRootJson: null, ct);
        #endregion
        return result;
    }

    public async Task<VerificationResult> OfflineAsync(string bundleJson, byte[] artifact, VerificationPolicy policy, CancellationToken ct)
    {
        #region verify-offline
        // Air-gapped: pin the trusted root instead of fetching it over TUF.
        string trustedRootJson = await File.ReadAllTextAsync("trusted_root.json", ct);

        VerificationResult result = await verifier.VerifyAsync(
            bundleJson, artifact, policy, trustedRootJson, ct);
        #endregion
        return result;
    }

    public static async Task<VerificationResult?> HandleFailuresAsync(Verifier verifier, string bundleJson, byte[] artifact, VerificationPolicy policy, CancellationToken ct)
    {
        #region verify-errors
        try
        {
            return await verifier.VerifyAsync(bundleJson, artifact, policy, ct);
        }
        catch (Sigstore.Exceptions.IdentityPolicyException ex)
        {
            Console.Error.WriteLine($"Signed by someone else: {ex.Message}");
        }
        catch (Sigstore.Exceptions.SigstoreException ex)
        {
            // Bundle, certificate, transparency log, or signature failure.
            Console.Error.WriteLine($"Verification failed: {ex.Message}");
        }

        return null;
        #endregion
    }
}

public sealed class SigningSamples(Signer signer)
{
    public async Task SignAsync(byte[] artifact, CancellationToken ct)
    {
        #region sign-blob
        SigningResult result = await signer.SignAsync(artifact, ct);
        await File.WriteAllTextAsync("artifact.sigstore.json", result.BundleJson, ct);
        #endregion
    }

    public async Task SignAttestationAsync(string statementJson, CancellationToken ct)
    {
        #region sign-dsse
        // Sign an in-toto statement as a DSSE envelope (attestation).
        SigningResult result = await signer.SignDsseAsync(
            Encoding.UTF8.GetBytes(statementJson),
            payloadType: "application/vnd.in-toto+json",
            ct);
        #endregion
        _ = result;
    }

    public async Task SignBatchAsync(byte[] fileA, byte[] fileB, byte[] fileC, CancellationToken ct)
    {
        #region sign-batch
        // One OIDC token and one Fulcio certificate for all artifacts.
        IReadOnlyList<SigningResult> results = await signer.SignBatchAsync(
            new[] { fileA, fileB, fileC }, ct);
        #endregion
        _ = results;
    }
}
