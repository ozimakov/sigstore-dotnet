using Dev.Sigstore.Trustroot.V1;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Sigstore.Bundle;
using Sigstore.Crypto;
using Sigstore.Fulcio;
using Sigstore.Oidc;
using Sigstore.Rekor;
using Sigstore.Signing;
using Sigstore.Time;
using Sigstore.Tuf;
using Sigstore.Verification;

namespace Sigstore.Conformance;

/// <summary>
/// CLI entrypoint implementing the <c>sigstore-conformance</c> client-under-test protocol.
/// See <see href="https://github.com/sigstore/sigstore-conformance/blob/main/docs/cli_protocol.md">cli_protocol.md</see>.
/// </summary>
public static class ConformanceRunner
{
    /// <summary>
    /// CLI implementation invoked from <see cref="Program"/>.
    /// </summary>
    /// <param name="args">Raw arguments (excluding process name).</param>
    /// <returns>Process exit code.</returns>
    public static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0)
        {
            await Console.Error.WriteLineAsync(CliCommands.Usage).ConfigureAwait(false);
            return 2;
        }

        string command = args[0];
        switch (command)
        {
            case "-h" or "--help" or "help":
                Console.WriteLine(CliCommands.Usage);
                return 0;
            case "--version" or "version":
                Console.WriteLine(CliCommands.Version);
                return 0;
            case "sign":
                return await CliCommands.SignAsync(args.AsMemory(1)).ConfigureAwait(false);
            case "verify":
                return await CliCommands.VerifyAsync(args.AsMemory(1)).ConfigureAwait(false);
        }

        if (string.Equals(command, "sign-bundle", StringComparison.OrdinalIgnoreCase))
        {
            return await RunSignAsync(args.AsMemory(1)).ConfigureAwait(false);
        }

        if (!string.Equals(command, "verify-bundle", StringComparison.OrdinalIgnoreCase))
        {
            await Console.Error.WriteLineAsync($"unknown command: {command}").ConfigureAwait(false);
            return 2;
        }

        return await RunVerifyAsync(args.AsMemory(1)).ConfigureAwait(false);
    }

    private static async Task<int> RunVerifyAsync(ReadOnlyMemory<string> args)
    {
        bool staging = false;
        string? bundlePath = null;
        string? certificateIdentity = null;
        string? certificateOidcIssuer = null;
        string? keyPath = null;
        string? trustedRootPath = null;
        string? fileOrDigest = null;

        for (int i = 0; i < args.Length; i++)
        {
            string a = args.Span[i];
            if (string.Equals(a, "--staging", StringComparison.Ordinal))
            {
                staging = true;
                continue;
            }

            if (string.Equals(a, "--bundle", StringComparison.Ordinal) && i + 1 < args.Length)
            {
                bundlePath = args.Span[++i];
                continue;
            }

            if (string.Equals(a, "--certificate-identity", StringComparison.Ordinal) && i + 1 < args.Length)
            {
                certificateIdentity = args.Span[++i];
                continue;
            }

            if (string.Equals(a, "--certificate-oidc-issuer", StringComparison.Ordinal) && i + 1 < args.Length)
            {
                certificateOidcIssuer = args.Span[++i];
                continue;
            }

            if (string.Equals(a, "--key", StringComparison.Ordinal) && i + 1 < args.Length)
            {
                keyPath = args.Span[++i];
                continue;
            }

            if (string.Equals(a, "--trusted-root", StringComparison.Ordinal) && i + 1 < args.Length)
            {
                trustedRootPath = args.Span[++i];
                continue;
            }

            if (fileOrDigest is null)
            {
                fileOrDigest = a;
            }
        }

        if (bundlePath is null || fileOrDigest is null)
        {
            await Console.Error.WriteLineAsync("verify-bundle requires --bundle and FILE_OR_DIGEST").ConfigureAwait(false);
            return 2;
        }


        string bundleJson = await File.ReadAllTextAsync(bundlePath).ConfigureAwait(false);
        // Per the CLI protocol a digest is "sha256:/sha384:/sha512:" + hex and must not name a file on disk.
        ArtifactDigest? digest = null;
        ReadOnlyMemory<byte> artifact = ReadOnlyMemory<byte>.Empty;
        if (!File.Exists(fileOrDigest) && ArtifactDigest.TryParse(fileOrDigest, out ArtifactDigest? parsed))
        {
            digest = parsed;
        }
        else
        {
            artifact = await File.ReadAllBytesAsync(fileOrDigest).ConfigureAwait(false);
        }

        string? trustedRootJson = null;
        if (trustedRootPath is not null)
        {
            trustedRootJson = await File.ReadAllTextAsync(trustedRootPath).ConfigureAwait(false);
        }

        Verifier verifier = CreateVerifier(staging);
        try
        {
            if (keyPath is not null)
            {
                // Managed-key verification: skip Fulcio chain + identity policy
                string keyPem = await File.ReadAllTextAsync(keyPath).ConfigureAwait(false);
                VerificationResult result = digest is not null
                    ? await verifier.VerifyWithKeyAsync(bundleJson, digest, keyPem, trustedRootJson, CancellationToken.None).ConfigureAwait(false)
                    : await verifier.VerifyWithKeyAsync(bundleJson, artifact, keyPem, trustedRootJson, CancellationToken.None).ConfigureAwait(false);
                if (!result.IsSuccess)
                {
                    return 1;
                }

                return 0;
            }

            if (certificateIdentity is null || certificateOidcIssuer is null)
            {
                await Console.Error.WriteLineAsync("verify-bundle requires --certificate-identity and --certificate-oidc-issuer for keyless bundles.").ConfigureAwait(false);
                return 2;
            }

            VerificationPolicy policy = VerificationPolicy.ForExact(certificateOidcIssuer, certificateIdentity);
            VerificationResult keylessResult = digest is not null
                ? await verifier.VerifyAsync(bundleJson, digest, policy, trustedRootJson, CancellationToken.None).ConfigureAwait(false)
                : await verifier.VerifyAsync(bundleJson, artifact, policy, trustedRootJson, CancellationToken.None).ConfigureAwait(false);
            if (!keylessResult.IsSuccess)
            {
                return 1;
            }

            return 0;
        }
        catch (Exception ex)
        {
            await Console.Error.WriteLineAsync(ex.ToString()).ConfigureAwait(false);
            return 1;
        }
    }

    private static async Task<int> RunSignAsync(ReadOnlyMemory<string> args)
    {
        bool staging = false;
        bool inToto = false;
        string? identityToken = null;
        string? bundleOutputPath = null;
        string? artifactPath = null;
        string? trustedRootPath = null;
        string? signingConfigPath = null;

        for (int i = 0; i < args.Length; i++)
        {
            string a = args.Span[i];
            switch (a)
            {
                case "--staging":
                    staging = true;
                    continue;
                case "--in-toto":
                    inToto = true;
                    continue;
                case "--identity-token" when i + 1 < args.Length:
                    identityToken = args.Span[++i];
                    continue;
                case "--bundle" when i + 1 < args.Length:
                    bundleOutputPath = args.Span[++i];
                    continue;
                case "--trusted-root" when i + 1 < args.Length:
                    trustedRootPath = args.Span[++i];
                    continue;
                case "--signing-config" when i + 1 < args.Length:
                    signingConfigPath = args.Span[++i];
                    continue;
            }

            if (a.StartsWith("--", StringComparison.Ordinal))
            {
                continue;
            }

            artifactPath ??= a;
        }

        if (identityToken is null || bundleOutputPath is null || artifactPath is null)
        {
            await Console.Error.WriteLineAsync("sign-bundle requires --identity-token, --bundle, and FILE").ConfigureAwait(false);
            return 2;
        }

        byte[] artifact = await File.ReadAllBytesAsync(artifactPath).ConfigureAwait(false);
        string? payloadType = inToto ? "application/vnd.in-toto+json" : null;

        if (trustedRootPath is null && signingConfigPath is null)
        {
            // Production / staging: sign through the library's DI path, which selects services from the
            // TUF signing config, exactly as applications do.
            return await SignWithLibraryAsync(artifact, payloadType, identityToken, bundleOutputPath, staging).ConfigureAwait(false);
        }

        using HttpClient http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        TufClient tufClient = new TufClient(http, NullLogger<TufClient>.Instance, CreateTufOptions(staging));

        try
        {
            TrustedRoot trustedRoot = trustedRootPath is not null
                ? TrustedRootLoader.Parse(await File.ReadAllTextAsync(trustedRootPath).ConfigureAwait(false))
                : await tufClient.FetchTrustedRootAsync(CancellationToken.None).ConfigureAwait(false);

            string signingConfigJson = signingConfigPath is not null
                ? await File.ReadAllTextAsync(signingConfigPath).ConfigureAwait(false)
                : System.Text.Encoding.UTF8.GetString(
                    await tufClient.FetchTargetAsync(TufClient.SigningConfigTargetName, CancellationToken.None).ConfigureAwait(false));
            SigningServices services = SigningServices.FromSigningConfig(signingConfigJson, DateTimeOffset.UtcNow);

            SigningPipeline pipeline = new SigningPipeline(
                new StaticTokenProvider(identityToken),
                new FulcioClient(http, services.FulcioUrl),
                new RekorClient(http, services.RekorUrl, services.RekorMajorApiVersion >= 2 ? "0.0.2" : "0.0.1"),
                new CertificateVerifier(),
                NullLogger<SigningPipeline>.Instance);

            SigningResult result = await pipeline.RunAsync(
                artifact,
                payloadType,
                "sigstore",
                trustedRoot,
                tsaUrl: services.TsaUrl,
                httpClient: http,
                CancellationToken.None).ConfigureAwait(false);
            await File.WriteAllTextAsync(bundleOutputPath, result.BundleJson).ConfigureAwait(false);
            return 0;
        }
        catch (Exception ex)
        {
            await Console.Error.WriteLineAsync(ex.ToString()).ConfigureAwait(false);
            return 1;
        }
    }

    private static async Task<int> SignWithLibraryAsync(byte[] artifact, string? payloadType, string identityToken, string bundleOutputPath, bool staging)
    {
        try
        {
            SigningResult result = await SignAsync(artifact, payloadType, new StaticTokenProvider(identityToken), staging, CancellationToken.None).ConfigureAwait(false);
            await File.WriteAllTextAsync(bundleOutputPath, result.BundleJson).ConfigureAwait(false);
            return 0;
        }
        catch (Exception ex)
        {
            await Console.Error.WriteLineAsync(ex.ToString()).ConfigureAwait(false);
            return 1;
        }
    }

    /// <summary>
    /// Signs through <c>AddSigstoreSigning</c>, which selects services from the TUF signing config.
    /// </summary>
    internal static async Task<SigningResult> SignAsync(byte[] artifact, string? payloadType, IOidcTokenProvider? tokenProvider, bool staging, CancellationToken cancellationToken)
    {
        TufClientOptions tuf = CreateTufOptions(staging);
        ServiceCollection services = new ServiceCollection();
        services.AddSigstore(o =>
        {
            o.MetadataUrl = tuf.MetadataUrl;
            o.TargetsUrl = tuf.TargetsUrl;
            o.InitialRootJson = tuf.InitialRootJson;
        });
        services.AddSigstoreSigning(o =>
        {
            o.TokenProvider = tokenProvider;
            o.HttpTimeout = TimeSpan.FromSeconds(60);
        });

        await using ServiceProvider provider = services.BuildServiceProvider();
        Signer signer = provider.GetRequiredService<Signer>();
        return payloadType is null
            ? await signer.SignAsync(artifact, cancellationToken).ConfigureAwait(false)
            : await signer.SignDsseAsync(artifact, payloadType, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// TUF options for the selected Sigstore instance. <c>SIGSTORE_TUF_MIRROR</c> may point at a mirror of the
    /// selected repository (for example its backing bucket) when the CDN is unreachable.
    /// </summary>
    private static TufClientOptions CreateTufOptions(bool staging)
    {
        TufClientOptions options = staging ? TufClientOptions.Staging : TufClientOptions.Production;
        string? mirror = Environment.GetEnvironmentVariable("SIGSTORE_TUF_MIRROR");
        if (!string.IsNullOrEmpty(mirror))
        {
            using Stream stream = typeof(TufClient).Assembly.GetManifestResourceStream(
                staging ? "Sigstore.Tuf.Embedded.staging.root.json" : "Sigstore.Tuf.Embedded.production.root.json")!;
            using StreamReader reader = new StreamReader(stream);
            options.InitialRootJson = reader.ReadToEnd();
            options.MetadataUrl = new Uri(mirror.TrimEnd('/') + "/");
        }

        return options;
    }

    internal static Verifier CreateVerifier(bool staging)
    {
        HttpClient http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        Verifier verifier = new Verifier(
            new VerificationPipeline(
                new BundleParser(),
                new CertificateVerifier(),
                new TransparencyLogVerifier(),
                new SignatureVerifier(),
                new DefaultSystemClock(),
                NullLogger<VerificationPipeline>.Instance),
            new TufClient(http, NullLogger<TufClient>.Instance, CreateTufOptions(staging)),
            NullLogger<Verifier>.Instance);
        return verifier;
    }
}
