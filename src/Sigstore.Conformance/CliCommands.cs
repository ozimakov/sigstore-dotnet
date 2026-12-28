using System.Reflection;
using System.Text.Json;
using Sigstore.Exceptions;
using Sigstore.Oidc;
using Sigstore.Signing;
using Sigstore.Verification;

namespace Sigstore.Conformance;

/// <summary>
/// User-facing <c>sign</c> and <c>verify</c> commands with cosign-style flags, built on the same code paths as
/// the conformance protocol commands.
/// </summary>
internal static class CliCommands
{
    private const string GitHubIssuer = "https://token.actions.githubusercontent.com";

    internal const string Usage = """
        sigstore-dotnet — sign and verify Sigstore bundles.

        Usage:
          sigstore-dotnet sign FILE [options]
          sigstore-dotnet verify FILE|DIGEST [options]
          sigstore-dotnet sign-bundle / verify-bundle ...   (sigstore-conformance protocol)

        sign options:
          --bundle PATH             Output bundle (default: FILE.sigstore.json)
          --identity-token TOKEN    OIDC token (default: GitHub Actions, then SIGSTORE_ID_TOKEN)
          --in-toto                 FILE is an in-toto statement; sign it as a DSSE attestation
          --staging                 Use the Sigstore staging instance

        verify options:
          --bundle PATH                          Bundle (default: FILE.sigstore.json)
          --certificate-identity ID              Exact signer identity (SAN)
          --certificate-identity-regexp REGEX    Signer identity regular expression
          --certificate-oidc-issuer URL          Exact OIDC issuer
          --github-repository OWNER/REPO         Signed by a GitHub Actions workflow of this repository
            --github-ref REF                       ... on this ref (default: any)
            --github-workflow FILE                 ... in this workflow file (default: any)
          --certificate-github-workflow-sha SHA      Require the source commit
          --certificate-github-workflow-trigger EV   Require the trigger event (push, release, ...)
          --certificate-github-workflow-ref REF      Require the source ref
          --certificate-github-workflow-repository R Require the source repository (owner/repo)
          --require-extension OID=VALUE          Require any Fulcio certificate extension (repeatable)
          --key PATH                             Verify with a PEM public key instead of a certificate
          --trusted-root PATH                    Use this trusted root instead of TUF
          --staging                              Use the Sigstore staging instance
          --json                                 Print the verified identity as JSON

        DIGEST is sha256:HEX, sha384:HEX, or sha512:HEX.
        Exit codes: 0 success, 1 signing/verification failed, 2 usage error.
        """;

    internal static string Version =>
        typeof(CliCommands).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? "unknown";

    public static async Task<int> SignAsync(ReadOnlyMemory<string> args)
    {
        if (!CliArgs.TryParse(args.Span, ["--bundle", "--identity-token"], ["--in-toto", "--staging"], out CliArgs? parsed, out string? error)
            || parsed.Positionals.Count != 1)
        {
            return await UsageErrorAsync(error ?? "sign requires exactly one FILE").ConfigureAwait(false);
        }

        string file = parsed.Positionals[0];
        string bundlePath = parsed.Get("--bundle") ?? file + ".sigstore.json";
        string? token = parsed.Get("--identity-token");

        try
        {
            byte[] artifact = await File.ReadAllBytesAsync(file).ConfigureAwait(false);
            SigningResult result = await ConformanceRunner.SignAsync(
                artifact,
                parsed.Has("--in-toto") ? "application/vnd.in-toto+json" : null,
                token is null ? null : new StaticTokenProvider(token),
                parsed.Has("--staging"),
                CancellationToken.None).ConfigureAwait(false);
            await File.WriteAllTextAsync(bundlePath, result.BundleJson).ConfigureAwait(false);
            string identity = result.Identity.SubjectAlternativeNames.Count > 0 ? result.Identity.SubjectAlternativeNames[0] : result.Identity.Subject;
            Console.WriteLine($"Signed {file} as {identity} ({result.Identity.OidcIssuer})");
            Console.WriteLine($"Bundle: {bundlePath}");
            return 0;
        }
        catch (Exception ex) when (ex is SigstoreException or IOException or UnauthorizedAccessException or HttpRequestException or TaskCanceledException)
        {
            await Console.Error.WriteLineAsync($"error: {ex.Message}").ConfigureAwait(false);
            return 1;
        }
    }

    public static async Task<int> VerifyAsync(ReadOnlyMemory<string> args)
    {
        string[] valueOptions =
        [
            "--bundle", "--certificate-identity", "--certificate-identity-regexp", "--certificate-oidc-issuer",
            "--github-repository", "--github-ref", "--github-workflow",
            "--certificate-github-workflow-sha", "--certificate-github-workflow-trigger",
            "--certificate-github-workflow-ref", "--certificate-github-workflow-repository",
            "--require-extension", "--key", "--trusted-root",
        ];
        if (!CliArgs.TryParse(args.Span, valueOptions, ["--staging", "--json"], out CliArgs? parsed, out string? error)
            || parsed.Positionals.Count != 1)
        {
            return await UsageErrorAsync(error ?? "verify requires exactly one FILE or DIGEST").ConfigureAwait(false);
        }

        string target = parsed.Positionals[0];
        bool isDigest = !File.Exists(target) && ArtifactDigest.TryParse(target, out _);
        string? bundlePath = parsed.Get("--bundle") ?? (isDigest ? null : target + ".sigstore.json");
        if (bundlePath is null)
        {
            return await UsageErrorAsync("--bundle is required when verifying a digest").ConfigureAwait(false);
        }

        VerificationPolicy? policy = null;
        string? keyPath = parsed.Get("--key");
        if (keyPath is null)
        {
            if (!TryBuildPolicy(parsed, out policy, out error))
            {
                return await UsageErrorAsync(error).ConfigureAwait(false);
            }
        }

        try
        {
            string bundleJson = await File.ReadAllTextAsync(bundlePath).ConfigureAwait(false);
            string? trustedRootJson = parsed.Get("--trusted-root") is { } rootPath
                ? await File.ReadAllTextAsync(rootPath).ConfigureAwait(false)
                : null;
            Verifier verifier = ConformanceRunner.CreateVerifier(parsed.Has("--staging"));
            ArtifactDigest? digest = isDigest && ArtifactDigest.TryParse(target, out ArtifactDigest? d) ? d : null;
            byte[] artifact = digest is null ? await File.ReadAllBytesAsync(target).ConfigureAwait(false) : [];

            VerificationResult result;
            if (keyPath is not null)
            {
                string keyPem = await File.ReadAllTextAsync(keyPath).ConfigureAwait(false);
                result = digest is not null
                    ? await verifier.VerifyWithKeyAsync(bundleJson, digest, keyPem, trustedRootJson, CancellationToken.None).ConfigureAwait(false)
                    : await verifier.VerifyWithKeyAsync(bundleJson, artifact, keyPem, trustedRootJson, CancellationToken.None).ConfigureAwait(false);
            }
            else
            {
                result = digest is not null
                    ? await verifier.VerifyAsync(bundleJson, digest, policy!, trustedRootJson, CancellationToken.None).ConfigureAwait(false)
                    : await verifier.VerifyAsync(bundleJson, artifact, policy!, trustedRootJson, CancellationToken.None).ConfigureAwait(false);
            }

            if (parsed.Has("--json"))
            {
                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    verified = true,
                    issuer = keyPath is null ? result.SignerIdentity.OidcIssuer : null,
                    identity = keyPath is null ? result.SignerIdentity.Subject : null,
                    subjectAlternativeNames = result.SignerIdentity.SubjectAlternativeNames,
                    extensions = result.SignerIdentity.Extensions,
                    logIndex = result.TransparencyLogEntry?.LogIndex,
                }, JsonOptions));
            }
            else
            {
                Console.WriteLine(keyPath is null
                    ? $"Verified OK: {result.SignerIdentity.Subject} ({result.SignerIdentity.OidcIssuer})"
                    : "Verified OK (public key)");
            }

            return 0;
        }
        catch (Exception ex) when (ex is SigstoreException or IOException or UnauthorizedAccessException or HttpRequestException or TaskCanceledException or JsonException)
        {
            await Console.Error.WriteLineAsync($"error: {ex.Message}").ConfigureAwait(false);
            return 1;
        }
    }

    internal static bool TryBuildPolicy(CliArgs parsed, out VerificationPolicy? policy, out string error)
    {
        policy = null;
        error = string.Empty;
        string? identity = parsed.Get("--certificate-identity");
        string? identityRegex = parsed.Get("--certificate-identity-regexp");
        string? issuer = parsed.Get("--certificate-oidc-issuer");
        string? repository = parsed.Get("--github-repository");

        int identityOptions = (identity is null ? 0 : 1) + (identityRegex is null ? 0 : 1) + (repository is null ? 0 : 1);
        if (identityOptions != 1)
        {
            error = "give exactly one of --certificate-identity, --certificate-identity-regexp, or --github-repository (or --key)";
            return false;
        }

        try
        {
            if (repository is not null)
            {
                if (issuer is not null && issuer != GitHubIssuer)
                {
                    error = $"--github-repository implies --certificate-oidc-issuer {GitHubIssuer}";
                    return false;
                }

                string? gitRef = parsed.Get("--github-ref");
                policy = gitRef is null
                    ? VerificationPolicy.ForRegexSubject(
                        GitHubIssuer,
                        "^" + System.Text.RegularExpressions.Regex.Escape($"https://github.com/{repository}/.github/workflows/")
                            + (parsed.Get("--github-workflow") is { } wf ? System.Text.RegularExpressions.Regex.Escape(wf) : "[^@]+") + "@.+$")
                    : VerificationPolicy.ForGitHubActions(repository, gitRef, parsed.Get("--github-workflow"));
            }
            else if (issuer is null)
            {
                error = "--certificate-oidc-issuer is required with --certificate-identity or --certificate-identity-regexp";
                return false;
            }
            else
            {
                policy = identity is not null
                    ? VerificationPolicy.ForExact(issuer, identity)
                    : VerificationPolicy.ForRegexSubject(issuer, identityRegex!);
            }

            (string Option, string Oid, Func<string, string> Map)[] githubClaims =
            [
                ("--certificate-github-workflow-sha", FulcioOids.SourceRepositoryDigest, v => v),
                ("--certificate-github-workflow-trigger", FulcioOids.BuildTrigger, v => v),
                ("--certificate-github-workflow-ref", FulcioOids.SourceRepositoryRef, v => v),
                ("--certificate-github-workflow-repository", FulcioOids.SourceRepositoryUri, v => v.Contains("://", StringComparison.Ordinal) ? v : "https://github.com/" + v),
            ];
            foreach ((string option, string oid, Func<string, string> map) in githubClaims)
            {
                if (parsed.Get(option) is { } value)
                {
                    policy = policy.RequireExtension(oid, map(value));
                }
            }

            foreach (string requirement in parsed.GetAll("--require-extension"))
            {
                int eq = requirement.IndexOf('=', StringComparison.Ordinal);
                if (eq <= 0)
                {
                    error = $"--require-extension expects OID=VALUE, got '{requirement}'";
                    return false;
                }

                policy = policy.RequireExtension(requirement[..eq], requirement[(eq + 1)..]);
            }

            return true;
        }
        catch (ArgumentException ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions { WriteIndented = true };

    private static async Task<int> UsageErrorAsync(string message)
    {
        await Console.Error.WriteLineAsync($"error: {message}").ConfigureAwait(false);
        await Console.Error.WriteLineAsync("Run 'sigstore-dotnet --help' for usage.").ConfigureAwait(false);
        return 2;
    }
}

/// <summary>Minimal option parser: known value options (repeatable), known flags, and positionals.</summary>
internal sealed class CliArgs
{
    private readonly Dictionary<string, List<string>> _values = new Dictionary<string, List<string>>(StringComparer.Ordinal);
    private readonly HashSet<string> _flags = new HashSet<string>(StringComparer.Ordinal);

    public List<string> Positionals { get; } = new List<string>();

    public string? Get(string option) => _values.TryGetValue(option, out List<string>? v) ? v[^1] : null;

    public IReadOnlyList<string> GetAll(string option) => _values.TryGetValue(option, out List<string>? v) ? v : [];

    public bool Has(string flag) => _flags.Contains(flag);

    public static bool TryParse(
        ReadOnlySpan<string> args,
        string[] valueOptions,
        string[] flags,
        [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out CliArgs? parsed,
        out string? error)
    {
        parsed = new CliArgs();
        error = null;
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            string? inlineValue = null;
            if (a.StartsWith("--", StringComparison.Ordinal) && a.IndexOf('=', StringComparison.Ordinal) is int eq and > 2)
            {
                inlineValue = a[(eq + 1)..];
                a = a[..eq];
            }

            if (Array.IndexOf(valueOptions, a) >= 0)
            {
                string? value = inlineValue ?? (i + 1 < args.Length ? args[++i] : null);
                if (value is null)
                {
                    error = $"{a} requires a value";
                    parsed = null;
                    return false;
                }

                if (!parsed._values.TryGetValue(a, out List<string>? list))
                {
                    parsed._values[a] = list = new List<string>();
                }

                list.Add(value);
            }
            else if (Array.IndexOf(flags, a) >= 0 && inlineValue is null)
            {
                parsed._flags.Add(a);
            }
            else if (a.StartsWith("--", StringComparison.Ordinal))
            {
                error = $"unknown option {a}";
                parsed = null;
                return false;
            }
            else
            {
                parsed.Positionals.Add(a);
            }
        }

        return true;
    }
}
