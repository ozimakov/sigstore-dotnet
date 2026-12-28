using System.Text.RegularExpressions;

namespace Sigstore.Verification;

/// <summary>
/// Immutable identity policy for Sigstore bundle verification.
/// </summary>
public sealed record VerificationPolicy
{
    /// <summary>
    /// Creates a policy.
    /// </summary>
    /// <param name="expectedOidcIssuer">Expected OIDC issuer URI (from Fulcio extensions).</param>
    /// <param name="certificateIdentityMatcher">Matcher for certificate identity (typically a SAN URI).</param>
    public VerificationPolicy(string expectedOidcIssuer, CertificateIdentityMatcher certificateIdentityMatcher)
    {
        ExpectedOidcIssuer = expectedOidcIssuer;
        CertificateIdentityMatcher = certificateIdentityMatcher;
    }

    /// <summary>
    /// Expected OIDC issuer string (for example <c>https://token.actions.githubusercontent.com</c>).
    /// </summary>
    public string ExpectedOidcIssuer { get; }

    /// <summary>
    /// Matcher applied to certificate identity material.
    /// </summary>
    public CertificateIdentityMatcher CertificateIdentityMatcher { get; }

    /// <summary>
    /// Fulcio certificate extensions that must be present with exactly these values, keyed by OID
    /// (see <see cref="FulcioOids"/>). Empty by default.
    /// </summary>
    public IReadOnlyDictionary<string, string> RequiredExtensions { get; private init; } = new Dictionary<string, string>();

    /// <summary>
    /// Returns a copy of this policy that also requires a Fulcio certificate extension to equal
    /// <paramref name="expectedValue"/>, for example the source commit or the build trigger of a GitHub Actions run.
    /// </summary>
    /// <param name="oid">Extension OID in the Fulcio arc, from <see cref="FulcioOids"/>.</param>
    /// <param name="expectedValue">Exact expected value.</param>
    /// <returns>A new policy; this instance is unchanged.</returns>
    /// <exception cref="ArgumentException">The OID is not a Fulcio string extension (<c>1.3.6.1.4.1.57264.1.8</c> or later).</exception>
    public VerificationPolicy RequireExtension(string oid, string expectedValue)
    {
        ArgumentException.ThrowIfNullOrEmpty(oid);
        ArgumentNullException.ThrowIfNull(expectedValue);
        if (!oid.StartsWith(FulcioOids.FulcioArc, StringComparison.Ordinal)
            || !int.TryParse(oid.AsSpan(FulcioOids.FulcioArc.Length), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int arc)
            || arc < 8)
        {
            throw new ArgumentException($"'{oid}' is not a Fulcio string extension OID (1.3.6.1.4.1.57264.1.8 or later); see FulcioOids.", nameof(oid));
        }

        Dictionary<string, string> extensions = new Dictionary<string, string>(RequiredExtensions, StringComparer.Ordinal)
        {
            [oid] = expectedValue,
        };
        return this with { RequiredExtensions = extensions };
    }

    /// <summary>
    /// Requires an exact match for both issuer and identity string.
    /// </summary>
    /// <param name="issuer">OIDC issuer.</param>
    /// <param name="identity">Exact expected identity (for example SAN URI).</param>
    /// <returns>Immutable policy instance.</returns>
    public static VerificationPolicy ForExact(string issuer, string identity)
    {
        return new VerificationPolicy(issuer, CertificateIdentityMatcher.Exact(identity));
    }

    /// <summary>
    /// Requires an exact issuer and a subject that matches a regular expression.
    /// </summary>
    /// <param name="issuer">OIDC issuer.</param>
    /// <param name="subjectPattern">Regular expression applied to the identity string.</param>
    /// <returns>Immutable policy instance.</returns>
    public static VerificationPolicy ForRegexSubject(string issuer, string subjectPattern)
    {
        Regex regex = new Regex(subjectPattern, RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromSeconds(1));
        return new VerificationPolicy(issuer, CertificateIdentityMatcher.Regex(regex));
    }

    /// <summary>
    /// Builds a policy for bundles signed by a GitHub Actions workflow (issuer
    /// <c>https://token.actions.githubusercontent.com</c>). Fulcio certificates for GitHub Actions carry the
    /// workflow identity as a SAN URI of the form
    /// <c>https://github.com/{repository}/.github/workflows/{workflow}@{gitRef}</c>.
    /// </summary>
    /// <param name="repository">Repository in <c>owner/name</c> form.</param>
    /// <param name="gitRef">Git ref the workflow ran on (for example <c>refs/heads/main</c> or <c>refs/tags/v1.0.0</c>).</param>
    /// <param name="workflow">Optional workflow file name (for example <c>release.yml</c>); when omitted any workflow in the repository matches.</param>
    /// <returns>Immutable policy instance.</returns>
    public static VerificationPolicy ForGitHubActions(string repository, string gitRef, string? workflow = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(repository);
        ArgumentException.ThrowIfNullOrEmpty(gitRef);
        string issuer = "https://token.actions.githubusercontent.com";
        string workflowPattern = string.IsNullOrEmpty(workflow)
            ? "[^@]+"
            : Regex.Escape(workflow.StartsWith(".github/workflows/", StringComparison.Ordinal) ? workflow.Substring(18) : workflow);
        string pattern = "^" + Regex.Escape($"https://github.com/{repository}/.github/workflows/") + workflowPattern
            + Regex.Escape("@" + gitRef) + "$";

        Regex regex = new Regex(pattern, RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromSeconds(1));
        return new VerificationPolicy(issuer, CertificateIdentityMatcher.Regex(regex));
    }
}

/// <summary>
/// Describes how to compare expected and observed certificate identity strings.
/// </summary>
public abstract record CertificateIdentityMatcher
{
    /// <summary>
    /// Exact string comparison.
    /// </summary>
    public sealed record ExactMatch(string Expected) : CertificateIdentityMatcher;

    /// <summary>
    /// Regular expression match.
    /// </summary>
    public sealed record RegexMatch(Regex Pattern) : CertificateIdentityMatcher;

    /// <summary>
    /// Exact match helper.
    /// </summary>
    public static CertificateIdentityMatcher Exact(string expected)
    {
        return new ExactMatch(expected);
    }

    /// <summary>
    /// Regex match helper.
    /// </summary>
    public static CertificateIdentityMatcher Regex(Regex pattern)
    {
        return new RegexMatch(pattern);
    }
}
