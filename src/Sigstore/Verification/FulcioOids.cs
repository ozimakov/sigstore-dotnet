namespace Sigstore.Verification;

/// <summary>
/// Object identifiers of the Fulcio certificate extensions that describe the signer's build and source
/// (see <see href="https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md">Fulcio OID info</see>).
/// Use them with <see cref="VerificationPolicy.RequireExtension"/> and <see cref="SignerIdentity.Extensions"/>.
/// </summary>
public static class FulcioOids
{
    /// <summary>OIDC issuer (<c>1.3.6.1.4.1.57264.1.8</c>).</summary>
    public const string Issuer = "1.3.6.1.4.1.57264.1.8";

    /// <summary>Build signer URI, for GitHub the workflow file at a ref (<c>.1.9</c>).</summary>
    public const string BuildSignerUri = "1.3.6.1.4.1.57264.1.9";

    /// <summary>Build signer digest, for GitHub the workflow commit SHA (<c>.1.10</c>).</summary>
    public const string BuildSignerDigest = "1.3.6.1.4.1.57264.1.10";

    /// <summary>Runner environment, for GitHub <c>github-hosted</c> or <c>self-hosted</c> (<c>.1.11</c>).</summary>
    public const string RunnerEnvironment = "1.3.6.1.4.1.57264.1.11";

    /// <summary>Source repository URI (<c>.1.12</c>).</summary>
    public const string SourceRepositoryUri = "1.3.6.1.4.1.57264.1.12";

    /// <summary>Source repository commit digest (<c>.1.13</c>).</summary>
    public const string SourceRepositoryDigest = "1.3.6.1.4.1.57264.1.13";

    /// <summary>Source repository ref, for example <c>refs/tags/v1.0.0</c> (<c>.1.14</c>).</summary>
    public const string SourceRepositoryRef = "1.3.6.1.4.1.57264.1.14";

    /// <summary>Source repository immutable identifier (<c>.1.15</c>).</summary>
    public const string SourceRepositoryIdentifier = "1.3.6.1.4.1.57264.1.15";

    /// <summary>Source repository owner URI (<c>.1.16</c>).</summary>
    public const string SourceRepositoryOwnerUri = "1.3.6.1.4.1.57264.1.16";

    /// <summary>Source repository owner immutable identifier (<c>.1.17</c>).</summary>
    public const string SourceRepositoryOwnerIdentifier = "1.3.6.1.4.1.57264.1.17";

    /// <summary>Build config URI, for GitHub the top-level workflow at a ref (<c>.1.18</c>).</summary>
    public const string BuildConfigUri = "1.3.6.1.4.1.57264.1.18";

    /// <summary>Build config digest (<c>.1.19</c>).</summary>
    public const string BuildConfigDigest = "1.3.6.1.4.1.57264.1.19";

    /// <summary>Build trigger, for GitHub the event name such as <c>push</c> (<c>.1.20</c>).</summary>
    public const string BuildTrigger = "1.3.6.1.4.1.57264.1.20";

    /// <summary>Run invocation URI, for GitHub the workflow run attempt URL (<c>.1.21</c>).</summary>
    public const string RunInvocationUri = "1.3.6.1.4.1.57264.1.21";

    /// <summary>Source repository visibility at signing, <c>public</c> or <c>private</c> (<c>.1.22</c>).</summary>
    public const string SourceRepositoryVisibilityAtSigning = "1.3.6.1.4.1.57264.1.22";

    /// <summary>OIDC token subject (<c>.1.24</c>).</summary>
    public const string TokenSubject = "1.3.6.1.4.1.57264.1.24";

    internal const string FulcioArc = "1.3.6.1.4.1.57264.1.";

    internal static string Describe(string oid) => oid switch
    {
        Issuer => $"issuer ({oid})",
        BuildSignerUri => $"build signer URI ({oid})",
        BuildSignerDigest => $"build signer digest ({oid})",
        RunnerEnvironment => $"runner environment ({oid})",
        SourceRepositoryUri => $"source repository URI ({oid})",
        SourceRepositoryDigest => $"source repository digest ({oid})",
        SourceRepositoryRef => $"source repository ref ({oid})",
        SourceRepositoryIdentifier => $"source repository identifier ({oid})",
        SourceRepositoryOwnerUri => $"source repository owner URI ({oid})",
        SourceRepositoryOwnerIdentifier => $"source repository owner identifier ({oid})",
        BuildConfigUri => $"build config URI ({oid})",
        BuildConfigDigest => $"build config digest ({oid})",
        BuildTrigger => $"build trigger ({oid})",
        RunInvocationUri => $"run invocation URI ({oid})",
        SourceRepositoryVisibilityAtSigning => $"source repository visibility ({oid})",
        TokenSubject => $"token subject ({oid})",
        _ => oid,
    };
}
