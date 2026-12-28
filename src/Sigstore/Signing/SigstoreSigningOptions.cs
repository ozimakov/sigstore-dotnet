using Sigstore.Oidc;
using Sigstore.Tuf;

namespace Sigstore.Signing;

/// <summary>
/// Configuration options for <see cref="Signer"/> and the signing pipeline.
/// </summary>
/// <remarks>
/// By default the signer reads the Sigstore signing config (<c>signing_config.v0.2.json</c>) from the configured
/// TUF repository and selects the Fulcio, Rekor (v1 or v2), and timestamp authority endpoints it lists. Setting
/// <see cref="Services"/>, <see cref="FulcioUrl"/>, <see cref="RekorUrl"/>, or <see cref="TsaUrl"/>, or turning
/// <see cref="UseSigningConfig"/> off, pins the endpoints instead.
/// </remarks>
public sealed class SigstoreSigningOptions
{
    private Uri _fulcioUrl = new Uri("https://fulcio.sigstore.dev/");
    private Uri _rekorUrl = new Uri("https://rekor.sigstore.dev/");
    private Uri? _tsaUrl;

    /// <summary>
    /// Fulcio CA endpoint URL. Defaults to the Sigstore Public Good Instance. Setting it pins the endpoints
    /// (Fulcio, this Rekor URL with API v1, and <see cref="TsaUrl"/>) instead of using the signing config.
    /// </summary>
    public Uri FulcioUrl
    {
        get => _fulcioUrl;
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            _fulcioUrl = value;
            EndpointsPinned = true;
        }
    }

    /// <summary>
    /// Rekor transparency log endpoint URL (API v1). Defaults to the Sigstore Public Good Instance. Setting it
    /// pins the endpoints instead of using the signing config.
    /// </summary>
    public Uri RekorUrl
    {
        get => _rekorUrl;
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            _rekorUrl = value;
            EndpointsPinned = true;
        }
    }

    /// <summary>
    /// RFC 3161 timestamp authority endpoint used with pinned endpoints, or <see langword="null"/> for none.
    /// Setting it pins the endpoints instead of using the signing config.
    /// </summary>
    public Uri? TsaUrl
    {
        get => _tsaUrl;
        set
        {
            _tsaUrl = value;
            EndpointsPinned = true;
        }
    }

    /// <summary>
    /// Explicit service endpoints, including the Rekor API version. Takes precedence over all other endpoint
    /// settings. Use <see cref="SigningServices.FromSigningConfig"/> to select them from a signing config file.
    /// </summary>
    public SigningServices? Services { get; set; }

    /// <summary>
    /// Whether to select endpoints from the TUF signing config when none are pinned. Defaults to
    /// <see langword="true"/>. When <see langword="false"/>, <see cref="FulcioUrl"/> and <see cref="RekorUrl"/>
    /// (API v1) are used.
    /// </summary>
    /// <remarks>
    /// The signing config comes from the TUF repository configured with
    /// <c>AddSigstore(tuf =&gt; ...)</c>; a custom <see cref="ITufClient"/> must implement
    /// <see cref="ITufClient.FetchTargetAsync"/>; one that does not falls back to <see cref="FulcioUrl"/> and
    /// <see cref="RekorUrl"/> (API v1) with a logged warning.
    /// </remarks>
    public bool UseSigningConfig { get; set; } = true;

    /// <summary>
    /// OIDC audience to request for the signing token. Defaults to <c>"sigstore"</c>.
    /// </summary>
    public string OidcAudience { get; set; } = "sigstore";

    /// <summary>
    /// Override the default <see cref="AmbientTokenProvider"/>.
    /// When <see langword="null"/>, <see cref="AmbientTokenProvider"/> is used (GHA → SIGSTORE_ID_TOKEN).
    /// </summary>
    public IOidcTokenProvider? TokenProvider { get; set; }

    /// <summary>
    /// HTTP client timeout for Fulcio, Rekor, and timestamp authority calls. Defaults to 30 seconds.
    /// </summary>
    public TimeSpan HttpTimeout { get; set; } = TimeSpan.FromSeconds(30);

    internal bool EndpointsPinned { get; private set; }

    /// <summary>
    /// The endpoints to use without consulting the signing config, or <see langword="null"/> when they come from it.
    /// </summary>
    internal SigningServices? PinnedServices =>
        Services ?? (EndpointsPinned || !UseSigningConfig ? new SigningServices(FulcioUrl, RekorUrl, 1, TsaUrl) : null);

    /// <summary>
    /// Creates options pinned to the Sigstore staging Fulcio and Rekor v1 endpoints.
    /// </summary>
    /// <remarks>
    /// Prefer <c>AddSigstore(tuf =&gt; tuf.MetadataUrl = TufClientOptions.StagingMetadataUrl)</c>: the signer then
    /// uses the staging trusted root and signing config (including Rekor v2 and the timestamp authority).
    /// </remarks>
    /// <returns>Options with staging Fulcio/Rekor URLs.</returns>
    public static SigstoreSigningOptions Staging() => new()
    {
        FulcioUrl = new Uri("https://fulcio.sigstage.dev/"),
        RekorUrl = new Uri("https://rekor.sigstage.dev/"),
    };
}
