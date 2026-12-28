namespace Sigstore.Verification;

/// <summary>
/// Identity-oriented view of a Fulcio leaf certificate.
/// </summary>
public sealed record SignerIdentity
{
    /// <summary>
    /// Creates a signer identity snapshot.
    /// </summary>
    /// <param name="oidcIssuer">OIDC issuer URI from Fulcio extensions.</param>
    /// <param name="subject">Preferred subject material (token subject extension when present, otherwise SAN URI).</param>
    /// <param name="subjectAlternativeNameUri">Primary URI from the SAN extension when present.</param>
    public SignerIdentity(string oidcIssuer, string subject, string? subjectAlternativeNameUri)
    {
        OidcIssuer = oidcIssuer;
        Subject = subject;
        SubjectAlternativeNameUri = subjectAlternativeNameUri;
    }

    /// <summary>OIDC issuer URI.</summary>
    public string OidcIssuer { get; }

    /// <summary>Subject string used for policy checks.</summary>
    public string Subject { get; }

    /// <summary>SAN URI, when available.</summary>
    public string? SubjectAlternativeNameUri { get; }

    /// <summary>
    /// All identity values from the certificate's Subject Alternative Name extension (email addresses, URIs,
    /// and Fulcio otherName identities), in certificate order.
    /// </summary>
    public IReadOnlyList<string> SubjectAlternativeNames { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Fulcio certificate extensions (build signer, source repository, trigger, and so on), keyed by OID.
    /// See <see cref="FulcioOids"/> for the defined OIDs.
    /// </summary>
    public IReadOnlyDictionary<string, string> Extensions { get; init; } = new Dictionary<string, string>();
}
