using Dev.Sigstore.Trustroot.V1;
using Google.Protobuf;
using Sigstore.Exceptions;

namespace Sigstore.Signing;

/// <summary>
/// The Sigstore service endpoints used for one signing operation: a Fulcio certificate authority, a Rekor
/// transparency log, and optionally an RFC 3161 timestamp authority.
/// </summary>
/// <param name="FulcioUrl">Fulcio base URL.</param>
/// <param name="RekorUrl">Rekor base URL.</param>
/// <param name="RekorMajorApiVersion">Rekor API major version: 1 (<c>/api/v1/log/entries</c>) or 2 (<c>/api/v2/log/entries</c>).</param>
/// <param name="TsaUrl">RFC 3161 timestamp endpoint, or null for no signed timestamp.</param>
public sealed record SigningServices(Uri FulcioUrl, Uri RekorUrl, int RekorMajorApiVersion, Uri? TsaUrl)
{
    private static readonly uint[] SupportedCaVersions = { 1 };
    private static readonly uint[] SupportedRekorVersions = { 2, 1 };
    private static readonly uint[] SupportedTsaVersions = { 1 };

    /// <summary>
    /// Selects services from a Sigstore signing config (<c>signing_config.v0.2.json</c>): for each kind, the
    /// first service that is valid at <paramref name="now"/> and speaks the newest API version this library
    /// supports (Rekor v2 before v1), as the Sigstore client specification describes.
    /// </summary>
    /// <param name="signingConfigJson">Signing config JSON.</param>
    /// <param name="now">Signing time.</param>
    /// <returns>The selected services.</returns>
    /// <exception cref="SigningException">The config is invalid or lists no usable Fulcio or Rekor service.</exception>
    public static SigningServices FromSigningConfig(string signingConfigJson, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(signingConfigJson);
        SigningConfig config;
        try
        {
            config = new JsonParser(JsonParser.Settings.Default.WithIgnoreUnknownFields(true)).Parse<SigningConfig>(signingConfigJson);
        }
        catch (InvalidProtocolBufferException ex)
        {
            throw new SigningException("Signing config is not valid JSON for dev.sigstore.trustroot.v1.SigningConfig.", ex);
        }
        catch (InvalidJsonException ex)
        {
            throw new SigningException("Signing config is not valid JSON.", ex);
        }

        if (!string.IsNullOrEmpty(config.MediaType) &&
            !config.MediaType.StartsWith("application/vnd.dev.sigstore.signingconfig.v0.2+json", StringComparison.Ordinal))
        {
            throw new SigningException($"Unsupported signing config media type '{config.MediaType}'.");
        }

        Service ca = Select(config.CaUrls, now, SupportedCaVersions)
            ?? throw new SigningException("Signing config lists no currently valid Fulcio (CA) service with a supported API version.");
        Service rekor = Select(config.RekorTlogUrls, now, SupportedRekorVersions)
            ?? throw new SigningException("Signing config lists no currently valid Rekor service with a supported API version.");
        Service? tsa = Select(config.TsaUrls, now, SupportedTsaVersions);

        return new SigningServices(
            ToBaseUri(ca.Url),
            ToBaseUri(rekor.Url),
            (int)rekor.MajorApiVersion,
            tsa is null ? null : new Uri(tsa.Url, UriKind.Absolute));
    }

    internal static Service? Select(IEnumerable<Service> services, DateTimeOffset now, uint[] supportedMajorVersions)
    {
        foreach (uint version in supportedMajorVersions)
        {
            foreach (Service service in services)
            {
                if (service.MajorApiVersion != version || !Uri.TryCreate(service.Url, UriKind.Absolute, out _))
                {
                    continue;
                }

                if (service.ValidFor?.Start is not null && service.ValidFor.Start.ToDateTimeOffset() > now)
                {
                    continue;
                }

                if (service.ValidFor?.End is not null && service.ValidFor.End.ToDateTimeOffset() <= now)
                {
                    continue;
                }

                return service;
            }
        }

        return null;
    }

    private static Uri ToBaseUri(string url) => new Uri(url.TrimEnd('/') + "/", UriKind.Absolute);
}
