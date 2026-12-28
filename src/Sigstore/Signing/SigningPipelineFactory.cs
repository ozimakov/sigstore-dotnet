using System.Text;
using Microsoft.Extensions.Logging;
using Sigstore.Fulcio;
using Sigstore.Oidc;
using Sigstore.Rekor;
using Sigstore.Tuf;

namespace Sigstore.Signing;

/// <summary>
/// Resolves the signing endpoints for each operation (pinned in options, or selected from the TUF signing
/// config) and builds a <see cref="SigningPipeline"/> for them.
/// </summary>
internal sealed class SigningPipelineFactory
{
    private readonly SigstoreSigningOptions _options;
    private readonly ITufClient _tufClient;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IOidcTokenProvider _tokenProvider;
    private readonly ICertificateVerifier _certificateVerifier;
    private readonly ILoggerFactory _loggerFactory;
    private readonly TimeProvider _timeProvider;
    private bool _warnedNoSigningConfig;

    public SigningPipelineFactory(
        SigstoreSigningOptions options,
        ITufClient tufClient,
        IHttpClientFactory httpClientFactory,
        IOidcTokenProvider tokenProvider,
        ICertificateVerifier certificateVerifier,
        ILoggerFactory loggerFactory,
        TimeProvider timeProvider)
    {
        _options = options;
        _tufClient = tufClient;
        _httpClientFactory = httpClientFactory;
        _tokenProvider = tokenProvider;
        _certificateVerifier = certificateVerifier;
        _loggerFactory = loggerFactory;
        _timeProvider = timeProvider;
    }

    /// <summary>The name of the HTTP client used for timestamp authority requests.</summary>
    public const string TsaHttpClientName = "Sigstore.Tsa";

    public async Task<SigningServices> ResolveServicesAsync(CancellationToken cancellationToken)
    {
        if (_options.PinnedServices is { } pinned)
        {
            return pinned;
        }

        byte[] config;
        try
        {
            config = await _tufClient.FetchTargetAsync(TufClient.SigningConfigTargetName, cancellationToken).ConfigureAwait(false);
        }
        catch (NotSupportedException)
        {
            // A custom ITufClient written before FetchTargetAsync existed: keep the 1.x behaviour (fixed endpoints).
            if (!_warnedNoSigningConfig)
            {
                _warnedNoSigningConfig = true;
                _loggerFactory.CreateLogger<SigningPipelineFactory>().LogWarning(
                    "The registered ITufClient does not implement FetchTargetAsync, so the Sigstore signing config cannot be read; signing with {FulcioUrl} and {RekorUrl} (Rekor API v1, no timestamp authority). Implement FetchTargetAsync or set SigstoreSigningOptions.Services.",
                    _options.FulcioUrl,
                    _options.RekorUrl);
            }

            return new SigningServices(_options.FulcioUrl, _options.RekorUrl, 1, null);
        }

        return SigningServices.FromSigningConfig(Encoding.UTF8.GetString(config), _timeProvider.GetUtcNow());
    }

    public async Task<(SigningPipeline Pipeline, SigningServices Services, HttpClient TsaHttpClient)> CreateAsync(CancellationToken cancellationToken)
    {
        SigningServices services = await ResolveServicesAsync(cancellationToken).ConfigureAwait(false);
        ILogger<SigningPipeline> logger = _loggerFactory.CreateLogger<SigningPipeline>();
        logger.LogDebug(
            "Signing services: Fulcio={Fulcio}, Rekor={Rekor} (v{RekorVersion}), TSA={Tsa}",
            services.FulcioUrl, services.RekorUrl, services.RekorMajorApiVersion, services.TsaUrl?.ToString() ?? "none");

        SigningPipeline pipeline = new SigningPipeline(
            _tokenProvider,
            new FulcioClient(CreateClient(FulcioClient.HttpClientName), services.FulcioUrl),
            new RekorClient(CreateClient(RekorClient.HttpClientName), services.RekorUrl, services.RekorMajorApiVersion >= 2 ? "0.0.2" : "0.0.1"),
            _certificateVerifier,
            logger);
        return (pipeline, services, CreateClient(TsaHttpClientName));
    }

    private HttpClient CreateClient(string name)
    {
        HttpClient client = _httpClientFactory.CreateClient(name);
        client.Timeout = _options.HttpTimeout;
        return client;
    }
}
