using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Dev.Sigstore.Trustroot.V1;
using Sigstore.Crypto;
using Sigstore.Exceptions;
using Sigstore.Fulcio;
using Sigstore.Oidc;
using Sigstore.Signing;
using Sigstore.Tuf;

namespace Sigstore.Tests.Signing;

public sealed class SigningServicesTests
{
    private static readonly DateTimeOffset Now = new DateTimeOffset(2026, 12, 28, 0, 0, 0, TimeSpan.Zero);

    private static string Fixture(string name) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "signing-config", name));

    [Fact]
    public void FromSigningConfig_Production_SelectsFulcioRekorV1AndTsa()
    {
        SigningServices services = SigningServices.FromSigningConfig(Fixture("production.json"), Now);

        Assert.Equal(new Uri("https://fulcio.sigstore.dev/"), services.FulcioUrl);
        Assert.Equal(new Uri("https://rekor.sigstore.dev/"), services.RekorUrl);
        Assert.Equal(1, services.RekorMajorApiVersion);
        Assert.Equal(new Uri("https://timestamp.sigstore.dev/api/v1/timestamp"), services.TsaUrl);
    }

    [Fact]
    public void FromSigningConfig_Staging_PrefersRekorV2()
    {
        SigningServices services = SigningServices.FromSigningConfig(Fixture("staging.json"), Now);

        Assert.Equal(new Uri("https://global.rekor.sigstage.dev/"), services.RekorUrl);
        Assert.Equal(2, services.RekorMajorApiVersion);
    }

    [Fact]
    public void FromSigningConfig_RekorV2NotYetValid_FallsBackToV1()
    {
        // The staging Rekor v2 log is valid from 2026-06-12.
        SigningServices services = SigningServices.FromSigningConfig(Fixture("staging.json"), new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));

        Assert.Equal(new Uri("https://rekor.sigstage.dev/"), services.RekorUrl);
        Assert.Equal(1, services.RekorMajorApiVersion);
    }

    [Fact]
    public void FromSigningConfig_SkipsExpiredAndUnsupportedServices()
    {
        JsonObject config = Config(
            ca: new[] { Service("https://old-ca.example", 1, "2020-01-01T00:00:00Z", "2021-01-01T00:00:00Z"), Service("https://ca.example", 1, "2021-01-01T00:00:00Z") },
            rekor: new[] { Service("https://rekor3.example", 3, "2021-01-01T00:00:00Z"), Service("https://rekor.example", 1, "2021-01-01T00:00:00Z") },
            tsa: Array.Empty<JsonObject>());

        SigningServices services = SigningServices.FromSigningConfig(config.ToJsonString(), Now);

        Assert.Equal(new Uri("https://ca.example/"), services.FulcioUrl);
        Assert.Equal(new Uri("https://rekor.example/"), services.RekorUrl);
        Assert.Null(services.TsaUrl);
    }

    [Fact]
    public void FromSigningConfig_NoUsableRekor_Throws()
    {
        JsonObject config = Config(
            ca: new[] { Service("https://ca.example", 1, "2021-01-01T00:00:00Z") },
            rekor: new[] { Service("https://rekor.example", 1, "2027-01-01T00:00:00Z") },
            tsa: Array.Empty<JsonObject>());

        var ex = Assert.Throws<SigningException>(() => SigningServices.FromSigningConfig(config.ToJsonString(), Now));
        Assert.Contains("Rekor", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"mediaType\":\"application/vnd.dev.sigstore.signingconfig.v0.1+json\"}")]
    public void FromSigningConfig_Invalid_Throws(string json)
    {
        Assert.Throws<SigningException>(() => SigningServices.FromSigningConfig(json, Now));
    }

    [Fact]
    public void Options_Default_UsesSigningConfig()
    {
        Assert.Null(new SigstoreSigningOptions().PinnedServices);
    }

    [Fact]
    public void Options_ExplicitUrls_PinRekorV1()
    {
        SigstoreSigningOptions options = new SigstoreSigningOptions { RekorUrl = new Uri("https://rekor.internal/") };

        SigningServices pinned = Assert.IsType<SigningServices>(options.PinnedServices);
        Assert.Equal(new Uri("https://fulcio.sigstore.dev/"), pinned.FulcioUrl);
        Assert.Equal(new Uri("https://rekor.internal/"), pinned.RekorUrl);
        Assert.Equal(1, pinned.RekorMajorApiVersion);
        Assert.Null(pinned.TsaUrl);
    }

    [Fact]
    public void Options_StagingPreset_IsPinned()
    {
        Assert.Equal(new Uri("https://fulcio.sigstage.dev/"), SigstoreSigningOptions.Staging().PinnedServices!.FulcioUrl);
    }

    [Fact]
    public void Options_UseSigningConfigFalse_PinsDefaults()
    {
        SigstoreSigningOptions options = new SigstoreSigningOptions { UseSigningConfig = false };

        Assert.Equal(new Uri("https://rekor.sigstore.dev/"), options.PinnedServices!.RekorUrl);
    }

    [Fact]
    public void Options_Services_TakePrecedence()
    {
        SigningServices services = new SigningServices(new Uri("https://ca/"), new Uri("https://log/"), 2, null);
        SigstoreSigningOptions options = new SigstoreSigningOptions { FulcioUrl = new Uri("https://other/"), Services = services };

        Assert.Same(services, options.PinnedServices);
    }

    [Fact]
    public async Task Factory_ResolvesFromTufSigningConfig()
    {
        SigningPipelineFactory factory = CreateFactory(new SigstoreSigningOptions(), new ConfigTufClient(Fixture("staging.json")));

        SigningServices services = await factory.ResolveServicesAsync(CancellationToken.None);

        Assert.Equal(2, services.RekorMajorApiVersion);
        Assert.Equal(new Uri("https://timestamp.sigstage.dev/api/v1/timestamp"), services.TsaUrl);
    }

    [Fact]
    public async Task Factory_PinnedEndpoints_DoNotTouchTuf()
    {
        SigningPipelineFactory factory = CreateFactory(
            new SigstoreSigningOptions { FulcioUrl = new Uri("https://ca.internal/") },
            new ConfigTufClient(null));

        SigningServices services = await factory.ResolveServicesAsync(CancellationToken.None);

        Assert.Equal(new Uri("https://ca.internal/"), services.FulcioUrl);
    }

    [Fact]
    public async Task Factory_CustomTufClientWithoutTargets_FallsBackToDefaultEndpoints()
    {
        SigningPipelineFactory factory = CreateFactory(new SigstoreSigningOptions(), new ConfigTufClient(null));

        SigningServices services = await factory.ResolveServicesAsync(CancellationToken.None);

        Assert.Equal(new Uri("https://fulcio.sigstore.dev/"), services.FulcioUrl);
        Assert.Equal(new Uri("https://rekor.sigstore.dev/"), services.RekorUrl);
        Assert.Equal(1, services.RekorMajorApiVersion);
        Assert.Null(services.TsaUrl);
    }

    [Fact]
    public void AddSigstoreSigning_CustomFulcioClient_IsUsed()
    {
        ServiceCollection services = new ServiceCollection();
        IFulcioClient custom = new FulcioClient(new HttpClient(), new Uri("https://ca.internal/"));
        services.AddSingleton(custom);
        services.AddSigstoreSigning(o => o.TokenProvider = new StaticTokenProvider("token"));

        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Same(custom, provider.GetRequiredService<IFulcioClient>());
        Assert.NotNull(provider.GetRequiredService<Signer>());
    }

    private static SigningPipelineFactory CreateFactory(SigstoreSigningOptions options, ITufClient tuf)
    {
        ServiceCollection services = new ServiceCollection();
        services.AddHttpClient();
        using ServiceProvider provider = services.BuildServiceProvider();
        return new SigningPipelineFactory(
            options,
            tuf,
            provider.GetRequiredService<IHttpClientFactory>(),
            new StaticTokenProvider("token"),
            new CertificateVerifier(),
            NullLoggerFactory.Instance,
            new FixedTimeProvider(Now));
    }

    private static JsonObject Service(string url, int version, string start, string? end = null)
    {
        JsonObject validFor = new JsonObject { ["start"] = start };
        if (end is not null)
        {
            validFor["end"] = end;
        }

        return new JsonObject { ["url"] = url, ["majorApiVersion"] = version, ["validFor"] = validFor };
    }

    private static JsonObject Config(JsonObject[] ca, JsonObject[] rekor, JsonObject[] tsa) => new JsonObject
    {
        ["mediaType"] = "application/vnd.dev.sigstore.signingconfig.v0.2+json",
        ["caUrls"] = new JsonArray(ca.Select(n => (JsonNode)n).ToArray()),
        ["rekorTlogUrls"] = new JsonArray(rekor.Select(n => (JsonNode)n).ToArray()),
        ["tsaUrls"] = new JsonArray(tsa.Select(n => (JsonNode)n).ToArray()),
        ["rekorTlogConfig"] = new JsonObject { ["selector"] = "ANY" },
        ["tsaConfig"] = new JsonObject { ["selector"] = "ANY" },
    };

    /// <summary>Serves a signing config as a TUF target, or (null) behaves like a custom client without targets.</summary>
    private sealed class ConfigTufClient : ITufClient
    {
        private readonly string? _config;

        public ConfigTufClient(string? config) => _config = config;

        public Task<TrustedRoot> FetchPublicGoodTrustedRootAsync(CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task<byte[]> FetchTargetAsync(string targetName, CancellationToken cancellationToken) =>
            _config is null
                ? ((ITufClient)new NoTargets()).FetchTargetAsync(targetName, cancellationToken)
                : Task.FromResult(Encoding.UTF8.GetBytes(_config));
    }

    private sealed class NoTargets : ITufClient
    {
        public Task<TrustedRoot> FetchPublicGoodTrustedRootAsync(CancellationToken cancellationToken) =>
            throw new NotImplementedException();
    }

    private sealed class FixedTimeProvider : TimeProvider
    {
        private readonly DateTimeOffset _now;

        public FixedTimeProvider(DateTimeOffset now) => _now = now;

        public override DateTimeOffset GetUtcNow() => _now;
    }
}
