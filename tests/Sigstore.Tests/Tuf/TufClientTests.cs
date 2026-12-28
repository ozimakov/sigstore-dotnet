using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Dev.Sigstore.Trustroot.V1;
using Microsoft.Extensions.Logging.Abstractions;
using Sigstore.Exceptions;
using Sigstore.Tuf;

namespace Sigstore.Tests.Tuf;

/// <summary>
/// Offline tests for <see cref="TufClient"/> against a snapshot of the Sigstore production TUF repository
/// (root v14-v16, timestamp, snapshot, targets, and trusted_root.json) stored under Fixtures/tuf.
/// </summary>
public sealed class TufClientTests : IDisposable
{
    private static readonly DateTimeOffset FixtureNow = new DateTimeOffset(2026, 12, 28, 0, 0, 0, TimeSpan.Zero);
    private static readonly string FixtureDir = Path.Combine(AppContext.BaseDirectory, "Fixtures", "tuf");

    private readonly string _cacheDir = Path.Combine(Path.GetTempPath(), "sigstore-dotnet-tests", Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_cacheDir))
        {
            Directory.Delete(_cacheDir, recursive: true);
        }
    }

    [Fact]
    public void EmbeddedProductionRoot_IsVersion16AndSelfSigned()
    {
        using Stream stream = typeof(TufClient).Assembly.GetManifestResourceStream("Sigstore.Tuf.Embedded.production.root.json")!;
        using JsonDocument root = JsonDocument.Parse(stream);
        Assert.Equal(16, root.RootElement.GetProperty("signed").GetProperty("version").GetInt32());
        TufClient.VerifyRole(root, root, "root");
    }

    [Fact]
    public void EmbeddedStagingRoot_IsSelfSigned()
    {
        using Stream stream = typeof(TufClient).Assembly.GetManifestResourceStream("Sigstore.Tuf.Embedded.staging.root.json")!;
        using JsonDocument root = JsonDocument.Parse(stream);
        TufClient.VerifyRole(root, root, "root");
    }

    [Fact]
    public async Task FetchTrustedRoot_FromEmbeddedRoot_Succeeds()
    {
        FixtureHandler handler = new FixtureHandler();
        TufClient client = CreateClient(handler);

        TrustedRoot root = await client.FetchTrustedRootAsync(CancellationToken.None);

        Assert.NotEmpty(root.Tlogs);
        Assert.NotEmpty(root.CertificateAuthorities);
        Assert.Contains("/17.root.json", handler.Requests);
    }

    [Fact]
    public async Task FetchTarget_DownloadsUnchangedTargetOnce()
    {
        FixtureHandler handler = new FixtureHandler();
        TufClient client = CreateClient(handler);

        byte[] first = await client.FetchTargetAsync(TufClient.TrustedRootTargetName, CancellationToken.None);
        first[0] ^= 0xFF; // callers get their own copy
        byte[] second = await client.FetchTargetAsync(TufClient.TrustedRootTargetName, CancellationToken.None);

        Assert.Equal((byte)'{', second[0]);
        Assert.Single(handler.Requests, r => r.EndsWith(".trusted_root.json", StringComparison.Ordinal));
    }

    [Fact]
    public async Task FetchTrustedRoot_WalksRootRotationsFromV14()
    {
        FixtureHandler handler = new FixtureHandler();
        TufClient client = CreateClient(handler, File.ReadAllText(Path.Combine(FixtureDir, "14.root.json")));

        TrustedRoot root = await client.FetchTrustedRootAsync(CancellationToken.None);

        Assert.NotEmpty(root.Tlogs);
        Assert.Contains("/15.root.json", handler.Requests);
        Assert.Contains("/16.root.json", handler.Requests);
        Assert.True(File.Exists(Path.Combine(_cacheDir, Uri.EscapeDataString("https://tuf.example/"), "root.json")));
    }

    [Fact]
    public async Task FetchTrustedRoot_SecondClientStartsFromCachedRoot()
    {
        await CreateClient(new FixtureHandler(), File.ReadAllText(Path.Combine(FixtureDir, "14.root.json")))
            .FetchTrustedRootAsync(CancellationToken.None);

        FixtureHandler handler = new FixtureHandler();
        await CreateClient(handler, File.ReadAllText(Path.Combine(FixtureDir, "14.root.json")))
            .FetchTrustedRootAsync(CancellationToken.None);

        Assert.DoesNotContain("/15.root.json", handler.Requests);
        Assert.Contains("/17.root.json", handler.Requests);
    }

    [Fact]
    public async Task FetchTrustedRoot_ReusesResultWithinRefreshInterval()
    {
        FixtureHandler handler = new FixtureHandler();
        TufClient client = CreateClient(handler);

        await client.FetchTrustedRootAsync(CancellationToken.None);
        int requests = handler.Requests.Count;
        await client.FetchTrustedRootAsync(CancellationToken.None);

        Assert.Equal(requests, handler.Requests.Count);
    }

    [Fact]
    public async Task FetchTrustedRoot_TamperedTarget_Throws()
    {
        FixtureHandler handler = new FixtureHandler();
        handler.Transform = (path, bytes) => path.EndsWith(".trusted_root.json", StringComparison.Ordinal)
            ? Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(bytes).Replace("rekor.sigstore.dev", "rekor.sigstore.dex", StringComparison.Ordinal))
            : bytes;

        TrustedRootException ex = await Assert.ThrowsAsync<TrustedRootException>(
            () => CreateClient(handler).FetchTrustedRootAsync(CancellationToken.None));
        Assert.Contains("hash mismatch", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task FetchTrustedRoot_TamperedTargetsMetadata_Throws()
    {
        FixtureHandler handler = new FixtureHandler();
        handler.Transform = (path, bytes) => path.EndsWith(".targets.json", StringComparison.Ordinal)
            ? Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(bytes).Replace("\"length\": 6787", "\"length\": 6788", StringComparison.Ordinal))
            : bytes;

        await Assert.ThrowsAsync<TrustedRootException>(
            () => CreateClient(handler).FetchTrustedRootAsync(CancellationToken.None));
    }

    [Fact]
    public async Task FetchTrustedRoot_TimestampSignatureRemoved_Throws()
    {
        FixtureHandler handler = new FixtureHandler();
        handler.Transform = (path, bytes) =>
        {
            if (!path.EndsWith("/timestamp.json", StringComparison.Ordinal))
            {
                return bytes;
            }

            JsonNode node = JsonNode.Parse(bytes)!;
            node["signatures"] = new JsonArray();
            return Encoding.UTF8.GetBytes(node.ToJsonString());
        };

        TrustedRootException ex = await Assert.ThrowsAsync<TrustedRootException>(
            () => CreateClient(handler).FetchTrustedRootAsync(CancellationToken.None));
        Assert.Contains("threshold", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task FetchTrustedRoot_ExpiredTimestamp_Throws()
    {
        TrustedRootException ex = await Assert.ThrowsAsync<TrustedRootException>(
            () => CreateClient(new FixtureHandler(), now: new DateTimeOffset(2027, 1, 10, 0, 0, 0, TimeSpan.Zero))
                .FetchTrustedRootAsync(CancellationToken.None));
        Assert.Contains("timestamp metadata expired", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task FetchTrustedRoot_ExpiredRoot_Throws()
    {
        TrustedRootException ex = await Assert.ThrowsAsync<TrustedRootException>(
            () => CreateClient(new FixtureHandler(), now: new DateTimeOffset(2027, 6, 1, 0, 0, 0, TimeSpan.Zero))
                .FetchTrustedRootAsync(CancellationToken.None));
        Assert.Contains("root metadata expired", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task FetchTrustedRoot_TamperedCachedTimestamp_IsDiscarded()
    {
        string cacheForRepo = Path.Combine(_cacheDir, Uri.EscapeDataString("https://tuf.example/"));
        await CreateClient(new FixtureHandler()).FetchTrustedRootAsync(CancellationToken.None);
        string cachedPath = Path.Combine(cacheForRepo, "timestamp.json");
        Assert.True(File.Exists(cachedPath));

        // A cached timestamp claiming a higher version would trigger rollback protection, but since it no longer
        // carries valid signatures it must be discarded instead of trusted.
        JsonNode cached = JsonNode.Parse(File.ReadAllBytes(cachedPath))!;
        cached["signed"]!["version"] = cached["signed"]!["version"]!.GetValue<int>() + 1;
        File.WriteAllText(cachedPath, cached.ToJsonString());

        TrustedRoot root = await CreateClient(new FixtureHandler()).FetchTrustedRootAsync(CancellationToken.None);
        Assert.NotEmpty(root.Tlogs);
    }

    [Fact]
    public async Task FetchTrustedRoot_UnknownRepositoryWithoutInitialRoot_Throws()
    {
        TufClientOptions options = new TufClientOptions
        {
            MetadataUrl = new Uri("https://tuf.example/"),
            CacheDirectory = null,
            TimeProvider = new FixedTimeProvider(FixtureNow),
        };
        TufClient client = new TufClient(new HttpClient(new FixtureHandler()), NullLogger<TufClient>.Instance, options);

        await Assert.ThrowsAsync<TrustedRootException>(() => client.FetchTrustedRootAsync(CancellationToken.None));
    }

    [Fact]
    public async Task FetchTarget_UnknownTarget_Throws()
    {
        TufClient client = CreateClient(new FixtureHandler());
        await Assert.ThrowsAsync<TrustedRootException>(() => client.FetchTargetAsync("nope.json", CancellationToken.None));
    }

    private TufClient CreateClient(FixtureHandler handler, string? initialRoot = null, DateTimeOffset? now = null)
    {
        TufClientOptions options = new TufClientOptions
        {
            MetadataUrl = new Uri("https://tuf.example/"),
            InitialRootJson = initialRoot ?? ReadEmbeddedProductionRoot(),
            CacheDirectory = _cacheDir,
            TimeProvider = new FixedTimeProvider(now ?? FixtureNow),
        };
        return new TufClient(new HttpClient(handler), NullLogger<TufClient>.Instance, options);
    }

    private static string ReadEmbeddedProductionRoot()
    {
        using Stream stream = typeof(TufClient).Assembly.GetManifestResourceStream("Sigstore.Tuf.Embedded.production.root.json")!;
        using StreamReader reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    private sealed class FixedTimeProvider : TimeProvider
    {
        private readonly DateTimeOffset _now;

        public FixedTimeProvider(DateTimeOffset now) => _now = now;

        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed class FixtureHandler : HttpMessageHandler
    {
        public List<string> Requests { get; } = new List<string>();

        public Func<string, byte[], byte[]>? Transform { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string path = request.RequestUri!.AbsolutePath;
            Requests.Add(path);
            string file = Path.Combine(FixtureDir, path.TrimStart('/').Replace('/', Path.DirectorySeparatorChar));
            if (!File.Exists(file))
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
            }

            byte[] bytes = File.ReadAllBytes(file);
            if (Transform is not null)
            {
                bytes = Transform(path, bytes);
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) });
        }
    }
}
