using System.Net;
using BenchmarkDotNet.Attributes;
using Dev.Sigstore.Trustroot.V1;
using Microsoft.Extensions.Logging.Abstractions;
using Sigstore.Tuf;

namespace Sigstore.Benchmarks;

/// <summary>
/// Full TUF refresh (root rotation from the embedded root, timestamp, snapshot, targets, trusted_root.json) against
/// a snapshot of the production repository served from memory: measures metadata parsing and signature checks,
/// not the network.
/// </summary>
[MemoryDiagnoser]
public class TufBenchmarks
{
    private static readonly DateTimeOffset FixtureNow = new DateTimeOffset(2026, 12, 28, 0, 0, 0, TimeSpan.Zero);

    private InMemoryRepository _repository = null!;
    private string _embeddedRoot = null!;

    [GlobalSetup]
    public void Setup()
    {
        _repository = new InMemoryRepository(Path.Combine(AppContext.BaseDirectory, "Fixtures", "tuf"));
        using Stream stream = typeof(TufClient).Assembly.GetManifestResourceStream("Sigstore.Tuf.Embedded.production.root.json")!;
        using StreamReader reader = new StreamReader(stream);
        _embeddedRoot = reader.ReadToEnd();
    }

    [Benchmark(Description = "TUF refresh + trusted root (no cache)")]
    public Task<TrustedRoot> RefreshTrustedRoot()
    {
        TufClient client = new TufClient(
            new HttpClient(_repository, disposeHandler: false),
            NullLogger<TufClient>.Instance,
            new TufClientOptions
            {
                MetadataUrl = new Uri("https://tuf.example/"),
                InitialRootJson = _embeddedRoot,
                CacheDirectory = null,
                TimeProvider = new FixedTimeProvider(FixtureNow),
            });
        return client.FetchTrustedRootAsync(CancellationToken.None);
    }

    private sealed class InMemoryRepository : HttpMessageHandler
    {
        private readonly Dictionary<string, byte[]> _files;

        public InMemoryRepository(string directory)
        {
            _files = Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories)
                .ToDictionary(
                    f => "/" + Path.GetRelativePath(directory, f).Replace(Path.DirectorySeparatorChar, '/'),
                    File.ReadAllBytes,
                    StringComparer.Ordinal);
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(_files.TryGetValue(request.RequestUri!.AbsolutePath, out byte[]? bytes)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
    }

    private sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
