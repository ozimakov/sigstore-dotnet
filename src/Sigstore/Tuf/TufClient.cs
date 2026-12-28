using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Dev.Sigstore.Trustroot.V1;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Sigstore.Exceptions;

namespace Sigstore.Tuf;

/// <summary>
/// TUF client for Sigstore trust material. Implements the
/// <see href="https://theupdateframework.github.io/specification/latest/#detailed-client-workflow">TUF client workflow</see>:
/// starts from a trusted root embedded in the library (or supplied via <see cref="TufClientOptions"/>), walks
/// root rotations, verifies timestamp, snapshot, and targets metadata (signature thresholds, versions, hashes,
/// lengths, expiry, rollback), then downloads and hash-checks targets such as <c>trusted_root.json</c>.
/// </summary>
public sealed class TufClient : ITufClient
{
    /// <summary>Name of the TUF target holding the Sigstore trusted root.</summary>
    public const string TrustedRootTargetName = "trusted_root.json";

    /// <summary>Name of the TUF target holding the Sigstore signing configuration (v0.2).</summary>
    public const string SigningConfigTargetName = "signing_config.v0.2.json";

    /// <summary>Name used for the HTTP client registered by <c>AddSigstore()</c>.</summary>
    public const string HttpClientName = "Sigstore.Tuf";

    private const int MaxRootRotations = 256;
    private const long MaxRootLength = 512 * 1024;
    private const long MaxTimestampLength = 16 * 1024;
    private const long MaxDefaultMetadataLength = 4 * 1024 * 1024;

    private readonly HttpClient _httpClient;
    private readonly ILogger<TufClient> _logger;
    private readonly TufClientOptions _options;
    private readonly SemaphoreSlim _refreshLock = new SemaphoreSlim(1, 1);
    private readonly Dictionary<string, (string Hash, byte[] Bytes)> _targetCache = new Dictionary<string, (string Hash, byte[] Bytes)>(StringComparer.Ordinal);

    private TrustedMetadata? _metadata;
    private DateTimeOffset _metadataFetchedAt;
    private TrustedRoot? _trustedRoot;
    private DateTimeOffset _trustedRootFetchedAt;

    /// <summary>
    /// Creates a TUF client for the Sigstore Public Good Instance.
    /// </summary>
    /// <param name="httpClient">HTTP client used for metadata and target fetches.</param>
    /// <param name="logger">Logger.</param>
    public TufClient(HttpClient httpClient, ILogger<TufClient> logger)
        : this(httpClient, logger, new TufClientOptions())
    {
    }

    /// <summary>
    /// Creates a TUF client with explicit options (for example <see cref="TufClientOptions.Staging"/> or a
    /// private Sigstore deployment).
    /// </summary>
    /// <param name="httpClient">HTTP client used for metadata and target fetches.</param>
    /// <param name="logger">Logger.</param>
    /// <param name="options">Repository, root of trust, and cache configuration.</param>
    [ActivatorUtilitiesConstructor]
    public TufClient(HttpClient httpClient, ILogger<TufClient> logger, TufClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(options);
        _httpClient = httpClient;
        _logger = logger;
        _options = options;
    }

    /// <inheritdoc />
    public Task<TrustedRoot> FetchPublicGoodTrustedRootAsync(CancellationToken cancellationToken)
        => FetchTrustedRootAsync(cancellationToken);

    /// <summary>
    /// Refreshes TUF metadata and returns the verified Sigstore trusted root of the configured repository.
    /// </summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Parsed trusted root.</returns>
    public async Task<TrustedRoot> FetchTrustedRootAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = _options.TimeProvider.GetUtcNow();
        TrustedRoot? cached = _trustedRoot;
        if (cached is not null && now - _trustedRootFetchedAt < _options.RefreshInterval)
        {
            return cached;
        }

        byte[] bytes = await FetchTargetAsync(TrustedRootTargetName, cancellationToken).ConfigureAwait(false);
        string json = Encoding.UTF8.GetString(bytes);
        _logger.LogInformation("Fetched trusted root from TUF ({Length} bytes).", bytes.Length);
        TrustedRoot root = TrustedRootLoader.Parse(json);
        _trustedRoot = root;
        _trustedRootFetchedAt = now;
        return root;
    }

    /// <summary>
    /// Refreshes TUF metadata and downloads a target, verifying its length and hashes against the signed
    /// targets metadata.
    /// </summary>
    /// <param name="targetName">Target path, e.g. <see cref="TrustedRootTargetName"/>.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Verified target bytes.</returns>
    public async Task<byte[]> FetchTargetAsync(string targetName, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(targetName);
        TrustedMetadata metadata = await RefreshAsync(cancellationToken).ConfigureAwait(false);

        JsonElement targets = metadata.Targets.RootElement.GetProperty("signed").GetProperty("targets");
        if (!targets.TryGetProperty(targetName, out JsonElement target))
        {
            throw new TrustedRootException($"Step 2 (trusted root): TUF target '{targetName}' is not listed in targets metadata.");
        }

        long length = target.GetProperty("length").GetInt64();
        JsonElement hashes = target.GetProperty("hashes");
        string? sha256 = hashes.TryGetProperty("sha256", out JsonElement h256) ? h256.GetString() : null;
        string? sha512 = hashes.TryGetProperty("sha512", out JsonElement h512) ? h512.GetString() : null;
        string? prefix = sha256 ?? sha512;
        if (prefix is null)
        {
            throw new TrustedRootException($"Step 2 (trusted root): TUF target '{targetName}' has no supported hash.");
        }

        lock (_targetCache)
        {
            if (_targetCache.TryGetValue(targetName, out (string Hash, byte[] Bytes) cached) && cached.Hash == prefix)
            {
                return (byte[])cached.Bytes.Clone();
            }
        }

        bool consistent = IsConsistentSnapshot(metadata.Root);
        string fileName = consistent ? $"{prefix}.{targetName}" : targetName;
        Uri url = new Uri(TufClientOptions.EnsureTrailingSlash(_options.EffectiveTargetsUrl), fileName);
        byte[]? bytes = await DownloadAsync(url, length, cancellationToken).ConfigureAwait(false)
            ?? throw new TrustedRootException($"Step 2 (trusted root): TUF target '{targetName}' was not found at '{url}'.");

        if (bytes.LongLength != length)
        {
            throw new TrustedRootException($"Step 2 (trusted root): TUF target '{targetName}' length mismatch.");
        }

        VerifyHashes(bytes, hashes, $"target '{targetName}'");
        lock (_targetCache)
        {
            _targetCache[targetName] = (prefix, (byte[])bytes.Clone());
        }

        return bytes;
    }

    private async Task<TrustedMetadata> RefreshAsync(CancellationToken cancellationToken)
    {
        await _refreshLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            DateTimeOffset now = _options.TimeProvider.GetUtcNow();
            if (_metadata is not null && now - _metadataFetchedAt < _options.RefreshInterval)
            {
                return _metadata;
            }

            TrustedMetadata metadata = await UpdateAllAsync(now, cancellationToken).ConfigureAwait(false);
            _metadata = metadata;
            _metadataFetchedAt = now;
            return metadata;
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    private async Task<TrustedMetadata> UpdateAllAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        Uri metadataUrl = TufClientOptions.EnsureTrailingSlash(_options.MetadataUrl);
        string? cacheDir = GetCacheDirectory(metadataUrl);

        // 5.2: load the trusted root (cached root if it chains from the embedded one, else the embedded root).
        JsonDocument root = LoadInitialRoot(metadataUrl);
        VerifyRole(root, root, "root");
        // A root cached by an earlier run is trusted local metadata (TUF 5.2) if it is newer and self-consistent.
        JsonDocument? cachedRoot = TryReadCache(cacheDir, "root.json");
        if (cachedRoot is not null && GetVersion(cachedRoot) > GetVersion(root))
        {
            try
            {
                RequireType(cachedRoot, "root");
                VerifyRole(cachedRoot, cachedRoot, "root");
                root = cachedRoot;
            }
            catch (Exception ex) when (ex is TrustedRootException or KeyNotFoundException or InvalidOperationException)
            {
                _logger.LogWarning(ex, "Ignoring invalid cached TUF root.");
            }
        }

        // 5.3: update the root by walking N+1.root.json until it is not found.
        JsonDocument previousRoot = root;
        root = await WalkRootsAsync(root, metadataUrl, cacheDir, cancellationToken).ConfigureAwait(false);
        CheckNotExpired(root, "root", now);
        bool keysRotated = !KeysEqual(previousRoot, root, "timestamp") || !KeysEqual(previousRoot, root, "snapshot");

        // 5.4: timestamp.
        JsonDocument? cachedTimestamp = keysRotated ? null : TryReadVerified(cacheDir, "timestamp.json", root, "timestamp");
        byte[] timestampBytes = await DownloadAsync(new Uri(metadataUrl, "timestamp.json"), MaxTimestampLength, cancellationToken).ConfigureAwait(false)
            ?? throw new TrustedRootException("Step 2 (trusted root): TUF timestamp.json was not found.");
        JsonDocument timestamp = ParseMetadata(timestampBytes, "timestamp");
        VerifyRole(root, timestamp, "timestamp");
        RequireType(timestamp, "timestamp");
        if (cachedTimestamp is not null)
        {
            if (GetVersion(timestamp) < GetVersion(cachedTimestamp))
            {
                throw new TrustedRootException("Step 2 (trusted root): TUF timestamp version rollback detected.");
            }

            if (GetMetaVersion(timestamp, "snapshot.json") < GetMetaVersion(cachedTimestamp, "snapshot.json"))
            {
                throw new TrustedRootException("Step 2 (trusted root): TUF snapshot version rollback detected.");
            }
        }

        CheckNotExpired(timestamp, "timestamp", now);
        TryWriteCache(cacheDir, "timestamp.json", timestampBytes);

        // 5.5: snapshot.
        JsonElement snapshotMeta = GetMeta(timestamp, "snapshot.json");
        int snapshotVersion = snapshotMeta.GetProperty("version").GetInt32();
        string snapshotName = IsConsistentSnapshot(root) ? $"{snapshotVersion}.snapshot.json" : "snapshot.json";
        byte[] snapshotBytes = await DownloadAsync(new Uri(metadataUrl, snapshotName), MetaLength(snapshotMeta), cancellationToken).ConfigureAwait(false)
            ?? throw new TrustedRootException($"Step 2 (trusted root): TUF {snapshotName} was not found.");
        VerifyMetaHashesAndLength(snapshotBytes, snapshotMeta, "snapshot");
        JsonDocument snapshot = ParseMetadata(snapshotBytes, "snapshot");
        VerifyRole(root, snapshot, "snapshot");
        RequireType(snapshot, "snapshot");
        if (GetVersion(snapshot) != snapshotVersion)
        {
            throw new TrustedRootException("Step 2 (trusted root): TUF snapshot version does not match timestamp metadata.");
        }

        JsonDocument? cachedSnapshot = keysRotated ? null : TryReadVerified(cacheDir, "snapshot.json", root, "snapshot");
        if (cachedSnapshot is not null)
        {
            CheckSnapshotRollback(cachedSnapshot, snapshot);
        }

        CheckNotExpired(snapshot, "snapshot", now);
        TryWriteCache(cacheDir, "snapshot.json", snapshotBytes);

        // 5.6: top-level targets.
        JsonElement targetsMeta = GetMeta(snapshot, "targets.json");
        int targetsVersion = targetsMeta.GetProperty("version").GetInt32();
        string targetsName = IsConsistentSnapshot(root) ? $"{targetsVersion}.targets.json" : "targets.json";
        byte[] targetsBytes = await DownloadAsync(new Uri(metadataUrl, targetsName), MetaLength(targetsMeta), cancellationToken).ConfigureAwait(false)
            ?? throw new TrustedRootException($"Step 2 (trusted root): TUF {targetsName} was not found.");
        VerifyMetaHashesAndLength(targetsBytes, targetsMeta, "targets");
        JsonDocument targets = ParseMetadata(targetsBytes, "targets");
        VerifyRole(root, targets, "targets");
        RequireType(targets, "targets");
        if (GetVersion(targets) != targetsVersion)
        {
            throw new TrustedRootException("Step 2 (trusted root): TUF targets version does not match snapshot metadata.");
        }

        CheckNotExpired(targets, "targets", now);

        _logger.LogDebug(
            "TUF refresh complete: root v{Root}, timestamp v{Timestamp}, snapshot v{Snapshot}, targets v{Targets}.",
            GetVersion(root), GetVersion(timestamp), snapshotVersion, targetsVersion);
        return new TrustedMetadata(root, targets);
    }

    private async Task<JsonDocument> WalkRootsAsync(
        JsonDocument trusted,
        Uri metadataUrl,
        string? cacheDir,
        CancellationToken cancellationToken)
    {
        int start = GetVersion(trusted);
        for (int i = 0; i < MaxRootRotations; i++)
        {
            int next = GetVersion(trusted) + 1;

            byte[]? bytes = await DownloadAsync(new Uri(metadataUrl, $"{next}.root.json"), MaxRootLength, cancellationToken).ConfigureAwait(false);
            if (bytes is null)
            {
                break;
            }

            JsonDocument candidate = ParseMetadata(bytes, "root");
            RequireType(candidate, "root");
            // 5.3.4: new root must be signed by a threshold of the trusted root's root keys and by its own.
            VerifyRole(trusted, candidate, "root");
            VerifyRole(candidate, candidate, "root");
            if (GetVersion(candidate) != next)
            {
                throw new TrustedRootException($"Step 2 (trusted root): TUF root version mismatch (expected {next}, got {GetVersion(candidate)}).");
            }

            trusted = candidate;
            TryWriteCache(cacheDir, "root.json", bytes);
        }

        if (GetVersion(trusted) != start)
        {
            _logger.LogInformation("TUF root updated from v{From} to v{To}.", start, GetVersion(trusted));
        }

        return trusted;
    }

    private JsonDocument LoadInitialRoot(Uri metadataUrl)
    {
        if (_options.InitialRootJson is not null)
        {
            return ParseMetadata(Encoding.UTF8.GetBytes(_options.InitialRootJson), "root");
        }

        string? resource = null;
        if (UriEquals(metadataUrl, TufClientOptions.ProductionMetadataUrl))
        {
            resource = "Sigstore.Tuf.Embedded.production.root.json";
        }
        else if (UriEquals(metadataUrl, TufClientOptions.StagingMetadataUrl))
        {
            resource = "Sigstore.Tuf.Embedded.staging.root.json";
        }

        if (resource is null)
        {
            throw new TrustedRootException(
                $"Step 2 (trusted root): no initial TUF root is known for '{metadataUrl}'; set TufClientOptions.InitialRootJson.");
        }

        using Stream stream = typeof(TufClient).Assembly.GetManifestResourceStream(resource)
            ?? throw new InvalidOperationException($"Embedded TUF root '{resource}' is missing.");
        using MemoryStream ms = new MemoryStream();
        stream.CopyTo(ms);
        return ParseMetadata(ms.ToArray(), "root");
    }

    private static bool UriEquals(Uri a, Uri b)
        => string.Equals(
            TufClientOptions.EnsureTrailingSlash(a).AbsoluteUri,
            TufClientOptions.EnsureTrailingSlash(b).AbsoluteUri,
            StringComparison.OrdinalIgnoreCase);

    private async Task<byte[]?> DownloadAsync(Uri url, long maxLength, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await _httpClient
            .GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Forbidden)
        {
            // Static TUF hosting (GCS/S3 behind a CDN) answers 403 or 404 for absent files.
            return null;
        }

        if (!response.IsSuccessStatusCode)
        {
            throw new TrustedRootException($"Step 2 (trusted root): failed to download '{url}' (HTTP {(int)response.StatusCode}).");
        }

        if (response.Content.Headers.ContentLength is long declared && declared > maxLength)
        {
            throw new TrustedRootException($"Step 2 (trusted root): '{url}' exceeds the maximum allowed length.");
        }

        await using Stream stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using MemoryStream buffer = new MemoryStream();
        byte[] chunk = new byte[16 * 1024];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > maxLength)
            {
                throw new TrustedRootException($"Step 2 (trusted root): '{url}' exceeds the maximum allowed length.");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private static JsonDocument ParseMetadata(byte[] bytes, string role)
    {
        try
        {
            return JsonDocument.Parse(bytes);
        }
        catch (JsonException ex)
        {
            throw new TrustedRootException($"Step 2 (trusted root): TUF {role} metadata is not valid JSON.", ex);
        }
    }

    private static void RequireType(JsonDocument doc, string expected)
    {
        string? type = doc.RootElement.GetProperty("signed").GetProperty("_type").GetString();
        if (!string.Equals(type, expected, StringComparison.Ordinal))
        {
            throw new TrustedRootException($"Step 2 (trusted root): expected TUF '{expected}' metadata but got '{type}'.");
        }
    }

    private static int GetVersion(JsonDocument doc)
        => doc.RootElement.GetProperty("signed").GetProperty("version").GetInt32();

    private static JsonElement GetMeta(JsonDocument doc, string name)
    {
        JsonElement meta = doc.RootElement.GetProperty("signed").GetProperty("meta");
        if (!meta.TryGetProperty(name, out JsonElement entry))
        {
            throw new TrustedRootException($"Step 2 (trusted root): TUF metadata does not list '{name}'.");
        }

        return entry;
    }

    private static int GetMetaVersion(JsonDocument doc, string name) => GetMeta(doc, name).GetProperty("version").GetInt32();

    private static long MetaLength(JsonElement meta)
        => meta.TryGetProperty("length", out JsonElement len) ? len.GetInt64() : MaxDefaultMetadataLength;

    private static bool IsConsistentSnapshot(JsonDocument root)
        => root.RootElement.GetProperty("signed").TryGetProperty("consistent_snapshot", out JsonElement cs)
           && cs.ValueKind == JsonValueKind.True;

    private static void CheckNotExpired(JsonDocument doc, string role, DateTimeOffset now)
    {
        string? expires = doc.RootElement.GetProperty("signed").GetProperty("expires").GetString();
        if (!DateTimeOffset.TryParse(expires, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset expiry))
        {
            throw new TrustedRootException($"Step 2 (trusted root): TUF {role} metadata has an invalid expiry.");
        }

        if (expiry <= now)
        {
            throw new TrustedRootException($"Step 2 (trusted root): TUF {role} metadata expired at {expiry:O}.");
        }
    }

    private static void CheckSnapshotRollback(JsonDocument previous, JsonDocument current)
    {
        JsonElement prevMeta = previous.RootElement.GetProperty("signed").GetProperty("meta");
        JsonElement curMeta = current.RootElement.GetProperty("signed").GetProperty("meta");
        foreach (JsonProperty entry in prevMeta.EnumerateObject())
        {
            if (!curMeta.TryGetProperty(entry.Name, out JsonElement cur))
            {
                throw new TrustedRootException($"Step 2 (trusted root): TUF snapshot no longer lists '{entry.Name}'.");
            }

            if (cur.GetProperty("version").GetInt32() < entry.Value.GetProperty("version").GetInt32())
            {
                throw new TrustedRootException($"Step 2 (trusted root): TUF '{entry.Name}' version rollback detected.");
            }
        }
    }

    private static void VerifyMetaHashesAndLength(byte[] bytes, JsonElement meta, string role)
    {
        if (meta.TryGetProperty("length", out JsonElement len) && len.GetInt64() != bytes.LongLength)
        {
            throw new TrustedRootException($"Step 2 (trusted root): TUF {role} metadata length mismatch.");
        }

        if (meta.TryGetProperty("hashes", out JsonElement hashes))
        {
            VerifyHashes(bytes, hashes, $"{role} metadata");
        }
    }

    private static void VerifyHashes(byte[] bytes, JsonElement hashes, string what)
    {
        int checkedCount = 0;
        foreach (JsonProperty hash in hashes.EnumerateObject())
        {
            byte[]? actual = hash.Name switch
            {
                "sha256" => SHA256.HashData(bytes),
                "sha384" => SHA384.HashData(bytes),
                "sha512" => SHA512.HashData(bytes),
                _ => null,
            };
            if (actual is null)
            {
                continue;
            }

            checkedCount++;
            string expected = hash.Value.GetString() ?? string.Empty;
            if (!string.Equals(Convert.ToHexString(actual), expected, StringComparison.OrdinalIgnoreCase))
            {
                throw new TrustedRootException($"Step 2 (trusted root): TUF {what} {hash.Name} hash mismatch.");
            }
        }

        if (checkedCount == 0)
        {
            throw new TrustedRootException($"Step 2 (trusted root): TUF {what} has no supported hash algorithm.");
        }
    }

    private static bool KeysEqual(JsonDocument a, JsonDocument b, string role)
    {
        JsonElement ra = a.RootElement.GetProperty("signed").GetProperty("roles").GetProperty(role);
        JsonElement rb = b.RootElement.GetProperty("signed").GetProperty("roles").GetProperty(role);
        return ra.GetRawText() == rb.GetRawText();
    }

    /// <summary>
    /// Verifies that <paramref name="metadata"/> carries a threshold of valid signatures from distinct keys
    /// that <paramref name="root"/> assigns to <paramref name="role"/>.
    /// </summary>
    internal static void VerifyRole(JsonDocument root, JsonDocument metadata, string role)
    {
        JsonElement rootSigned = root.RootElement.GetProperty("signed");
        JsonElement roleElement = rootSigned.GetProperty("roles").GetProperty(role);
        int threshold = roleElement.GetProperty("threshold").GetInt32();
        if (threshold < 1)
        {
            throw new TrustedRootException($"Step 2 (trusted root): TUF '{role}' threshold must be at least 1.");
        }

        HashSet<string> authorized = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonElement keyId in roleElement.GetProperty("keyids").EnumerateArray())
        {
            authorized.Add(keyId.GetString() ?? string.Empty);
        }

        JsonElement keys = rootSigned.GetProperty("keys");
        byte[] canonical = TufCanonicalJson.EncodeSigned(metadata.RootElement.GetProperty("signed"));
        HashSet<string> valid = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonElement sig in metadata.RootElement.GetProperty("signatures").EnumerateArray())
        {
            string keyId = sig.GetProperty("keyid").GetString() ?? string.Empty;
            string sigHex = sig.TryGetProperty("sig", out JsonElement s) ? s.GetString() ?? string.Empty : string.Empty;
            if (sigHex.Length == 0 || !authorized.Contains(keyId) || valid.Contains(keyId) ||
                !keys.TryGetProperty(keyId, out JsonElement key))
            {
                continue;
            }

            if (TufKeyVerifier.Verify(key, canonical, sigHex))
            {
                valid.Add(keyId);
            }
        }

        if (valid.Count < threshold)
        {
            throw new TrustedRootException(
                $"Step 2 (trusted root): TUF '{role}' metadata signature threshold not met (got {valid.Count}, need {threshold}).");
        }
    }

    private string? GetCacheDirectory(Uri metadataUrl)
    {
        if (string.IsNullOrEmpty(_options.CacheDirectory))
        {
            return null;
        }

        return Path.Combine(_options.CacheDirectory, Uri.EscapeDataString(metadataUrl.AbsoluteUri));
    }

    private JsonDocument? TryReadCache(string? cacheDir, string name)
    {
        if (cacheDir is null)
        {
            return null;
        }

        try
        {
            string path = Path.Combine(cacheDir, name);
            return File.Exists(path) ? JsonDocument.Parse(File.ReadAllBytes(path)) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            _logger.LogDebug(ex, "Could not read cached TUF metadata {Name}.", name);
            return null;
        }
    }

    private JsonDocument? TryReadVerified(string? cacheDir, string name, JsonDocument root, string role)
    {
        JsonDocument? doc = TryReadCache(cacheDir, name);
        if (doc is null)
        {
            return null;
        }

        try
        {
            VerifyRole(root, doc, role);
            return doc;
        }
        catch (Exception ex) when (ex is TrustedRootException or KeyNotFoundException or InvalidOperationException)
        {
            _logger.LogDebug(ex, "Discarding cached TUF metadata {Name}.", name);
            return null;
        }
    }

    private void TryWriteCache(string? cacheDir, string name, byte[] bytes)
    {
        if (cacheDir is null)
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(cacheDir);
            string path = Path.Combine(cacheDir, name);
            string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllBytes(tmp, bytes);
            File.Move(tmp, path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogDebug(ex, "Could not cache TUF metadata {Name}.", name);
        }
    }

    private sealed record TrustedMetadata(JsonDocument Root, JsonDocument Targets);
}

/// <summary>
/// Fetches Sigstore trust material via TUF.
/// </summary>
public interface ITufClient
{
    /// <summary>
    /// Refreshes TUF metadata and returns the verified <see cref="TrustedRoot"/> of the configured repository
    /// (the Sigstore Public Good Instance unless configured otherwise).
    /// </summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Trusted root protobuf model.</returns>
    Task<TrustedRoot> FetchPublicGoodTrustedRootAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Refreshes TUF metadata and returns a verified target of the configured repository, such as
    /// <see cref="TufClient.SigningConfigTargetName"/>. Implementations that do not support arbitrary targets
    /// throw <see cref="NotSupportedException"/> (the default).
    /// </summary>
    /// <param name="targetName">Target path.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Verified target bytes.</returns>
    Task<byte[]> FetchTargetAsync(string targetName, CancellationToken cancellationToken)
        => throw new NotSupportedException($"{GetType().Name} does not support fetching TUF target '{targetName}'.");
}

/// <summary>
/// Verifies TUF metadata signatures for the key types used by Sigstore repositories.
/// </summary>
internal static class TufKeyVerifier
{
    public static bool Verify(JsonElement key, byte[] message, string signatureHex)
    {
        byte[] signature;
        try
        {
            signature = Convert.FromHexString(signatureHex);
        }
        catch (FormatException)
        {
            return false;
        }

        string keyType = key.GetProperty("keytype").GetString() ?? string.Empty;
        string scheme = key.GetProperty("scheme").GetString() ?? string.Empty;
        string publicKey = key.GetProperty("keyval").GetProperty("public").GetString() ?? string.Empty;

        try
        {
            if (keyType == "ed25519" && scheme == "ed25519")
            {
                Ed25519PublicKeyParameters pub = new Ed25519PublicKeyParameters(Convert.FromHexString(publicKey), 0);
                Ed25519Signer signer = new Ed25519Signer();
                signer.Init(false, pub);
                signer.BlockUpdate(message, 0, message.Length);
                return signer.VerifySignature(signature);
            }

            if (keyType is "ecdsa" or "ecdsa-sha2-nistp256" or "ecdsa-sha2-nistp384")
            {
                HashAlgorithmName hash = scheme switch
                {
                    "ecdsa-sha2-nistp256" => HashAlgorithmName.SHA256,
                    "ecdsa-sha2-nistp384" => HashAlgorithmName.SHA384,
                    _ => default,
                };
                if (hash.Name is null)
                {
                    return false;
                }

                using ECDsa ecdsa = ECDsa.Create();
                if (publicKey.Contains("-----BEGIN", StringComparison.Ordinal))
                {
                    ecdsa.ImportFromPem(publicKey);
                }
                else
                {
                    ecdsa.ImportSubjectPublicKeyInfo(Convert.FromHexString(publicKey), out _);
                }

                return ecdsa.VerifyData(message, signature, hash, DSASignatureFormat.Rfc3279DerSequence);
            }

            if (keyType == "rsa" && scheme == "rsassa-pss-sha256")
            {
                using RSA rsa = RSA.Create();
                rsa.ImportFromPem(publicKey);
                return rsa.VerifyData(message, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            }
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
        {
            return false;
        }

        return false;
    }
}
