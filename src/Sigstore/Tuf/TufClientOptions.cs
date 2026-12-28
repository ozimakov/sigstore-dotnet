namespace Sigstore.Tuf;

/// <summary>
/// Configuration for <see cref="TufClient"/>: which TUF repository to update from, which root of trust to start
/// from, and where (if anywhere) to cache verified metadata.
/// </summary>
public sealed class TufClientOptions
{
    /// <summary>
    /// Metadata URL of the Sigstore Public Good Instance TUF repository.
    /// </summary>
    public static readonly Uri ProductionMetadataUrl = new Uri("https://tuf-repo-cdn.sigstore.dev/");

    /// <summary>
    /// Metadata URL of the Sigstore staging TUF repository.
    /// </summary>
    public static readonly Uri StagingMetadataUrl = new Uri("https://tuf-repo-cdn.sigstage.dev/");

    /// <summary>
    /// Base URL of the TUF metadata (<c>N.root.json</c>, <c>timestamp.json</c>, ...). Defaults to the Public Good
    /// Instance repository.
    /// </summary>
    public Uri MetadataUrl { get; set; } = ProductionMetadataUrl;

    /// <summary>
    /// Base URL of TUF targets. Defaults to <c>{MetadataUrl}targets/</c>.
    /// </summary>
    public Uri? TargetsUrl { get; set; }

    /// <summary>
    /// Initial trusted <c>root.json</c> used to bootstrap trust. When <c>null</c>, the root embedded in the
    /// library is used for the production and staging repositories; any other repository requires this value.
    /// </summary>
    public string? InitialRootJson { get; set; }

    /// <summary>
    /// Directory where verified TUF metadata is cached between runs (enables rollback protection and avoids
    /// re-walking root rotations). Defaults to a per-user directory under
    /// <see cref="Environment.SpecialFolder.LocalApplicationData"/>. Set to <c>null</c> to disable the disk cache.
    /// </summary>
    public string? CacheDirectory { get; set; } = DefaultCacheDirectory();

    /// <summary>
    /// How long a successfully refreshed trusted root is reused in-process before TUF metadata is refreshed
    /// again. Defaults to 10 minutes; <see cref="TimeSpan.Zero"/> refreshes on every call.
    /// </summary>
    public TimeSpan RefreshInterval { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Time source used for metadata expiry checks. Defaults to <see cref="TimeProvider.System"/>.
    /// </summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    /// <summary>
    /// Options for the Sigstore Public Good Instance (production).
    /// </summary>
    public static TufClientOptions Production => new TufClientOptions();

    /// <summary>
    /// Options for the Sigstore staging instance.
    /// </summary>
    public static TufClientOptions Staging => new TufClientOptions { MetadataUrl = StagingMetadataUrl };

    internal Uri EffectiveTargetsUrl => TargetsUrl ?? new Uri(EnsureTrailingSlash(MetadataUrl), "targets/");

    internal static Uri EnsureTrailingSlash(Uri uri)
    {
        string s = uri.ToString();
        return s.EndsWith('/') ? uri : new Uri(s + "/");
    }

    private static string? DefaultCacheDirectory()
    {
        try
        {
            string baseDir = Environment.GetFolderPath(
                Environment.SpecialFolder.LocalApplicationData,
                Environment.SpecialFolderOption.DoNotVerify);
            if (string.IsNullOrEmpty(baseDir))
            {
                return null;
            }

            return Path.Combine(baseDir, "sigstore-dotnet", "tuf");
        }
        catch (PlatformNotSupportedException)
        {
            return null;
        }
    }
}
