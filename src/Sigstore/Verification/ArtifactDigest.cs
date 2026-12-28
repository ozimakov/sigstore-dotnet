using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace Sigstore.Verification;

/// <summary>
/// A pre-computed artifact digest, for verifying a bundle without the artifact bytes (for example
/// <c>sha256:&lt;hex&gt;</c> from a container registry or an in-toto subject).
/// </summary>
public sealed class ArtifactDigest
{
    private readonly byte[] _value;

    /// <summary>
    /// Creates a digest.
    /// </summary>
    /// <param name="algorithm">SHA-256, SHA-384, or SHA-512.</param>
    /// <param name="value">Raw digest bytes; the length must match <paramref name="algorithm"/>.</param>
    public ArtifactDigest(HashAlgorithmName algorithm, ReadOnlySpan<byte> value)
    {
        int expected = ExpectedLength(algorithm);
        if (expected == 0)
        {
            throw new ArgumentException($"Unsupported digest algorithm '{algorithm.Name}'.", nameof(algorithm));
        }

        if (value.Length != expected)
        {
            throw new ArgumentException($"A {algorithm.Name} digest must be {expected} bytes.", nameof(value));
        }

        Algorithm = algorithm;
        _value = value.ToArray();
    }

    /// <summary>Digest algorithm.</summary>
    public HashAlgorithmName Algorithm { get; }

    /// <summary>Raw digest bytes.</summary>
    public ReadOnlyMemory<byte> Value => _value;

    /// <summary>
    /// Computes the digest of <paramref name="artifact"/>.
    /// </summary>
    /// <param name="algorithm">SHA-256, SHA-384, or SHA-512.</param>
    /// <param name="artifact">Artifact bytes.</param>
    /// <returns>The digest.</returns>
    public static ArtifactDigest Compute(HashAlgorithmName algorithm, ReadOnlySpan<byte> artifact)
        => new ArtifactDigest(algorithm, Rekor.TlogBodyVerifier.Hash(algorithm, artifact));

    /// <summary>
    /// Parses <c>sha256:&lt;hex&gt;</c>, <c>sha384:&lt;hex&gt;</c>, or <c>sha512:&lt;hex&gt;</c>.
    /// </summary>
    /// <param name="text">Digest string.</param>
    /// <returns>The digest.</returns>
    /// <exception cref="FormatException">The text is not a supported digest.</exception>
    public static ArtifactDigest Parse(string text)
        => TryParse(text, out ArtifactDigest? digest)
            ? digest
            : throw new FormatException("Expected 'sha256:<hex>', 'sha384:<hex>', or 'sha512:<hex>'.");

    /// <summary>
    /// Tries to parse <c>sha256:&lt;hex&gt;</c>, <c>sha384:&lt;hex&gt;</c>, or <c>sha512:&lt;hex&gt;</c>.
    /// </summary>
    /// <param name="text">Digest string.</param>
    /// <param name="digest">The parsed digest.</param>
    /// <returns><c>true</c> when <paramref name="text"/> is a well-formed digest.</returns>
    public static bool TryParse(string? text, [NotNullWhen(true)] out ArtifactDigest? digest)
    {
        digest = null;
        if (text is null)
        {
            return false;
        }

        int colon = text.IndexOf(':', StringComparison.Ordinal);
        if (colon <= 0)
        {
            return false;
        }

        HashAlgorithmName algorithm = text.Substring(0, colon).ToLowerInvariant() switch
        {
            "sha256" => HashAlgorithmName.SHA256,
            "sha384" => HashAlgorithmName.SHA384,
            "sha512" => HashAlgorithmName.SHA512,
            _ => default,
        };
        if (algorithm.Name is null)
        {
            return false;
        }

        string hex = text.Substring(colon + 1);
        if (hex.Length != ExpectedLength(algorithm) * 2)
        {
            return false;
        }

        try
        {
            digest = new ArtifactDigest(algorithm, Convert.FromHexString(hex));
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <inheritdoc />
    public override string ToString()
        => $"{Algorithm.Name!.ToLowerInvariant()}:{Convert.ToHexString(_value).ToLowerInvariant()}";

    private static int ExpectedLength(HashAlgorithmName algorithm)
    {
        if (algorithm == HashAlgorithmName.SHA256)
        {
            return 32;
        }

        if (algorithm == HashAlgorithmName.SHA384)
        {
            return 48;
        }

        return algorithm == HashAlgorithmName.SHA512 ? 64 : 0;
    }
}
