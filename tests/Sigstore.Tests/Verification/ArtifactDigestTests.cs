using System.Security.Cryptography;
using System.Text;
using Sigstore.Verification;

namespace Sigstore.Tests.Verification;

public sealed class ArtifactDigestTests
{
    [Theory]
    [InlineData("sha256", 32)]
    [InlineData("sha384", 48)]
    [InlineData("sha512", 64)]
    public void TryParse_ValidDigest_RoundTrips(string algorithm, int length)
    {
        string hex = new string('a', length * 2);
        Assert.True(ArtifactDigest.TryParse($"{algorithm}:{hex}", out ArtifactDigest? digest));
        Assert.Equal(length, digest!.Value.Length);
        Assert.Equal($"{algorithm}:{hex}", digest.ToString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("sha256")]
    [InlineData("md5:d41d8cd98f00b204e9800998ecf8427e")]
    [InlineData("sha256:zz")]
    [InlineData("sha256:abcd")]
    [InlineData("/tmp/file.txt")]
    public void TryParse_Invalid_ReturnsFalse(string? text)
    {
        Assert.False(ArtifactDigest.TryParse(text, out _));
    }

    [Fact]
    public void Parse_Invalid_Throws()
    {
        Assert.ThrowsAny<FormatException>(() => ArtifactDigest.Parse("sha256:abcd"));
    }

    [Fact]
    public void Compute_MatchesHash()
    {
        byte[] data = Encoding.UTF8.GetBytes("hello");
        ArtifactDigest digest = ArtifactDigest.Compute(HashAlgorithmName.SHA384, data);
        Assert.Equal(HashAlgorithmName.SHA384, digest.Algorithm);
        Assert.Equal(SHA384.HashData(data), digest.Value.ToArray());
    }

    [Fact]
    public void Constructor_WrongLength_Throws()
    {
        Assert.ThrowsAny<ArgumentException>(() => new ArtifactDigest(HashAlgorithmName.SHA256, new byte[20]));
    }
}
