using Sigstore.Verification;

namespace Sigstore.Tests.Verification;

public sealed class VerificationPolicyTests
{
    [Fact]
    public void ForExact_SetsIssuerAndIdentity()
    {
        VerificationPolicy policy = VerificationPolicy.ForExact(
            "https://issuer.example.com", "user@example.com");

        Assert.Equal("https://issuer.example.com", policy.ExpectedOidcIssuer);
        Assert.IsType<CertificateIdentityMatcher.ExactMatch>(policy.CertificateIdentityMatcher);
        var exact = (CertificateIdentityMatcher.ExactMatch)policy.CertificateIdentityMatcher;
        Assert.Equal("user@example.com", exact.Expected);
    }

    [Fact]
    public void ForRegexSubject_SetsIssuerAndPattern()
    {
        VerificationPolicy policy = VerificationPolicy.ForRegexSubject(
            "https://issuer.example.com", "user@.*\\.com");

        Assert.Equal("https://issuer.example.com", policy.ExpectedOidcIssuer);
        Assert.IsType<CertificateIdentityMatcher.RegexMatch>(policy.CertificateIdentityMatcher);
    }

    [Theory]
    [InlineData("https://github.com/my-org/my-repo/.github/workflows/release.yml@refs/heads/main", null, true)]
    [InlineData("https://github.com/my-org/my-repo/.github/workflows/release.yml@refs/heads/main", "release.yml", true)]
    [InlineData("https://github.com/my-org/my-repo/.github/workflows/release.yml@refs/heads/main", ".github/workflows/release.yml", true)]
    [InlineData("https://github.com/my-org/my-repo/.github/workflows/ci.yml@refs/heads/main", "release.yml", false)]
    [InlineData("https://github.com/my-org/my-repo/.github/workflows/release.yml@refs/heads/dev", null, false)]
    [InlineData("https://github.com/my-org/my-repo-fork/.github/workflows/release.yml@refs/heads/main", null, false)]
    [InlineData("https://github.com/other/x/.github/workflows/w.yml@refs/heads/main?https://github.com/my-org/my-repo/.github/workflows/release.yml@refs/heads/main", null, false)]
    public void ForGitHubActions_MatchesWorkflowSanUri(string san, string? workflow, bool expected)
    {
        VerificationPolicy policy = VerificationPolicy.ForGitHubActions("my-org/my-repo", "refs/heads/main", workflow);

        Assert.Equal("https://token.actions.githubusercontent.com", policy.ExpectedOidcIssuer);
        var matcher = Assert.IsType<CertificateIdentityMatcher.RegexMatch>(policy.CertificateIdentityMatcher);
        Assert.Equal(expected, matcher.Pattern.IsMatch(san));
    }
}
