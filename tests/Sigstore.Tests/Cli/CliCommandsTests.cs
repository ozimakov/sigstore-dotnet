using Sigstore.Conformance;
using Sigstore.Verification;

namespace Sigstore.Tests.Cli;

public sealed class CliCommandsTests
{
    private static CliArgs Parse(params string[] args)
    {
        string[] values =
        [
            "--bundle", "--certificate-identity", "--certificate-identity-regexp", "--certificate-oidc-issuer",
            "--github-repository", "--github-ref", "--github-workflow",
            "--certificate-github-workflow-sha", "--certificate-github-workflow-trigger",
            "--certificate-github-workflow-ref", "--certificate-github-workflow-repository", "--require-extension",
        ];
        Assert.True(CliArgs.TryParse(args, values, ["--json"], out CliArgs? parsed, out string? error), error);
        return parsed;
    }

    [Fact]
    public void Parse_ValuesFlagsPositionalsAndInlineValues()
    {
        CliArgs args = Parse("file.txt", "--bundle=b.json", "--json", "--require-extension", "a=1", "--require-extension", "b=2");

        Assert.Equal(["file.txt"], args.Positionals);
        Assert.Equal("b.json", args.Get("--bundle"));
        Assert.True(args.Has("--json"));
        Assert.Equal(["a=1", "b=2"], args.GetAll("--require-extension"));
    }

    [Theory]
    [InlineData("--unknown")]
    [InlineData("--bundle")]
    [InlineData("--json=yes")]
    public void Parse_RejectsUnknownOptionsMissingValuesAndValuedFlags(string arg)
    {
        Assert.False(CliArgs.TryParse([arg], ["--bundle"], ["--json"], out _, out string? error));
        Assert.NotNull(error);
    }

    [Fact]
    public void Policy_GitHubRepositoryWithClaims()
    {
        CliArgs args = Parse(
            "--github-repository", "octo/repo",
            "--github-ref", "refs/tags/v1",
            "--certificate-github-workflow-sha", "abc123",
            "--certificate-github-workflow-trigger", "push",
            "--certificate-github-workflow-repository", "octo/repo",
            "--require-extension", FulcioOids.RunnerEnvironment + "=github-hosted");

        Assert.True(CliCommands.TryBuildPolicy(args, out VerificationPolicy? policy, out string error), error);
        Assert.Equal("https://token.actions.githubusercontent.com", policy!.ExpectedOidcIssuer);
        var regex = Assert.IsType<CertificateIdentityMatcher.RegexMatch>(policy.CertificateIdentityMatcher);
        Assert.Matches(regex.Pattern, "https://github.com/octo/repo/.github/workflows/release.yml@refs/tags/v1");
        Assert.DoesNotMatch(regex.Pattern, "https://github.com/octo/repo/.github/workflows/release.yml@refs/heads/main");
        Assert.Equal("abc123", policy.RequiredExtensions[FulcioOids.SourceRepositoryDigest]);
        Assert.Equal("push", policy.RequiredExtensions[FulcioOids.BuildTrigger]);
        Assert.Equal("https://github.com/octo/repo", policy.RequiredExtensions[FulcioOids.SourceRepositoryUri]);
        Assert.Equal("github-hosted", policy.RequiredExtensions[FulcioOids.RunnerEnvironment]);
    }

    [Fact]
    public void Policy_GitHubRepositoryWithoutRef_MatchesAnyRefOnlyInThatRepository()
    {
        Assert.True(CliCommands.TryBuildPolicy(Parse("--github-repository", "octo/repo"), out VerificationPolicy? policy, out string error), error);

        var regex = Assert.IsType<CertificateIdentityMatcher.RegexMatch>(policy!.CertificateIdentityMatcher);
        Assert.Matches(regex.Pattern, "https://github.com/octo/repo/.github/workflows/ci.yml@refs/heads/main");
        Assert.DoesNotMatch(regex.Pattern, "https://github.com/octo/repo-fork/.github/workflows/ci.yml@refs/heads/main");
    }

    [Fact]
    public void Policy_ExactIdentity()
    {
        Assert.True(CliCommands.TryBuildPolicy(
            Parse("--certificate-identity", "me@example.com", "--certificate-oidc-issuer", "https://accounts.google.com"),
            out VerificationPolicy? policy,
            out string error), error);

        Assert.Equal(CertificateIdentityMatcher.Exact("me@example.com"), policy!.CertificateIdentityMatcher);
    }

    [Theory]
    [InlineData("")]
    [InlineData("--certificate-identity me@example.com")]
    [InlineData("--certificate-identity a --github-repository o/r")]
    [InlineData("--github-repository o/r --certificate-oidc-issuer https://other")]
    [InlineData("--github-repository o/r --require-extension novalue")]
    [InlineData("--github-repository o/r --require-extension 1.2.3=x")]
    public void Policy_InvalidCombinations_AreUsageErrors(string args)
    {
        Assert.False(CliCommands.TryBuildPolicy(Parse(args.Split(' ', StringSplitOptions.RemoveEmptyEntries)), out _, out string error));
        Assert.NotEmpty(error);
    }

    [Theory]
    [InlineData(0, "--help")]
    [InlineData(0, "--version")]
    [InlineData(2, "verify")]
    [InlineData(2, "verify", "file", "--bogus")]
    [InlineData(2, "sign")]
    [InlineData(2, "nope")]
    public async Task Run_ExitCodes(int expected, params string[] args)
    {
        Assert.Equal(expected, await ConformanceRunner.RunAsync(args));
    }
}
