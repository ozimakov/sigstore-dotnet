using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Dev.Sigstore.Common.V1;
using Dev.Sigstore.Rekor.V1;
using Google.Protobuf;
using Sigstore.Exceptions;
using Sigstore.Rekor;
using BundleProto = Dev.Sigstore.Bundle.V1.Bundle;

namespace Sigstore.Tests.Rekor;

public sealed class TlogBodyVerifierTests : IDisposable
{
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly byte[] _artifact = Encoding.UTF8.GetBytes("artifact");

    public void Dispose() => _key.Dispose();

    private byte[] Spki => _key.ExportSubjectPublicKeyInfo();

    private BundleProto MessageBundle(out byte[] digest, out byte[] signature)
    {
        digest = SHA256.HashData(_artifact);
        signature = _key.SignData(_artifact, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return new BundleProto
        {
            MessageSignature = new MessageSignature
            {
                MessageDigest = new HashOutput { Algorithm = Dev.Sigstore.Common.V1.HashAlgorithm.Sha2256, Digest = ByteString.CopyFrom(digest) },
                Signature = ByteString.CopyFrom(signature),
            },
        };
    }

    private JsonObject HashedRekordV001(byte[] digest, byte[] signature, byte[] spki) => new JsonObject
    {
        ["apiVersion"] = "0.0.1",
        ["kind"] = "hashedrekord",
        ["spec"] = new JsonObject
        {
            ["data"] = new JsonObject
            {
                ["hash"] = new JsonObject { ["algorithm"] = "sha256", ["value"] = Convert.ToHexString(digest).ToLowerInvariant() },
            },
            ["signature"] = new JsonObject
            {
                ["content"] = Convert.ToBase64String(signature),
                ["publicKey"] = new JsonObject
                {
                    ["content"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(PemEncoding.WriteString("PUBLIC KEY", spki))),
                },
            },
        },
    };

    private static TransparencyLogEntry Entry(JsonNode body, string kind = "hashedrekord", string version = "0.0.1") => new TransparencyLogEntry
    {
        KindVersion = new KindVersion { Kind = kind, Version = version },
        CanonicalizedBody = ByteString.CopyFromUtf8(body.ToJsonString()),
    };

    [Fact]
    public void HashedRekordV001_Matching_Passes()
    {
        BundleProto bundle = MessageBundle(out byte[] digest, out byte[] sig);
        TlogBodyVerifier.Verify(Entry(HashedRekordV001(digest, sig, Spki)), bundle, Spki);
    }

    [Fact]
    public void HashedRekordV001_WrongDigest_Throws()
    {
        BundleProto bundle = MessageBundle(out byte[] digest, out byte[] sig);
        byte[] other = (byte[])digest.Clone();
        other[0] ^= 1;
        var ex = Assert.Throws<TransparencyLogException>(() => TlogBodyVerifier.Verify(Entry(HashedRekordV001(other, sig, Spki)), bundle, Spki));
        Assert.Contains("digest", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void HashedRekordV001_WrongSignature_Throws()
    {
        BundleProto bundle = MessageBundle(out byte[] digest, out _);
        byte[] otherSig = _key.SignData(Encoding.UTF8.GetBytes("other"), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var ex = Assert.Throws<TransparencyLogException>(() => TlogBodyVerifier.Verify(Entry(HashedRekordV001(digest, otherSig, Spki)), bundle, Spki));
        Assert.Contains("signature", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void HashedRekordV001_WrongKey_Throws()
    {
        BundleProto bundle = MessageBundle(out byte[] digest, out byte[] sig);
        using ECDsa other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.Throws<TransparencyLogException>(() =>
            TlogBodyVerifier.Verify(Entry(HashedRekordV001(digest, sig, other.ExportSubjectPublicKeyInfo())), bundle, Spki));
    }

    [Fact]
    public void KindVersionMismatch_Throws()
    {
        BundleProto bundle = MessageBundle(out byte[] digest, out byte[] sig);
        var ex = Assert.Throws<TransparencyLogException>(() =>
            TlogBodyVerifier.Verify(Entry(HashedRekordV001(digest, sig, Spki), "dsse", "0.0.1"), bundle, Spki));
        Assert.Contains("kindVersion", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void UnsupportedKind_Throws()
    {
        BundleProto bundle = MessageBundle(out _, out _);
        JsonObject body = new JsonObject { ["apiVersion"] = "0.0.1", ["kind"] = "rekord", ["spec"] = new JsonObject() };
        var ex = Assert.Throws<TransparencyLogException>(() => TlogBodyVerifier.Verify(Entry(body, "rekord"), bundle, Spki));
        Assert.Contains("unsupported", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void MalformedBody_Throws()
    {
        BundleProto bundle = MessageBundle(out _, out _);
        JsonObject body = new JsonObject { ["apiVersion"] = "0.0.1", ["kind"] = "hashedrekord", ["spec"] = new JsonObject() };
        Assert.Throws<TransparencyLogException>(() => TlogBodyVerifier.Verify(Entry(body), bundle, Spki));
    }

    [Fact]
    public void EmptyBody_Throws()
    {
        BundleProto bundle = MessageBundle(out _, out _);
        Assert.Throws<TransparencyLogException>(() => TlogBodyVerifier.Verify(new TransparencyLogEntry(), bundle, Spki));
    }

    [Fact]
    public void HashedRekordV002_Dsse_UsesPaeDigest()
    {
        byte[] payload = Encoding.UTF8.GetBytes("{}");
        const string payloadType = "application/vnd.in-toto+json";
        byte[] pae = Sigstore.Crypto.Dsse.PreAuthenticationEncoding(payloadType, payload);
        byte[] sig = _key.SignData(pae, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        BundleProto bundle = new BundleProto
        {
            DsseEnvelope = new Io.Intoto.Envelope
            {
                Payload = ByteString.CopyFrom(payload),
                PayloadType = payloadType,
                Signatures = { new Io.Intoto.Signature { Sig = ByteString.CopyFrom(sig) } },
            },
        };

        JsonObject Body(byte[] digest) => new JsonObject
        {
            ["apiVersion"] = "0.0.2",
            ["kind"] = "hashedrekord",
            ["spec"] = new JsonObject
            {
                ["hashedRekordV002"] = new JsonObject
                {
                    ["data"] = new JsonObject { ["algorithm"] = "SHA2_256", ["digest"] = Convert.ToBase64String(digest) },
                    ["signature"] = new JsonObject
                    {
                        ["content"] = Convert.ToBase64String(sig),
                        ["verifier"] = new JsonObject
                        {
                            ["publicKey"] = new JsonObject { ["rawBytes"] = Convert.ToBase64String(Spki) },
                            ["keyDetails"] = "PKIX_ECDSA_P256_SHA_256",
                        },
                    },
                },
            },
        };

        TlogBodyVerifier.Verify(Entry(Body(SHA256.HashData(pae)), version: "0.0.2"), bundle, Spki);
        Assert.Throws<TransparencyLogException>(() =>
            TlogBodyVerifier.Verify(Entry(Body(SHA256.HashData(payload)), version: "0.0.2"), bundle, Spki));
    }
}
