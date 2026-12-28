using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Dev.Sigstore.Rekor.V1;
using Sigstore.Crypto;
using Sigstore.Exceptions;
using BundleProto = Dev.Sigstore.Bundle.V1.Bundle;

namespace Sigstore.Rekor;

/// <summary>
/// Cross-checks a transparency log entry's canonicalized body against the bundle it is attached to: the logged
/// kind/version, artifact digest (or DSSE payload / envelope digest), signature, and signing certificate or key
/// must all describe the bundle content. Supports <c>hashedrekord</c> 0.0.1 and 0.0.2 (including Rekor v2
/// DSSE-over-hashedrekord), <c>dsse</c> 0.0.1 and 0.0.2, and <c>intoto</c> 0.0.2.
/// </summary>
internal static class TlogBodyVerifier
{
    private const string Prefix = "Step 6 (transparency log): ";

    /// <summary>
    /// Verifies the entry body.
    /// </summary>
    /// <param name="entry">Transparency log entry.</param>
    /// <param name="model">Bundle.</param>
    /// <param name="verifierDer">DER of the signing certificate (keyless) or SubjectPublicKeyInfo (managed key).</param>
    public static void Verify(TransparencyLogEntry entry, BundleProto model, byte[] verifierDer)
    {
        if (entry.CanonicalizedBody.Length == 0)
        {
            throw new TransparencyLogException(Prefix + "canonicalized body is missing.");
        }

        JsonDocument doc;
        try
        {
            ReadOnlyMemory<byte> body = entry.CanonicalizedBody.Memory;
            if (body.Span[0] != (byte)'{')
            {
                // Tolerate a body that was base64-encoded twice by the producer.
                body = Convert.FromBase64String(Encoding.ASCII.GetString(body.Span));
            }

            doc = JsonDocument.Parse(body);
        }
        catch (FormatException ex)
        {
            throw new TransparencyLogException(Prefix + "canonicalized body is not valid JSON.", ex);
        }
        catch (JsonException ex)
        {
            throw new TransparencyLogException(Prefix + "canonicalized body is not valid JSON.", ex);
        }

        using (doc)
        {
            JsonElement root = doc.RootElement;
            string kind = GetString(root, "kind");
            string apiVersion = GetString(root, "apiVersion");
            if (entry.KindVersion is not null && !string.IsNullOrEmpty(entry.KindVersion.Kind) &&
                (!string.Equals(entry.KindVersion.Kind, kind, StringComparison.Ordinal) ||
                 !string.Equals(entry.KindVersion.Version, apiVersion, StringComparison.Ordinal)))
            {
                throw new TransparencyLogException(Prefix + $"kindVersion {entry.KindVersion.Kind}/{entry.KindVersion.Version} does not match the logged body ({kind}/{apiVersion}).");
            }

            JsonElement spec = Get(root, "spec");
            try
            {
                switch ((kind, apiVersion))
                {
                    case ("hashedrekord", "0.0.1"):
                        VerifyHashedRekordV001(spec, model, verifierDer);
                        break;
                    case ("hashedrekord", "0.0.2"):
                        VerifyHashedRekordV002(Get(spec, "hashedRekordV002"), model, verifierDer);
                        break;
                    case ("dsse", "0.0.1"):
                        VerifyDsseV001(spec, model, verifierDer);
                        break;
                    case ("dsse", "0.0.2"):
                        VerifyDsseV002(Get(spec, "dsseV002"), model, verifierDer);
                        break;
                    case ("intoto", "0.0.2"):
                        VerifyIntotoV002(spec, model);
                        break;
                    default:
                        throw new TransparencyLogException(Prefix + $"unsupported transparency log entry type {kind}/{apiVersion}.");
                }
            }
            catch (Exception ex) when (ex is FormatException or InvalidOperationException or KeyNotFoundException)
            {
                throw new TransparencyLogException(Prefix + $"malformed {kind}/{apiVersion} body.", ex);
            }
        }
    }

    private static void VerifyHashedRekordV001(JsonElement spec, BundleProto model, byte[] verifierDer)
    {
        JsonElement hash = Get(Get(spec, "data"), "hash");
        HashAlgorithmName algorithm = ParseAlgorithm(GetString(hash, "algorithm"));
        byte[] loggedDigest = Convert.FromHexString(GetString(hash, "value"));
        JsonElement signature = Get(spec, "signature");
        byte[] loggedSignature = Convert.FromBase64String(GetString(signature, "content"));
        string verifierPem = Encoding.UTF8.GetString(Convert.FromBase64String(GetString(Get(signature, "publicKey"), "content")));

        CheckHashedRekordContent(model, algorithm, loggedDigest, loggedSignature);
        CheckVerifier(PemToDer(verifierPem), verifierDer);
    }

    private static void VerifyHashedRekordV002(JsonElement spec, BundleProto model, byte[] verifierDer)
    {
        JsonElement data = Get(spec, "data");
        HashAlgorithmName algorithm = ParseAlgorithm(GetString(data, "algorithm"));
        byte[] loggedDigest = Convert.FromBase64String(GetString(data, "digest"));
        JsonElement signature = Get(spec, "signature");
        byte[] loggedSignature = Convert.FromBase64String(GetString(signature, "content"));

        CheckHashedRekordContent(model, algorithm, loggedDigest, loggedSignature);
        CheckVerifier(VerifierV002Der(Get(signature, "verifier")), verifierDer);
    }

    private static void CheckHashedRekordContent(BundleProto model, HashAlgorithmName algorithm, byte[] loggedDigest, byte[] loggedSignature)
    {
        byte[] expectedDigest;
        byte[] bundleSignature;
        switch (model.ContentCase)
        {
            case BundleProto.ContentOneofCase.MessageSignature:
                if (model.MessageSignature.MessageDigest is null)
                {
                    throw new TransparencyLogException(Prefix + "bundle message signature has no message digest.");
                }

                expectedDigest = model.MessageSignature.MessageDigest.Digest.ToByteArray();
                bundleSignature = model.MessageSignature.Signature.ToByteArray();
                break;
            case BundleProto.ContentOneofCase.DsseEnvelope:
                // Rekor v2 logs DSSE envelopes as hashedrekord over the envelope's PAE.
                Io.Intoto.Envelope envelope = model.DsseEnvelope;
                if (envelope.Signatures.Count != 1)
                {
                    throw new TransparencyLogException(Prefix + "DSSE envelope must contain exactly one signature.");
                }

                expectedDigest = Hash(algorithm, Dsse.PreAuthenticationEncoding(envelope.PayloadType, envelope.Payload.Span));
                bundleSignature = envelope.Signatures[0].Sig.ToByteArray();
                break;
            default:
                throw new TransparencyLogException(Prefix + "bundle has no content to compare with the log entry.");
        }

        if (!CryptographicOperations.FixedTimeEquals(expectedDigest, loggedDigest))
        {
            throw new TransparencyLogException(Prefix + "logged artifact digest does not match the bundle.");
        }

        if (!loggedSignature.AsSpan().SequenceEqual(bundleSignature))
        {
            throw new TransparencyLogException(Prefix + "logged signature does not match the bundle signature.");
        }
    }

    private static void VerifyDsseV001(JsonElement spec, BundleProto model, byte[] verifierDer)
    {
        Io.Intoto.Envelope envelope = RequireEnvelope(model);
        JsonElement payloadHash = Get(spec, "payloadHash");
        HashAlgorithmName algorithm = ParseAlgorithm(GetString(payloadHash, "algorithm"));
        CheckDigest(Hash(algorithm, envelope.Payload.Span), Convert.FromHexString(GetString(payloadHash, "value")), "payload");

        List<(byte[] Signature, byte[] Verifier)> logged = new List<(byte[], byte[])>();
        foreach (JsonElement sig in Get(spec, "signatures").EnumerateArray())
        {
            string verifierPem = Encoding.UTF8.GetString(Convert.FromBase64String(GetString(sig, "verifier")));
            logged.Add((Convert.FromBase64String(GetString(sig, "signature")), PemToDer(verifierPem)));
        }

        CheckEnvelopeSignatures(envelope, logged, verifierDer);
    }

    private static void VerifyDsseV002(JsonElement spec, BundleProto model, byte[] verifierDer)
    {
        Io.Intoto.Envelope envelope = RequireEnvelope(model);
        JsonElement payloadHash = Get(spec, "payloadHash");
        HashAlgorithmName algorithm = ParseAlgorithm(GetString(payloadHash, "algorithm"));
        CheckDigest(Hash(algorithm, envelope.Payload.Span), Convert.FromBase64String(GetString(payloadHash, "digest")), "payload");

        List<(byte[] Signature, byte[] Verifier)> logged = new List<(byte[], byte[])>();
        foreach (JsonElement sig in Get(spec, "signatures").EnumerateArray())
        {
            logged.Add((Convert.FromBase64String(GetString(sig, "content")), VerifierV002Der(Get(sig, "verifier"))));
        }

        CheckEnvelopeSignatures(envelope, logged, verifierDer);
    }

    private static void VerifyIntotoV002(JsonElement spec, BundleProto model)
    {
        Io.Intoto.Envelope envelope = RequireEnvelope(model);
        JsonElement content = Get(spec, "content");
        if (content.TryGetProperty("payloadHash", out JsonElement payloadHash))
        {
            HashAlgorithmName algorithm = ParseAlgorithm(GetString(payloadHash, "algorithm"));
            CheckDigest(Hash(algorithm, envelope.Payload.Span), Convert.FromHexString(GetString(payloadHash, "value")), "payload");
        }

        JsonElement loggedEnvelope = Get(content, "envelope");
        if (loggedEnvelope.TryGetProperty("payloadType", out JsonElement payloadType) &&
            !string.Equals(payloadType.GetString(), envelope.PayloadType, StringComparison.Ordinal))
        {
            throw new TransparencyLogException(Prefix + "logged DSSE payload type does not match the bundle.");
        }

        HashSet<string> loggedSignatures = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonElement sig in Get(loggedEnvelope, "signatures").EnumerateArray())
        {
            // intoto v0.0.2 stores base64(base64(signature)).
            string once = Encoding.ASCII.GetString(Convert.FromBase64String(GetString(sig, "sig")));
            loggedSignatures.Add(Convert.ToBase64String(Convert.FromBase64String(once)));
        }

        HashSet<string> bundleSignatures = new HashSet<string>(StringComparer.Ordinal);
        foreach (Io.Intoto.Signature sig in envelope.Signatures)
        {
            bundleSignatures.Add(Convert.ToBase64String(sig.Sig.ToByteArray()));
        }

        if (!loggedSignatures.SetEquals(bundleSignatures))
        {
            throw new TransparencyLogException(Prefix + "logged signatures do not match the bundle's DSSE envelope.");
        }
    }

    private static void CheckEnvelopeSignatures(Io.Intoto.Envelope envelope, List<(byte[] Signature, byte[] Verifier)> logged, byte[] verifierDer)
    {
        if (envelope.Signatures.Count != logged.Count)
        {
            throw new TransparencyLogException(Prefix + "logged signatures do not match the bundle's DSSE envelope.");
        }

        foreach (Io.Intoto.Signature sig in envelope.Signatures)
        {
            byte[] bundleSig = sig.Sig.ToByteArray();
            int match = logged.FindIndex(l => l.Signature.AsSpan().SequenceEqual(bundleSig));
            if (match < 0)
            {
                throw new TransparencyLogException(Prefix + "logged signatures do not match the bundle's DSSE envelope.");
            }

            CheckVerifier(logged[match].Verifier, verifierDer);
        }
    }

    private static Io.Intoto.Envelope RequireEnvelope(BundleProto model)
    {
        if (model.ContentCase != BundleProto.ContentOneofCase.DsseEnvelope)
        {
            throw new TransparencyLogException(Prefix + "log entry records a DSSE envelope but the bundle has none.");
        }

        return model.DsseEnvelope;
    }

    private static void CheckDigest(byte[] expected, byte[] logged, string what)
    {
        if (!CryptographicOperations.FixedTimeEquals(expected, logged))
        {
            throw new TransparencyLogException(Prefix + $"logged {what} digest does not match the bundle.");
        }
    }

    private static void CheckVerifier(byte[] loggedDer, byte[] verifierDer)
    {
        if (!loggedDer.AsSpan().SequenceEqual(verifierDer))
        {
            throw new TransparencyLogException(Prefix + "logged signing certificate or key does not match the bundle.");
        }
    }

    private static byte[] VerifierV002Der(JsonElement verifier)
    {
        if (verifier.TryGetProperty("x509Certificate", out JsonElement cert))
        {
            return Convert.FromBase64String(GetString(cert, "rawBytes"));
        }

        if (verifier.TryGetProperty("publicKey", out JsonElement key))
        {
            return Convert.FromBase64String(GetString(key, "rawBytes"));
        }

        throw new TransparencyLogException(Prefix + "logged verifier has neither a certificate nor a public key.");
    }

    private static byte[] PemToDer(string pem)
    {
        PemFields fields = PemEncoding.Find(pem);
        return Convert.FromBase64String(pem[fields.Base64Data]);
    }

    internal static HashAlgorithmName ParseAlgorithm(string name)
    {
        return name.ToUpperInvariant() switch
        {
            "SHA256" or "SHA2_256" => HashAlgorithmName.SHA256,
            "SHA384" or "SHA2_384" => HashAlgorithmName.SHA384,
            "SHA512" or "SHA2_512" => HashAlgorithmName.SHA512,
            _ => throw new TransparencyLogException(Prefix + $"unsupported digest algorithm '{name}'."),
        };
    }

    internal static byte[] Hash(HashAlgorithmName algorithm, ReadOnlySpan<byte> data)
    {
        if (algorithm == HashAlgorithmName.SHA256)
        {
            return SHA256.HashData(data);
        }

        if (algorithm == HashAlgorithmName.SHA384)
        {
            return SHA384.HashData(data);
        }

        return SHA512.HashData(data);
    }

    private static JsonElement Get(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(name, out JsonElement value))
        {
            throw new TransparencyLogException(Prefix + $"log entry body is missing '{name}'.");
        }

        return value;
    }

    private static string GetString(JsonElement element, string name)
    {
        JsonElement value = Get(element, name);
        return value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? string.Empty
            : throw new TransparencyLogException(Prefix + $"log entry body field '{name}' is not a string.");
    }
}
