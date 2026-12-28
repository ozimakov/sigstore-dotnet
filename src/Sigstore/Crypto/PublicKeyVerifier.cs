using System.Formats.Asn1;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace Sigstore.Crypto;

/// <summary>
/// Signature verification for a public key given as SubjectPublicKeyInfo: ECDSA (P-256/P-384/P-521),
/// RSA (PKCS#1 v1.5 and PSS), and Ed25519.
/// </summary>
internal sealed class PublicKeyVerifier : IDisposable
{
    private const string EcOid = "1.2.840.10045.2.1";
    private const string RsaOid = "1.2.840.113549.1.1.1";
    private const string Ed25519Oid = "1.3.101.112";

    private readonly ECDsa? _ecdsa;
    private readonly RSA? _rsa;
    private readonly Ed25519PublicKeyParameters? _ed25519;

    private PublicKeyVerifier(byte[] spki, ECDsa? ecdsa, RSA? rsa, Ed25519PublicKeyParameters? ed25519)
    {
        SubjectPublicKeyInfo = spki;
        _ecdsa = ecdsa;
        _rsa = rsa;
        _ed25519 = ed25519;
    }

    /// <summary>DER SubjectPublicKeyInfo.</summary>
    public byte[] SubjectPublicKeyInfo { get; }

    /// <summary><c>true</c> for Ed25519 keys, which cannot verify pre-hashed messages.</summary>
    public bool IsEd25519 => _ed25519 is not null;

    /// <summary>
    /// Hash algorithm conventionally paired with this key (P-384 → SHA-384, P-521 → SHA-512, otherwise SHA-256).
    /// </summary>
    public HashAlgorithmName DefaultHashAlgorithm => _ecdsa?.KeySize switch
    {
        384 => HashAlgorithmName.SHA384,
        521 => HashAlgorithmName.SHA512,
        _ => HashAlgorithmName.SHA256,
    };

    public static PublicKeyVerifier FromSubjectPublicKeyInfo(byte[] spki)
    {
        string oid = ReadAlgorithmOid(spki);
        switch (oid)
        {
            case EcOid:
                ECDsa ecdsa = ECDsa.Create();
                ecdsa.ImportSubjectPublicKeyInfo(spki, out _);
                return new PublicKeyVerifier(spki, ecdsa, null, null);
            case RsaOid:
                RSA rsa = RSA.Create();
                rsa.ImportSubjectPublicKeyInfo(spki, out _);
                return new PublicKeyVerifier(spki, null, rsa, null);
            case Ed25519Oid:
                return new PublicKeyVerifier(spki, null, null, (Ed25519PublicKeyParameters)PublicKeyFactory.CreateKey(spki));
            default:
                throw new CryptographicException($"Unsupported public key algorithm '{oid}'.");
        }
    }

    /// <summary>
    /// Parses a PEM public key (<c>PUBLIC KEY</c>) or certificate.
    /// </summary>
    public static PublicKeyVerifier FromPem(string pem)
    {
        PemFields fields = PemEncoding.Find(pem);
        string label = pem[fields.Label];
        byte[] der = Convert.FromBase64String(pem[fields.Base64Data]);
        if (label == "CERTIFICATE")
        {
#if NET9_0_OR_GREATER
            using var cert = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(der);
#else
            using var cert = new System.Security.Cryptography.X509Certificates.X509Certificate2(der);
#endif
            return FromSubjectPublicKeyInfo(cert.PublicKey.ExportSubjectPublicKeyInfo());
        }

        if (label is "EC PUBLIC KEY")
        {
            label = "PUBLIC KEY";
        }

        if (label == "RSA PUBLIC KEY")
        {
            using RSA rsa = RSA.Create();
            rsa.ImportRSAPublicKey(der, out _);
            return FromSubjectPublicKeyInfo(rsa.ExportSubjectPublicKeyInfo());
        }

        if (label != "PUBLIC KEY")
        {
            throw new CryptographicException($"Unsupported PEM type '{label}'.");
        }

        return FromSubjectPublicKeyInfo(der);
    }

    /// <summary>Verifies a signature over <paramref name="data"/>.</summary>
    public bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, HashAlgorithmName hash)
    {
        if (_ecdsa is not null)
        {
            return _ecdsa.VerifyData(data, signature, hash, DSASignatureFormat.Rfc3279DerSequence)
                || _ecdsa.VerifyData(data, signature, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        if (_rsa is not null)
        {
            return _rsa.VerifyData(data, signature, hash, RSASignaturePadding.Pkcs1)
                || _rsa.VerifyData(data, signature, hash, RSASignaturePadding.Pss);
        }

        Ed25519Signer signer = new Ed25519Signer();
        signer.Init(false, _ed25519);
        byte[] message = data.ToArray();
        signer.BlockUpdate(message, 0, message.Length);
        return signer.VerifySignature(signature.ToArray());
    }

    /// <summary>
    /// Verifies a signature over a pre-computed digest. Not supported for Ed25519 (returns <c>false</c>).
    /// </summary>
    public bool VerifyDigest(ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature, HashAlgorithmName hash)
    {
        if (_ecdsa is not null)
        {
            return _ecdsa.VerifyHash(digest, signature, DSASignatureFormat.Rfc3279DerSequence)
                || _ecdsa.VerifyHash(digest, signature, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        if (_rsa is not null)
        {
            return _rsa.VerifyHash(digest, signature, hash, RSASignaturePadding.Pkcs1)
                || _rsa.VerifyHash(digest, signature, hash, RSASignaturePadding.Pss);
        }

        return false;
    }

    public void Dispose()
    {
        _ecdsa?.Dispose();
        _rsa?.Dispose();
    }

    internal static string ReadAlgorithmOid(byte[] spki)
    {
        try
        {
            AsnReader reader = new AsnReader(spki, AsnEncodingRules.DER);
            AsnReader seq = reader.ReadSequence();
            return seq.ReadSequence().ReadObjectIdentifier();
        }
        catch (AsnContentException ex)
        {
            throw new CryptographicException("Malformed SubjectPublicKeyInfo.", ex);
        }
    }
}
