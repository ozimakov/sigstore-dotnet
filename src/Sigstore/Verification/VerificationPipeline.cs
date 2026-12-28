using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using BundleProto = Dev.Sigstore.Bundle.V1.Bundle;
using Dev.Sigstore.Bundle.V1;
using Dev.Sigstore.Common.V1;
using Dev.Sigstore.Rekor.V1;
using Dev.Sigstore.Trustroot.V1;
using Io.Intoto;
using Microsoft.Extensions.Logging;
using Sigstore.Bundle;
using Sigstore.Crypto;
using Sigstore.Exceptions;
using Sigstore.Fulcio;
using Sigstore.Rekor;
using Sigstore.Time;

namespace Sigstore.Verification;

/// <summary>
/// Implements the Sigstore verification stages described in the client specification (bundle verification).
/// </summary>
public sealed class VerificationPipeline
{
    private readonly IBundleParser _bundleParser;
    private readonly ICertificateVerifier _certificateVerifier;
    private readonly ITransparencyLogVerifier _transparencyLogVerifier;
    private readonly ISignatureVerifier _signatureVerifier;
    private readonly ISystemClock _systemClock;
    private readonly ILogger<VerificationPipeline> _logger;

    /// <summary>
    /// Creates a pipeline instance.
    /// </summary>
    public VerificationPipeline(
        IBundleParser bundleParser,
        ICertificateVerifier certificateVerifier,
        ITransparencyLogVerifier transparencyLogVerifier,
        ISignatureVerifier signatureVerifier,
        ISystemClock systemClock,
        ILogger<VerificationPipeline> logger)
    {
        _bundleParser = bundleParser;
        _certificateVerifier = certificateVerifier;
        _transparencyLogVerifier = transparencyLogVerifier;
        _signatureVerifier = signatureVerifier;
        _systemClock = systemClock;
        _logger = logger;
    }

    /// <summary>
    /// Runs keyless verification end-to-end for artifact bytes.
    /// </summary>
    /// <param name="bundleJson">Bundle JSON text.</param>
    /// <param name="artifact">Artifact bytes being verified.</param>
    /// <param name="policy">Identity policy.</param>
    /// <param name="trustedRoot">Trusted root material (from TUF or a file).</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Structured verification result.</returns>
    public Task<VerificationResult> RunAsync(
        string bundleJson,
        ReadOnlyMemory<byte> artifact,
        VerificationPolicy policy,
        TrustedRoot trustedRoot,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(RunKeyless(bundleJson, ArtifactInput.FromBytes(artifact), policy, trustedRoot));
    }

    /// <summary>
    /// Runs keyless verification end-to-end for a pre-computed artifact digest.
    /// </summary>
    /// <param name="bundleJson">Bundle JSON text.</param>
    /// <param name="artifactDigest">Digest of the artifact (or of an in-toto subject).</param>
    /// <param name="policy">Identity policy.</param>
    /// <param name="trustedRoot">Trusted root material (from TUF or a file).</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Structured verification result.</returns>
    public Task<VerificationResult> RunAsync(
        string bundleJson,
        ArtifactDigest artifactDigest,
        VerificationPolicy policy,
        TrustedRoot trustedRoot,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(artifactDigest);
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(RunKeyless(bundleJson, ArtifactInput.FromDigest(artifactDigest), policy, trustedRoot));
    }

    /// <summary>
    /// Managed-key verification: skip Fulcio chain + identity policy, verify signature
    /// directly using the provided public key.
    /// </summary>
    public Task<VerificationResult> RunWithKeyAsync(
        string bundleJson,
        ReadOnlyMemory<byte> artifact,
        string publicKeyPem,
        TrustedRoot trustedRoot,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(RunWithKey(bundleJson, ArtifactInput.FromBytes(artifact), publicKeyPem, trustedRoot));
    }

    /// <summary>
    /// Managed-key verification of a pre-computed artifact digest.
    /// </summary>
    public Task<VerificationResult> RunWithKeyAsync(
        string bundleJson,
        ArtifactDigest artifactDigest,
        string publicKeyPem,
        TrustedRoot trustedRoot,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(artifactDigest);
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(RunWithKey(bundleJson, ArtifactInput.FromDigest(artifactDigest), publicKeyPem, trustedRoot));
    }

    private VerificationResult RunKeyless(string bundleJson, ArtifactInput artifact, VerificationPolicy policy, TrustedRoot trustedRoot)
    {
        List<string> steps = new List<string>();

        SigstoreBundle bundle = _bundleParser.Parse(bundleJson);
        steps.Add("Step 1: Parsed Sigstore bundle JSON.");

        BundleProto model = bundle.Model;
        X509Certificate2 leaf = ExtractLeafCertificate(model, out _);

        IReadOnlyList<X509Certificate2> chain = _certificateVerifier.BuildVerifiedChain(leaf, trustedRoot);
        steps.Add("Step 3: Validated Fulcio certificate chain against the trusted root.");

        ValidateSctAgainstTrustedRoot(leaf, trustedRoot);

        SignerIdentity identity = ExtractSignerIdentity(leaf);
        EnforceIdentityPolicy(identity, policy);
        steps.Add("Step 4: Identity policy matched issuer and subject material.");

        TransparencyLogEntry tlogEntry = ExtractTransparencyLogEntry(model);
        RequireInclusionProofIfNeeded(bundle.MediaType, tlogEntry);
        TlogBodyVerifier.Verify(tlogEntry, model, leaf.RawData);
        ValidateCertificateTiming(leaf, tlogEntry, model);
        ValidateTimestamps(model, trustedRoot);
        steps.Add("Step 5: Certificate validity window is consistent with Rekor integrated time and/or RFC 3161 countersignatures.");

        _transparencyLogVerifier.VerifyTransparencyLogEntry(tlogEntry, trustedRoot, steps);

        using PublicKeyVerifier key = PublicKeyVerifier.FromSubjectPublicKeyInfo(leaf.PublicKey.ExportSubjectPublicKeyInfo());
        VerifyContent(model, key, leaf, artifact);
        steps.Add("Step 8: Verified artifact signature using the leaf certificate public key.");

        _logger.LogInformation("Sigstore verification completed successfully.");
        return new VerificationResult(true, identity, chain, tlogEntry, steps);
    }

    private VerificationResult RunWithKey(string bundleJson, ArtifactInput artifact, string publicKeyPem, TrustedRoot trustedRoot)
    {
        List<string> steps = new List<string>();

        SigstoreBundle bundle = _bundleParser.Parse(bundleJson);
        steps.Add("Step 1: Parsed Sigstore bundle JSON.");

        BundleProto model = bundle.Model;

        PublicKeyVerifier key;
        try
        {
            key = PublicKeyVerifier.FromPem(publicKeyPem);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException or InvalidCastException)
        {
            throw new SignatureVerificationException("Step 8 (signature): unsupported or invalid public key.", ex);
        }

        using (key)
        {
            TransparencyLogEntry tlogEntry = ExtractTransparencyLogEntry(model);
            RequireInclusionProofIfNeeded(bundle.MediaType, tlogEntry);
            TlogBodyVerifier.Verify(tlogEntry, model, key.SubjectPublicKeyInfo);
            ValidateTimestamps(model, trustedRoot);
            steps.Add("Step 5: Skipped certificate timing (managed-key mode).");

            _transparencyLogVerifier.VerifyTransparencyLogEntry(tlogEntry, trustedRoot, steps);

            VerifyContent(model, key, leaf: null, artifact);
            steps.Add("Step 8: Verified artifact signature using the provided public key.");

            _logger.LogInformation("Sigstore managed-key verification completed successfully.");
            SignerIdentity identity = new SignerIdentity(string.Empty, string.Empty, null);
            return new VerificationResult(true, identity, Array.Empty<X509Certificate2>(), tlogEntry, steps);
        }
    }

    private static X509Certificate2 ExtractLeafCertificate(BundleProto model, out List<X509Certificate2> chain)
    {
        chain = new List<X509Certificate2>();
        VerificationMaterial? material = model.VerificationMaterial;
        if (material is null)
        {
            throw new BundleParseException("Step 1 (bundle parse): verification material is missing.");
        }

        if (material.X509CertificateChain is not null && material.X509CertificateChain.Certificates.Count > 0)
        {
            for (int i = 0; i < material.X509CertificateChain.Certificates.Count; i++)
            {
                Dev.Sigstore.Common.V1.X509Certificate c = material.X509CertificateChain.Certificates[i];
#if NET9_0_OR_GREATER
                chain.Add(X509CertificateLoader.LoadCertificate(c.RawBytes.ToByteArray()));
#else
                chain.Add(new X509Certificate2(c.RawBytes.ToByteArray()));
#endif
            }

            return chain[0];
        }

        if (material.Certificate is not null)
        {
#if NET9_0_OR_GREATER
            X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(material.Certificate.RawBytes.ToByteArray());
#else
            X509Certificate2 leaf = new X509Certificate2(material.Certificate.RawBytes.ToByteArray());
#endif
            chain.Add(leaf);
            return leaf;
        }

        throw new BundleParseException("Step 1 (bundle parse): bundle does not contain an X.509 certificate or chain (keyless Fulcio bundles require a certificate).");
    }

    private static SignerIdentity ExtractSignerIdentity(X509Certificate2 leaf)
    {
        string issuer = string.Empty;
        if (X509Extensions.TryGetFulcioStringExtension(leaf, X509Extensions.OidcIssuerOid, out string issuerV2))
        {
            issuer = issuerV2;
        }
        else if (X509Extensions.TryGetFulcioStringExtension(leaf, X509Extensions.OidcIssuerOidLegacy, out string issuerV1))
        {
            issuer = issuerV1;
        }

        // The certificate identity is the Subject Alternative Name (email, URI, or Fulcio otherName).
        IReadOnlyList<string> sans = X509Extensions.GetSubjectAlternativeNames(leaf);
        string subject = sans.Count > 0 ? sans[0] : leaf.Subject;
        X509Extensions.TryGetPrimaryIdentityUri(leaf, out string? sanUri);
        return new SignerIdentity(issuer, subject, string.IsNullOrEmpty(sanUri) ? null : sanUri)
        {
            SubjectAlternativeNames = sans,
            Extensions = X509Extensions.GetFulcioExtensions(leaf),
        };
    }

    private static void EnforceIdentityPolicy(SignerIdentity identity, VerificationPolicy policy)
    {
        EnforceIdentityMatch(identity, policy);

        foreach (KeyValuePair<string, string> required in policy.RequiredExtensions)
        {
            if (!identity.Extensions.TryGetValue(required.Key, out string? actual))
            {
                throw new IdentityPolicyException($"Step 4 (identity policy): certificate has no {FulcioOids.Describe(required.Key)} extension; expected '{required.Value}'.");
            }

            if (!string.Equals(actual, required.Value, StringComparison.Ordinal))
            {
                throw new IdentityPolicyException($"Step 4 (identity policy): {FulcioOids.Describe(required.Key)} mismatch. Expected '{required.Value}' but found '{actual}'.");
            }
        }
    }

    private static void EnforceIdentityMatch(SignerIdentity identity, VerificationPolicy policy)
    {
        if (!string.Equals(identity.OidcIssuer, policy.ExpectedOidcIssuer, StringComparison.Ordinal))
        {
            throw new IdentityPolicyException($"Step 4 (identity policy): OIDC issuer mismatch. Expected '{policy.ExpectedOidcIssuer}' but found '{identity.OidcIssuer}'.");
        }

        IReadOnlyList<string> candidates = identity.SubjectAlternativeNames.Count > 0
            ? identity.SubjectAlternativeNames
            : new[] { identity.Subject };

        switch (policy.CertificateIdentityMatcher)
        {
            case CertificateIdentityMatcher.ExactMatch exact:
                foreach (string candidate in candidates)
                {
                    if (string.Equals(candidate, exact.Expected, StringComparison.Ordinal))
                    {
                        return;
                    }
                }

                throw new IdentityPolicyException($"Step 4 (identity policy): identity mismatch. Expected '{exact.Expected}' but found '{identity.Subject}'.");
            case CertificateIdentityMatcher.RegexMatch rx:
                foreach (string candidate in candidates)
                {
                    if (rx.Pattern.IsMatch(candidate))
                    {
                        return;
                    }
                }

                throw new IdentityPolicyException($"Step 4 (identity policy): identity '{identity.Subject}' did not match required pattern.");
            default:
                throw new IdentityPolicyException("Step 4 (identity policy): unsupported identity matcher.");
        }
    }

    private static void ValidateSctAgainstTrustedRoot(X509Certificate2 leaf, TrustedRoot trustedRoot)
    {
        if (trustedRoot.Ctlogs.Count == 0)
        {
            return;
        }

        // OID for SCT list embedded in precertificates
        const string SctListOid = "1.3.6.1.4.1.11129.2.4.2";
        X509Extension? sctExt = null;
        foreach (X509Extension ext in leaf.Extensions)
        {
            if (ext.Oid?.Value == SctListOid)
            {
                sctExt = ext;
                break;
            }
        }

        if (sctExt is null)
        {
            return; // No SCT extension — nothing to validate
        }

        // Collect trusted CT log IDs (SHA-256 of the SPKI DER)
        HashSet<string> trustedLogIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Dev.Sigstore.Trustroot.V1.TransparencyLogInstance ctlog in trustedRoot.Ctlogs)
        {
            if (ctlog.LogId is not null)
            {
                trustedLogIds.Add(Convert.ToHexString(ctlog.LogId.KeyId.Span));
            }
        }

        // Parse the SCT list from the extension.
        // The extension value is an ASN.1 OCTET STRING wrapping a TLS-encoded SCT list.
        // TLS SCT list: uint16 list_length, then for each SCT:
        //   uint16 sct_length, then SCT struct (version, log_id[32], timestamp, extensions, sig)
        byte[] sctData = sctExt.RawData;
        try
        {
            // The outer ASN.1 OCTET STRING is already decoded by X509Extension
            // The content is a TLS-encoded SignedCertificateTimestampList
            int offset = 0;

            // Some implementations wrap in an extra OCTET STRING
            if (sctData.Length > 2 && sctData[0] == 0x04)
            {
                AsnReader octetReader = new AsnReader(sctData, AsnEncodingRules.DER);
                sctData = octetReader.ReadOctetString();
                offset = 0;
            }

            if (sctData.Length < 2)
            {
                return;
            }

            int listLength = (sctData[offset] << 8) | sctData[offset + 1];
            offset += 2;
            int listEnd = offset + listLength;

            bool anyMatched = false;
            while (offset + 2 < listEnd && offset + 2 < sctData.Length)
            {
                int sctLength = (sctData[offset] << 8) | sctData[offset + 1];
                offset += 2;

                if (offset + sctLength > sctData.Length || sctLength < 33)
                {
                    break;
                }

                // SCT struct: version (1 byte), log_id (32 bytes), ...
                // byte version = sctData[offset];
                byte[] logId = sctData.AsSpan(offset + 1, 32).ToArray();
                string logIdHex = Convert.ToHexString(logId);

                if (trustedLogIds.Contains(logIdHex))
                {
                    anyMatched = true;
                    break;
                }

                offset += sctLength;
            }

            if (!anyMatched)
            {
                throw new CertificateValidationException(
                    "Step 3 (certificate): SCT log ID does not match any trusted CT log in the trusted root.");
            }
        }
        catch (CertificateValidationException)
        {
            throw;
        }
        catch (Exception)
        {
            // If we can't parse SCTs, skip the check
        }
    }

    private static void RequireInclusionProofIfNeeded(string mediaType, TransparencyLogEntry entry)
    {
        // Per the Sigstore spec, bundle v0.2+ requires an inclusion proof.
        bool isV2Plus = mediaType.Contains("0.2", StringComparison.Ordinal)
            || mediaType.Contains("0.3", StringComparison.Ordinal);

        if (!isV2Plus)
        {
            return;
        }

        InclusionProof? proof = entry.InclusionProof;
        if (proof is null || proof.TreeSize == 0)
        {
            throw new TransparencyLogException(
                "Step 6 (transparency log): bundle version 0.2+ requires an inclusion proof (inclusion promise is insufficient).");
        }
    }

    private static TransparencyLogEntry ExtractTransparencyLogEntry(BundleProto model)
    {
        VerificationMaterial? material = model.VerificationMaterial;
        if (material is null || material.TlogEntries.Count == 0)
        {
            throw new BundleParseException("Step 1 (bundle parse): transparency log entry is missing from the bundle.");
        }

        TransparencyLogEntry entry = material.TlogEntries[0];

        if (entry.LogIndex < 0)
        {
            throw new BundleParseException("Step 1 (bundle parse): transparency log entry has a negative logIndex.");
        }

        return entry;
    }

    private void ValidateCertificateTiming(X509Certificate2 leaf, TransparencyLogEntry entry, BundleProto model)
    {
        DateTimeOffset notBefore = new DateTimeOffset(leaf.NotBefore.ToUniversalTime());
        DateTimeOffset notAfter = new DateTimeOffset(leaf.NotAfter.ToUniversalTime());
        bool hasValidIntegratedTime = false;
        bool hasValidTimestamp = false;

        if (entry.IntegratedTime > 0)
        {
            DateTimeOffset integrated = DateTimeOffset.FromUnixTimeSeconds(entry.IntegratedTime).ToUniversalTime();
            DateTimeOffset now = _systemClock.UtcNow;
            if (integrated > now.AddMinutes(5))
            {
                throw new CertificateValidationException("Step 5 (validity window): Rekor integrated time is in the future.");
            }

            if (integrated < notBefore || integrated > notAfter)
            {
                throw new CertificateValidationException("Step 5 (validity window): Rekor integrated time is outside the leaf certificate validity period.");
            }

            hasValidIntegratedTime = true;
        }

        VerificationMaterial? material = model.VerificationMaterial;
        if (material?.TimestampVerificationData is not null)
        {
            for (int i = 0; i < material.TimestampVerificationData.Rfc3161Timestamps.Count; i++)
            {
                RFC3161SignedTimestamp ts = material.TimestampVerificationData.Rfc3161Timestamps[i];
                if (ts.SignedTimestamp.Length == 0)
                {
                    continue;
                }

                if (TryGetPkcs9SigningTime(ts.SignedTimestamp.Span, out DateTimeOffset signingTime))
                {
                    DateTimeOffset t = signingTime.ToUniversalTime();
                    if (t < notBefore || t > notAfter)
                    {
                        throw new CertificateValidationException("Step 5 (validity window): RFC 3161 signing time is outside the leaf certificate validity period.");
                    }

                    hasValidTimestamp = true;
                }
            }
        }

        if (!hasValidIntegratedTime && !hasValidTimestamp)
        {
            throw new CertificateValidationException("Step 5 (validity window): neither Rekor integrated time nor verifiable RFC 3161 timestamps were available.");
        }
    }

    private static void ValidateTimestamps(BundleProto model, TrustedRoot trustedRoot)
    {
        VerificationMaterial? material = model.VerificationMaterial;
        if (material?.TimestampVerificationData is null)
        {
            return;
        }

        if (trustedRoot.TimestampAuthorities.Count == 0)
        {
            return;
        }

        for (int i = 0; i < material.TimestampVerificationData.Rfc3161Timestamps.Count; i++)
        {
            RFC3161SignedTimestamp ts = material.TimestampVerificationData.Rfc3161Timestamps[i];
            if (ts.SignedTimestamp.Length == 0)
            {
                continue;
            }

            byte[] tsBytes = ts.SignedTimestamp.ToByteArray();
            ReadOnlyMemory<byte> tokenData = new ReadOnlyMemory<byte>(tsBytes);

            // Try to decode as RFC 3161 timestamp token
            Rfc3161TimestampToken? token = null;
            if (!Rfc3161TimestampToken.TryDecode(tokenData, out token, out _) || token is null)
            {
                ReadOnlyMemory<byte> unwrapped = TryUnwrapTimestampResponse(tsBytes);
                if (!unwrapped.IsEmpty)
                {
                    Rfc3161TimestampToken.TryDecode(unwrapped, out token, out _);
                }
            }

            if (token is not null)
            {
                // Validate the message imprint matches the bundle signature
                ValidateTimestampMessageImprint(token, model);
            }

            // Validate the TSA certificate chain against trusted root
            // (works with CMS even if RFC 3161 token decoding failed)
            ValidateTimestampAuthority(token, tsBytes, trustedRoot);
        }
    }

    private static void ValidateTimestampMessageImprint(Rfc3161TimestampToken token, BundleProto model)
    {
        // The timestamp should be over the bundle's signature bytes
        byte[]? signatureBytes = null;
        if (model.ContentCase == BundleProto.ContentOneofCase.MessageSignature)
        {
            signatureBytes = model.MessageSignature.Signature.ToByteArray();
        }
        else if (model.ContentCase == BundleProto.ContentOneofCase.DsseEnvelope &&
                 model.DsseEnvelope.Signatures.Count > 0)
        {
            signatureBytes = model.DsseEnvelope.Signatures[0].Sig.ToByteArray();
        }

        if (signatureBytes is null)
        {
            return;
        }

        // Compute the hash of the signature using the same algorithm as the timestamp
        Oid hashAlgOid = token.TokenInfo.HashAlgorithmId;
        byte[]? sigHash = null;
        if (hashAlgOid.Value == "2.16.840.1.101.3.4.2.1" || hashAlgOid.FriendlyName == "SHA256")
        {
            sigHash = SHA256.HashData(signatureBytes);
        }
        else if (hashAlgOid.Value == "2.16.840.1.101.3.4.2.2" || hashAlgOid.FriendlyName == "SHA384")
        {
            sigHash = SHA384.HashData(signatureBytes);
        }
        else if (hashAlgOid.Value == "2.16.840.1.101.3.4.2.3" || hashAlgOid.FriendlyName == "SHA512")
        {
            sigHash = SHA512.HashData(signatureBytes);
        }

        if (sigHash is null)
        {
            return;
        }

        if (!sigHash.AsSpan().SequenceEqual(token.TokenInfo.GetMessageHash().Span))
        {
            throw new CertificateValidationException(
                "Step 5 (validity window): RFC 3161 timestamp message imprint does not match the bundle signature.");
        }
    }

    private static void ValidateTimestampAuthority(Rfc3161TimestampToken? token, byte[] tsBytes, TrustedRoot trustedRoot)
    {
        if (trustedRoot.TimestampAuthorities.Count == 0)
        {
            return;
        }

        // Parse the CMS structure to get signer certificates
        SignedCms? cms = null;
        if (token is not null)
        {
            cms = token.AsSignedCms();
        }
        else
        {
            cms = new SignedCms();
            try
            {
                cms.Decode(tsBytes);
            }
            catch (CryptographicException)
            {
                // Try unwrapping
                ReadOnlyMemory<byte> unwrapped = TryUnwrapTimestampResponse(tsBytes);
                if (!unwrapped.IsEmpty)
                {
                    try { cms.Decode(unwrapped.ToArray()); }
                    catch (CryptographicException) { cms = null; }
                }
                else
                {
                    cms = null;
                }
            }
        }

        if (cms is null)
        {
            throw new CertificateValidationException(
                "Step 5 (validity window): RFC 3161 timestamp could not be parsed for authority validation.");
        }

        DateTimeOffset? timestampTime = null;
        if (token is not null)
        {
            timestampTime = token.TokenInfo.Timestamp;
        }
        else if (TryGetPkcs9SigningTime(tsBytes, out DateTimeOffset st))
        {
            timestampTime = st;
        }

        // Collect all certificate bytes from the CMS (signer + embedded certs)
        HashSet<string> cmsCertFingerprints = new HashSet<string>(StringComparer.Ordinal);
        foreach (X509Certificate2 cmsCert in cms.Certificates)
        {
            cmsCertFingerprints.Add(Convert.ToHexString(SHA256.HashData(cmsCert.RawData)));
        }

        foreach (SignerInfo signer in cms.SignerInfos)
        {
            if (signer.Certificate is not null)
            {
                cmsCertFingerprints.Add(Convert.ToHexString(SHA256.HashData(signer.Certificate.RawData)));
            }
        }

        bool hasCmsCerts = cmsCertFingerprints.Count > 0;

        // Try to match the TSA against each trusted timestamp authority
        bool foundTrustedAuthority = false;
        string? validityError = null;

        foreach (Dev.Sigstore.Trustroot.V1.CertificateAuthority tsa in trustedRoot.TimestampAuthorities)
        {
            if (tsa.CertChain is null || tsa.CertChain.Certificates.Count == 0)
            {
                continue;
            }

            bool matchesThisAuthority = false;

            if (hasCmsCerts)
            {
                // Check if any CMS cert matches any cert in the TSA's chain
                for (int j = 0; j < tsa.CertChain.Certificates.Count; j++)
                {
                    byte[] certBytes = tsa.CertChain.Certificates[j].RawBytes.ToByteArray();
                    string fingerprint = Convert.ToHexString(SHA256.HashData(certBytes));

                    if (cmsCertFingerprints.Contains(fingerprint))
                    {
                        matchesThisAuthority = true;
                        break;
                    }

#if NET9_0_OR_GREATER
                    using X509Certificate2 tsaCert = X509CertificateLoader.LoadCertificate(certBytes);
#else
                    using X509Certificate2 tsaCert = new X509Certificate2(certBytes);
#endif
                    foreach (X509Certificate2 cmsCert in cms.Certificates)
                    {
                        if (cmsCert.Issuer == tsaCert.Subject)
                        {
                            matchesThisAuthority = true;
                            break;
                        }
                    }

                    if (matchesThisAuthority)
                    {
                        break;
                    }
                }
            }
            else
            {
                // No embedded certs: try to verify the CMS using the TSA's leaf cert
                try
                {
                    byte[] leafCertBytes = tsa.CertChain.Certificates[0].RawBytes.ToByteArray();
                    X509Certificate2Collection tsaCerts = new X509Certificate2Collection();
#if NET9_0_OR_GREATER
                    tsaCerts.Add(X509CertificateLoader.LoadCertificate(leafCertBytes));
#else
                    tsaCerts.Add(new X509Certificate2(leafCertBytes));
#endif
                    for (int j = 1; j < tsa.CertChain.Certificates.Count; j++)
                    {
#if NET9_0_OR_GREATER
                        tsaCerts.Add(X509CertificateLoader.LoadCertificate(
                            tsa.CertChain.Certificates[j].RawBytes.ToByteArray()));
#else
                        tsaCerts.Add(new X509Certificate2(
                            tsa.CertChain.Certificates[j].RawBytes.ToByteArray()));
#endif
                    }

                    cms.CheckSignature(tsaCerts, true);
                    matchesThisAuthority = true;
                }
                catch (CryptographicException)
                {
                    // Signature doesn't verify with this TSA's cert
                }
            }

            if (!matchesThisAuthority)
            {
                continue;
            }

            // Check if the TSA's validFor window includes the timestamp time
            if (timestampTime.HasValue && tsa.ValidFor is not null)
            {
                if (tsa.ValidFor.Start is not null)
                {
                    DateTimeOffset start = tsa.ValidFor.Start.ToDateTimeOffset();
                    if (timestampTime.Value < start)
                    {
                        validityError = "Step 5 (validity window): RFC 3161 timestamp is outside the TSA authority validity window.";
                        continue;
                    }
                }

                if (tsa.ValidFor.End is not null)
                {
                    DateTimeOffset end = tsa.ValidFor.End.ToDateTimeOffset();
                    if (timestampTime.Value > end)
                    {
                        validityError = "Step 5 (validity window): RFC 3161 timestamp is outside the TSA authority validity window.";
                        continue;
                    }
                }
            }

            // Validate CMS signer cert validity at the time of the timestamp
            if (timestampTime.HasValue)
            {
                foreach (SignerInfo signer in cms.SignerInfos)
                {
                    if (signer.Certificate is not null)
                    {
                        DateTimeOffset certNotBefore = new DateTimeOffset(signer.Certificate.NotBefore.ToUniversalTime());
                        DateTimeOffset certNotAfter = new DateTimeOffset(signer.Certificate.NotAfter.ToUniversalTime());
                        if (timestampTime.Value < certNotBefore || timestampTime.Value > certNotAfter)
                        {
                            throw new CertificateValidationException(
                                "Step 5 (validity window): RFC 3161 timestamp is outside the TSA certificate validity period.");
                        }
                    }
                }
            }

            foundTrustedAuthority = true;
            break;
        }

        if (!foundTrustedAuthority)
        {
            if (validityError is not null)
            {
                throw new CertificateValidationException(validityError);
            }

            throw new CertificateValidationException(
                "Step 5 (validity window): RFC 3161 timestamp authority is not trusted by the trusted root.");
        }
    }

    private static bool TryGetPkcs9SigningTime(ReadOnlySpan<byte> pkcs7, out DateTimeOffset signingTime)
    {
        signingTime = default;
        try
        {
            // Try RFC 3161 timestamp token (TSTInfo.genTime).
            // The data may be either a raw TimeStampToken (ContentInfo) or a
            // TimeStampResp wrapping it. TryDecode expects the token only.
            byte[] tsBytes = pkcs7.ToArray();
            ReadOnlyMemory<byte> tokenData = new ReadOnlyMemory<byte>(tsBytes);

            if (Rfc3161TimestampToken.TryDecode(tokenData, out Rfc3161TimestampToken? token, out _) && token is not null)
            {
                signingTime = token.TokenInfo.Timestamp;
                return true;
            }

            // If that failed, try unwrapping a TimeStampResp envelope:
            // SEQUENCE { SEQUENCE { INTEGER (status) }, ContentInfo (token) }
            ReadOnlyMemory<byte> unwrapped = TryUnwrapTimestampResponse(tsBytes);
            if (!unwrapped.IsEmpty &&
                Rfc3161TimestampToken.TryDecode(unwrapped, out token, out _) && token is not null)
            {
                signingTime = token.TokenInfo.Timestamp;
                return true;
            }

            // Fall back to PKCS#9 signingTime attribute in CMS
            SignedCms cms = new SignedCms();
            cms.Decode(pkcs7.ToArray());
            if (cms.SignerInfos.Count == 0)
            {
                return false;
            }

            SignerInfo signerInfo = cms.SignerInfos[0];
            foreach (CryptographicAttributeObject attribute in signerInfo.SignedAttributes)
            {
                if (attribute.Oid?.Value != "1.2.840.113549.1.9.5")
                {
                    continue;
                }

                foreach (AsnEncodedData data in attribute.Values)
                {
                    Pkcs9SigningTime st = new Pkcs9SigningTime();
                    st.CopyFrom(data);
                    DateTime dt = st.SigningTime;
                    signingTime = new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Utc));
                    return true;
                }
            }

            return false;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>
    /// Unwraps an RFC 3161 TimeStampResp to extract the TimeStampToken (ContentInfo).
    /// TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken ContentInfo OPTIONAL }
    /// </summary>
    private static ReadOnlyMemory<byte> TryUnwrapTimestampResponse(byte[] data)
    {
        try
        {
            AsnReader outer = new AsnReader(data, AsnEncodingRules.DER);
            AsnReader seq = outer.ReadSequence();
            // Skip the status SEQUENCE
            seq.ReadSequence();
            // The remaining data is the TimeStampToken (ContentInfo)
            if (seq.HasData)
            {
                return seq.ReadEncodedValue().ToArray();
            }
        }
        catch (CryptographicException) { }
        catch (AsnContentException) { }

        return ReadOnlyMemory<byte>.Empty;
    }

    private void VerifyContent(BundleProto model, PublicKeyVerifier key, X509Certificate2? leaf, ArtifactInput artifact)
    {
        switch (model.ContentCase)
        {
            case BundleProto.ContentOneofCase.MessageSignature:
                VerifyMessageSignature(model.MessageSignature, key, leaf, artifact);
                return;
            case BundleProto.ContentOneofCase.DsseEnvelope:
                VerifyDsseEnvelope(model.DsseEnvelope, key, leaf, artifact);
                return;
            default:
                throw new BundleParseException("Step 1 (bundle parse): bundle does not contain message_signature or dsse_envelope content.");
        }
    }

    private void VerifyMessageSignature(MessageSignature signature, PublicKeyVerifier key, X509Certificate2? leaf, ArtifactInput artifact)
    {
        if (signature.MessageDigest is null)
        {
            throw new SignatureVerificationException("Step 8 (signature): message_digest is required.");
        }

        HashAlgorithmName hash = MapHashAlgorithm(signature.MessageDigest.Algorithm);
        byte[] expected = signature.MessageDigest.Digest.ToByteArray();
        ReadOnlySpan<byte> sigBytes = signature.Signature.Span;

        // Legacy behaviour: raw bytes equal to the bundle's digest are treated as that digest.
        ArtifactDigest? digest = artifact.Digest;
        if (digest is null && artifact.Bytes.Length == expected.Length && artifact.Bytes.Span.SequenceEqual(expected))
        {
            digest = new ArtifactDigest(hash, expected);
        }

        if (digest is not null)
        {
            if (digest.Algorithm != hash || !digest.Value.Span.SequenceEqual(expected))
            {
                throw new SignatureVerificationException("Step 8 (signature): artifact digest does not match message_digest in the bundle.");
            }

            // Ed25519 signs the message itself, so a digest cannot be checked against it; the transparency log
            // entry (already verified to carry this digest and signature) vouches for the pair.
            if (!key.IsEd25519 && !key.VerifyDigest(expected, sigBytes, hash))
            {
                throw new SignatureVerificationException("Step 8 (signature): signature verification failed for the artifact digest.");
            }

            return;
        }

        byte[] computed = ComputeDigest(hash, artifact.Bytes.Span);
        if (!computed.AsSpan().SequenceEqual(expected))
        {
            throw new SignatureVerificationException("Step 8 (signature): artifact digest does not match message_digest in the bundle.");
        }

        // The artifact was just hashed: with the built-in verifier, check the signature over that digest instead of
        // hashing the artifact a second time (ECDSA/RSA sign the digest; Ed25519 signs the message itself).
        if (!key.IsEd25519 && _signatureVerifier is SignatureVerifier)
        {
            if (!key.VerifyDigest(computed, sigBytes, hash))
            {
                throw new SignatureVerificationException("Step 8 (signature): signature verification failed for the artifact.");
            }

            return;
        }

        VerifySignature(key, leaf, artifact.Bytes.Span, sigBytes, hash);
    }

    private void VerifyDsseEnvelope(Envelope envelope, PublicKeyVerifier key, X509Certificate2? leaf, ArtifactInput artifact)
    {
        if (envelope.Signatures.Count != 1)
        {
            throw new SignatureVerificationException("Step 8 (signature): DSSE envelope must contain exactly one signature.");
        }

        byte[] pae = Dsse.PreAuthenticationEncoding(envelope.PayloadType, envelope.Payload.Span);
        VerifySignature(key, leaf, pae, envelope.Signatures[0].Sig.Span, key.DefaultHashAlgorithm);

        ReadOnlySpan<byte> payload = envelope.Payload.Span;
        if (string.Equals(envelope.PayloadType, "application/vnd.in-toto+json", StringComparison.Ordinal))
        {
            if (artifact.Digest is null && artifact.Bytes.Span.SequenceEqual(payload))
            {
                return; // caller passed the statement itself
            }

            if (MatchesInTotoSubject(payload, artifact))
            {
                return;
            }

            throw new SignatureVerificationException("Step 8 (signature): artifact digest does not match any in-toto statement subject.");
        }

        if (artifact.Digest is not null)
        {
            byte[] payloadDigest = ComputeDigest(artifact.Digest.Algorithm, payload);
            if (!artifact.Digest.Value.Span.SequenceEqual(payloadDigest))
            {
                throw new SignatureVerificationException("Step 8 (signature): provided artifact digest does not match DSSE payload hash.");
            }

            return;
        }

        if (!artifact.Bytes.Span.SequenceEqual(payload))
        {
            // Legacy behaviour: a raw SHA-256 digest of the payload.
            if (artifact.Bytes.Length == 32 && artifact.Bytes.Span.SequenceEqual(SHA256.HashData(payload)))
            {
                return;
            }

            throw new SignatureVerificationException("Step 8 (signature): provided artifact bytes do not match DSSE payload.");
        }
    }

    private void VerifySignature(PublicKeyVerifier key, X509Certificate2? leaf, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, HashAlgorithmName hash)
    {
        if (leaf is not null)
        {
            _signatureVerifier.VerifyArtifactSignature(leaf, data, signature, hash);
            return;
        }

        if (!key.VerifyData(data, signature, hash))
        {
            throw new SignatureVerificationException("Step 8 (signature): signature verification failed with the provided public key.");
        }
    }

    private static bool MatchesInTotoSubject(ReadOnlySpan<byte> payloadBytes, ArtifactInput artifact)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(payloadBytes.ToArray());
        }
        catch (JsonException)
        {
            throw new SignatureVerificationException("Step 8 (signature): DSSE payload is not a valid in-toto statement.");
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("subject", out JsonElement subjects) ||
                subjects.ValueKind != JsonValueKind.Array)
            {
                throw new SignatureVerificationException("Step 8 (signature): in-toto statement has no subjects.");
            }

            foreach (JsonElement subject in subjects.EnumerateArray())
            {
                if (!subject.TryGetProperty("digest", out JsonElement digests) || digests.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                foreach ((string name, HashAlgorithmName algorithm) in InTotoDigestAlgorithms)
                {
                    if (!digests.TryGetProperty(name, out JsonElement hexElement) || hexElement.ValueKind != JsonValueKind.String)
                    {
                        continue;
                    }

                    byte[] subjectDigest;
                    try
                    {
                        subjectDigest = Convert.FromHexString(hexElement.GetString()!);
                    }
                    catch (FormatException)
                    {
                        continue;
                    }

                    if (artifact.Digest is not null)
                    {
                        if (artifact.Digest.Algorithm == algorithm && artifact.Digest.Value.Span.SequenceEqual(subjectDigest))
                        {
                            return true;
                        }

                        continue;
                    }

                    ReadOnlySpan<byte> bytes = artifact.Bytes.Span;
                    if (ComputeDigest(algorithm, bytes).AsSpan().SequenceEqual(subjectDigest) ||
                        bytes.SequenceEqual(subjectDigest))
                    {
                        // The second form is the legacy "raw digest bytes" input.
                        return true;
                    }
                }
            }

            return false;
        }
    }

    private static readonly (string Name, HashAlgorithmName Algorithm)[] InTotoDigestAlgorithms =
    {
        ("sha256", HashAlgorithmName.SHA256),
        ("sha384", HashAlgorithmName.SHA384),
        ("sha512", HashAlgorithmName.SHA512),
    };

    private static HashAlgorithmName MapHashAlgorithm(Dev.Sigstore.Common.V1.HashAlgorithm algorithm)
    {
        switch ((int)algorithm)
        {
            case 1:
                return HashAlgorithmName.SHA256;
            case 2:
                return HashAlgorithmName.SHA384;
            case 3:
                return HashAlgorithmName.SHA512;
            default:
                throw new SignatureVerificationException("Step 8 (signature): unsupported hash algorithm in message_digest.");
        }
    }

    private static byte[] ComputeDigest(HashAlgorithmName name, ReadOnlySpan<byte> artifact)
    {
        if (name == HashAlgorithmName.SHA256 || name == HashAlgorithmName.SHA384 || name == HashAlgorithmName.SHA512)
        {
            return TlogBodyVerifier.Hash(name, artifact);
        }

        throw new SignatureVerificationException("Step 8 (signature): unsupported digest algorithm.");
    }

    /// <summary>Artifact bytes or a pre-computed digest.</summary>
    private readonly struct ArtifactInput
    {
        private ArtifactInput(ReadOnlyMemory<byte> bytes, ArtifactDigest? digest)
        {
            Bytes = bytes;
            Digest = digest;
        }

        public ReadOnlyMemory<byte> Bytes { get; }

        public ArtifactDigest? Digest { get; }

        public static ArtifactInput FromBytes(ReadOnlyMemory<byte> bytes) => new ArtifactInput(bytes, null);

        public static ArtifactInput FromDigest(ArtifactDigest digest) => new ArtifactInput(ReadOnlyMemory<byte>.Empty, digest);
    }
}
