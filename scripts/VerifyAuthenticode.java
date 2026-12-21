/*
 * Release-only Authenticode verifier for the checksum-pinned Jsign 7.4 all-in-one JAR.
 *
 * Jsign 7.4 can sign files but its CLI has no `show`/verify command. This deliberately small helper
 * uses the same public Jsign/Bouncy Castle APIs shipped in that pinned JAR. It fails closed unless a
 * PE has one valid SHA-256 Authenticode signature, an RFC 3161 timestamp bound to that signature,
 * and the expected Azure Artifact Signing customer identity EKU.
 */
package net.jsign;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.Date;
import java.util.List;

import net.jsign.bouncycastle.asn1.ASN1Primitive;
import net.jsign.bouncycastle.asn1.ASN1Sequence;
import net.jsign.bouncycastle.asn1.ASN1OctetString;
import net.jsign.bouncycastle.asn1.cms.Attribute;
import net.jsign.bouncycastle.asn1.cms.AttributeTable;
import net.jsign.bouncycastle.asn1.cms.ContentInfo;
import net.jsign.bouncycastle.asn1.tsp.TSTInfo;
import net.jsign.bouncycastle.asn1.x509.AlgorithmIdentifier;
import net.jsign.bouncycastle.cert.X509CertificateHolder;
import net.jsign.bouncycastle.cms.CMSSignedData;
import net.jsign.bouncycastle.cms.SignerInformation;
import net.jsign.bouncycastle.cms.jcajce.JcaSignerInfoVerifierBuilder;
import net.jsign.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import net.jsign.bouncycastle.tsp.TimeStampToken;
import net.jsign.bouncycastle.tsp.TimeStampTokenInfo;
import net.jsign.bouncycastle.util.Selector;
import net.jsign.bouncycastle.util.Store;

import static net.jsign.asn1.authenticode.AuthenticodeObjectIdentifiers.SPC_INDIRECT_DATA_OBJID;
import static net.jsign.asn1.authenticode.AuthenticodeObjectIdentifiers.SPC_RFC3161_OBJID;

public final class VerifyAuthenticode {
    private static final String CODE_SIGNING_EKU = "1.3.6.1.5.5.7.3.3";
    private static final String TIMESTAMPING_EKU = "1.3.6.1.5.5.7.3.8";
    private static final String EXTENDED_KEY_USAGE_EXTENSION = "2.5.29.37";
    private static final String CUSTOMER_EKU_PREFIX = "1.3.6.1.4.1.311.97.";

    private VerifyAuthenticode() {
    }

    public static void main(String[] args) {
        try {
            if (args.length != 2) {
                throw new IllegalArgumentException("usage: VerifyAuthenticode <PE-path> <customer-EKU>");
            }
            verify(new File(args[0]), args[1]);
            System.out.println("VERIFIED");
        } catch (Exception error) {
            System.err.println("Authenticode verification failed: " + error.getMessage());
            System.exit(1);
        }
    }

    private static void verify(File file, String expectedCustomerEku) throws Exception {
        if (!expectedCustomerEku.startsWith(CUSTOMER_EKU_PREFIX)
                || !expectedCustomerEku.matches("[0-9]+(?:\\.[0-9]+)+")) {
            throw new IllegalArgumentException("invalid Azure Artifact Signing customer identity EKU");
        }
        if (!file.isFile()) {
            throw new IllegalArgumentException("file does not exist");
        }

        try (Signable signable = Signable.of(file)) {
            List<CMSSignedData> signatures = signable.getSignatures();
            if (signatures.size() != 1) {
                throw new IllegalStateException("expected exactly one Authenticode signature");
            }

            CMSSignedData detachedSignature = signatures.get(0);
            Collection<SignerInformation> signers = detachedSignature.getSignerInfos().getSigners();
            if (signers.size() != 1) {
                throw new IllegalStateException("expected exactly one Authenticode signer");
            }
            DigestAlgorithm digestAlgorithm = DigestAlgorithm.of(
                    signers.iterator().next().getDigestAlgorithmID().getAlgorithm());
            if (digestAlgorithm != DigestAlgorithm.SHA256) {
                throw new IllegalStateException("the Authenticode file digest must be SHA-256");
            }

            // PE signatures are returned as detached CMS. Reattach Jsign's canonical Authenticode
            // content so Bouncy Castle can verify the CMS content-digest attribute and signature.
            CMSSignedData signature = new CMSSignedData(
                    signable.createSignedContent(digestAlgorithm), detachedSignature.toASN1Structure());
            signers = signature.getSignerInfos().getSigners();
            SignerInformation signer = signers.iterator().next();

            if (file.getName().toLowerCase().endsWith(".exe")) {
                FileDigest fileDigest = getFileDigest(signature);
                if (fileDigest == null || fileDigest.algorithm != DigestAlgorithm.SHA256) {
                    throw new IllegalStateException("the Authenticode file digest must be SHA-256");
                }
                byte[] computedDigest = signable.computeDigest(digestAlgorithm);
                if (!MessageDigest.isEqual(computedDigest, fileDigest.value)) {
                    throw new IllegalStateException("the embedded Authenticode digest does not match the PE file");
                }
            }

            X509CertificateHolder signerHolder = requireSingleCertificate(signature, signer);
            X509Certificate signerCertificate = toCertificate(signerHolder);
            if (!signer.verify(verifierFor(signerCertificate))) {
                throw new IllegalStateException("the Authenticode CMS signature is invalid");
            }
            List<String> signerEkus = signerCertificate.getExtendedKeyUsage();
            if (signerEkus == null || !signerEkus.contains(CODE_SIGNING_EKU)
                    || !signerEkus.contains(expectedCustomerEku)) {
                throw new IllegalStateException("the signer certificate does not contain the required identity EKUs");
            }

            Date timestamp = verifyTimestamp(signature, signer);
            signerCertificate.checkValidity(timestamp);
        }
    }

    private static FileDigest getFileDigest(CMSSignedData signature) {
        if (!SPC_INDIRECT_DATA_OBJID.equals(signature.getSignedContent().getContentType())) {
            return null;
        }
        ASN1Sequence indirectData = (ASN1Sequence) signature.getSignedContent().getContent();
        ASN1Sequence digestInfo = ASN1Sequence.getInstance(indirectData.getObjectAt(1));
        AlgorithmIdentifier algorithm = AlgorithmIdentifier.getInstance(digestInfo.getObjectAt(0));
        byte[] value = ASN1OctetString.getInstance(digestInfo.getObjectAt(1)).getOctets();
        return new FileDigest(DigestAlgorithm.of(algorithm.getAlgorithm()), value);
    }

    private static Date verifyTimestamp(CMSSignedData signature, SignerInformation signer) throws Exception {
        AttributeTable unsignedAttributes = signer.getUnsignedAttributes();
        Attribute timestampAttribute = unsignedAttributes == null ? null : unsignedAttributes.get(SPC_RFC3161_OBJID);
        if (timestampAttribute == null || timestampAttribute.getAttrValues().size() != 1) {
            throw new IllegalStateException("exactly one RFC 3161 timestamp is required");
        }

        CMSSignedData timestampData = new CMSSignedData(
                ContentInfo.getInstance(timestampAttribute.getAttrValues().getObjectAt(0)));
        TimeStampToken token = new TimeStampToken(timestampData);
        Collection<SignerInformation> timestampSigners = timestampData.getSignerInfos().getSigners();
        if (timestampSigners.size() != 1) {
            throw new IllegalStateException("expected exactly one RFC 3161 timestamp signer");
        }
        SignerInformation timestampSigner = timestampSigners.iterator().next();
        Collection<X509CertificateHolder> matches = matchingCertificates(
                timestampData.getCertificates(), timestampSigner);
        if (matches.size() != 1) {
            throw new IllegalStateException("expected exactly one timestamp signer certificate");
        }
        X509CertificateHolder timestampHolder = matches.iterator().next();
        X509Certificate timestampCertificate = toCertificate(timestampHolder);
        if (!timestampSigner.verify(verifierFor(timestampCertificate))) {
            throw new IllegalStateException("the RFC 3161 timestamp CMS signature is invalid");
        }

        TimeStampTokenInfo info = token.getTimeStampInfo();
        DigestAlgorithm imprintAlgorithm = DigestAlgorithm.of(info.getMessageImprintAlgOID());
        if (imprintAlgorithm != DigestAlgorithm.SHA256) {
            throw new IllegalStateException("the timestamp message imprint must be SHA-256");
        }
        byte[] expectedImprint = imprintAlgorithm.getMessageDigest().digest(signer.getSignature());
        if (!MessageDigest.isEqual(expectedImprint, info.getMessageImprintDigest())) {
            throw new IllegalStateException("the RFC 3161 timestamp is not bound to the Authenticode signature");
        }

        Object timestampContent = timestampData.getSignedContent().getContent();
        if (!(timestampContent instanceof byte[])) {
            throw new IllegalStateException("the RFC 3161 timestamp content is malformed");
        }
        TSTInfo tstInfo = TSTInfo.getInstance(ASN1Primitive.fromByteArray((byte[]) timestampContent));
        Date timestamp = tstInfo.getGenTime().getDate();
        if (timestamp == null) {
            throw new IllegalStateException("the RFC 3161 timestamp has no generation time");
        }
        timestampCertificate.checkValidity(timestamp);
        List<String> timestampEkus = timestampCertificate.getExtendedKeyUsage();
        if (timestampEkus == null || timestampEkus.size() != 1 || !timestampEkus.contains(TIMESTAMPING_EKU)
                || timestampCertificate.getCriticalExtensionOIDs() == null
                || !timestampCertificate.getCriticalExtensionOIDs().contains(EXTENDED_KEY_USAGE_EXTENSION)) {
            throw new IllegalStateException("the RFC 3161 signer certificate is not restricted to timestamping");
        }
        return timestamp;
    }

    private static net.jsign.bouncycastle.cms.SignerInformationVerifier verifierFor(
            X509Certificate certificate) throws Exception {
        return new JcaSignerInfoVerifierBuilder(new JcaDigestCalculatorProviderBuilder().build())
                .build(certificate.getPublicKey());
    }

    private static X509CertificateHolder requireSingleCertificate(
            CMSSignedData signature, SignerInformation signer) {
        Collection<X509CertificateHolder> matches = matchingCertificates(signature.getCertificates(), signer);
        if (matches.size() != 1) {
            throw new IllegalStateException("expected exactly one signer certificate");
        }
        return matches.iterator().next();
    }

    private static X509Certificate toCertificate(X509CertificateHolder holder) throws Exception {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        byte[] encoded = holder.toASN1Structure().getEncoded();
        return (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(encoded));
    }

    @SuppressWarnings("unchecked")
    private static Collection<X509CertificateHolder> matchingCertificates(
            Store<X509CertificateHolder> certificates, SignerInformation signer) {
        Selector<X509CertificateHolder> selector = (Selector<X509CertificateHolder>) (Selector<?>) signer.getSID();
        return certificates.getMatches(selector);
    }

    private static final class FileDigest {
        private final DigestAlgorithm algorithm;
        private final byte[] value;

        private FileDigest(DigestAlgorithm algorithm, byte[] value) {
            this.algorithm = algorithm;
            this.value = value;
        }
    }
}
