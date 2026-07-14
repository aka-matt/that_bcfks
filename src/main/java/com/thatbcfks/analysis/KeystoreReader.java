package com.thatbcfks.analysis;

import com.thatbcfks.analysis.model.EntryInfo;
import com.thatbcfks.analysis.model.EntryType;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;

import java.io.FileInputStream;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.*;

public class KeystoreReader {

    private static final Provider FIPS_PROVIDER;

    static {
        FIPS_PROVIDER = new BouncyCastleFipsProvider();
        Security.addProvider(FIPS_PROVIDER);
    }

    public record ReadResult(List<EntryInfo> entries, String keystoreType, boolean isBCFKS, String error) {}

    public ReadResult read(String filePath, char[] password) {
        List<EntryInfo> entries = new ArrayList<>();
        try (FileInputStream fis = new FileInputStream(filePath)) {
            KeyStore ks = KeyStore.getInstance("BCFKS", FIPS_PROVIDER);
            ks.load(fis, password);

            String type = ks.getType();
            boolean isBCFKS = "BCFKS".equalsIgnoreCase(type);

            java.util.Enumeration<String> aliases = ks.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                EntryInfo info = extractEntryInfo(ks, alias);
                if (info != null) {
                    entries.add(info);
                }
            }

            return new ReadResult(entries, type, isBCFKS, null);
        } catch (Exception e) {
            String msg = e.getMessage();
            if (msg != null && msg.contains("password")) {
                return new ReadResult(null, null, false, "Invalid password");
            }
            if (e instanceof java.security.KeyStoreException
                    && msg != null && msg.toLowerCase().contains("bcfks")) {
                return new ReadResult(null, null, false, "File is not a valid BCFKS keystore");
            }
            return new ReadResult(null, null, false, "Failed to read keystore: " + msg);
        }
    }

    private EntryInfo extractEntryInfo(KeyStore ks, String alias) {
        try {
            EntryType type;
            if (ks.isKeyEntry(alias)) {
                type = EntryType.PRIVATE_KEY;
            } else if (ks.isCertificateEntry(alias)) {
                type = EntryType.CERTIFICATE;
            } else {
                type = EntryType.CERTIFICATE;
            }

            Certificate cert = ks.getCertificate(alias);
            String subject = "";
            String issuer = "";
            String sigAlg = "";
            Date notBefore = null;
            Date notAfter = null;
            String keyAlg = "";
            int keySize = 0;
            String certFingerprint = "";
            String publicKeyFingerprint = "";
            String keyUsage = "";
            String extendedKeyUsage = "";
            String san = "";
            boolean isCA = false;

            if (cert != null) {
                sigAlg = cert.getPublicKey().getAlgorithm();
                try {
                    X509Certificate x509 = (X509Certificate) cert;
                    subject = x509.getSubjectX500Principal().toString();
                    issuer = x509.getIssuerX500Principal().toString();
                    notBefore = x509.getNotBefore();
                    notAfter = x509.getNotAfter();
                    sigAlg = x509.getSigAlgName();
                    PublicKey pk = x509.getPublicKey();
                    keyAlg = pk.getAlgorithm();
                    if (pk instanceof java.security.interfaces.RSAPublicKey) {
                        keySize = ((java.security.interfaces.RSAPublicKey) pk).getModulus().bitLength();
                    }

                    // Calculate SHA-256 fingerprints
                    certFingerprint = EntryInfo.sha256Fingerprint(x509.getEncoded());
                    publicKeyFingerprint = EntryInfo.sha256Fingerprint(pk);

                    // Extract extensions
                    keyUsage = extractKeyUsage(x509);
                    extendedKeyUsage = extractExtendedKeyUsage(x509);
                    san = extractSAN(x509);
                    isCA = extractIsCA(x509);

                } catch (Exception ignored) {}
            }

            return new EntryInfo(alias, type, subject, issuer, sigAlg, notBefore, notAfter,
                keyAlg, keySize, certFingerprint, publicKeyFingerprint, keyUsage,
                extendedKeyUsage, san, isCA);
        } catch (Exception e) {
            return null;
        }
    }

    private String extractKeyUsage(X509Certificate cert) {
        try {
            boolean[] keyUsage = cert.getKeyUsage();
            if (keyUsage == null) return "Not specified";
            StringBuilder sb = new StringBuilder();
            String[] names = {"Digital Signature", "Non Repudiation", "Key Encipherment",
                             "Data Encipherment", "Key Agreement", "Key CertSign",
                             "CRL Sign", "Encipher Only", "Decipher Only"};
            for (int i = 0; i < keyUsage.length && i < names.length; i++) {
                if (keyUsage[i]) {
                    if (sb.length() > 0) sb.append(", ");
                    sb.append(names[i]);
                }
            }
            return sb.length() > 0 ? sb.toString() : "None";
        } catch (Exception e) {
            return "Unable to extract";
        }
    }

    private String extractExtendedKeyUsage(X509Certificate cert) {
        try {
            List<String> eku = cert.getExtendedKeyUsage();
            if (eku == null || eku.isEmpty()) return "Not specified";
            return String.join(", ", eku);
        } catch (Exception e) {
            return "Unable to extract";
        }
    }

    private String extractSAN(X509Certificate cert) {
        try {
            Collection<List<?>> sans = cert.getSubjectAlternativeNames();
            if (sans == null || sans.isEmpty()) return "Not present";
            StringBuilder sb = new StringBuilder();
            for (List<?> san : sans) {
                if (sb.length() > 0) sb.append(", ");
                if (san.size() >= 2) {
                    Integer type = (Integer) san.get(0);
                    String value = san.get(1).toString();
                    String typeName = switch (type) {
                        case 0 -> "otherName";
                        case 1 -> "RFC822";
                        case 2 -> "DNS";
                        case 3 -> "x400Address";
                        case 4 -> "ediPartyName";
                        case 5 -> "directoryName";
                        case 6 -> "URI";
                        case 7 -> "IP";
                        default -> "Unknown";
                    };
                    sb.append(typeName).append(":").append(value);
                }
            }
            return sb.length() > 0 ? sb.toString() : "Not present";
        } catch (Exception e) {
            return "Unable to extract";
        }
    }

    private boolean extractIsCA(X509Certificate cert) {
        try {
            return cert.getBasicConstraints() >= 0;
        } catch (Exception e) {
            return false;
        }
    }
}