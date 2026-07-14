package com.thatbcfks.analysis.model;

import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.HexFormat;

public class EntryInfo {
    private final String alias;
    private final EntryType type;
    private final String subject;
    private final String issuer;
    private final String sigAlgorithm;
    private final Date notBefore;
    private final Date notAfter;
    private final String keyAlgorithm;
    private final int keySize;
    private final String certFingerprint;
    private final String publicKeyFingerprint;
    private final String keyUsage;
    private final String extendedKeyUsage;
    private final String san;
    private final boolean isCA;

    public EntryInfo(String alias, EntryType type, String subject, String issuer,
                     String sigAlgorithm, Date notBefore, Date notAfter,
                     String keyAlgorithm, int keySize, String certFingerprint,
                     String publicKeyFingerprint, String keyUsage, String extendedKeyUsage,
                     String san, boolean isCA) {
        this.alias = alias;
        this.type = type;
        this.subject = subject;
        this.issuer = issuer;
        this.sigAlgorithm = sigAlgorithm;
        this.notBefore = notBefore;
        this.notAfter = notAfter;
        this.keyAlgorithm = keyAlgorithm;
        this.keySize = keySize;
        this.certFingerprint = certFingerprint;
        this.publicKeyFingerprint = publicKeyFingerprint;
        this.keyUsage = keyUsage;
        this.extendedKeyUsage = extendedKeyUsage;
        this.san = san;
        this.isCA = isCA;
    }

    public String getAlias() { return alias; }
    public EntryType getType() { return type; }
    public String getSubject() { return subject; }
    public String getIssuer() { return issuer; }
    public String getSigAlgorithm() { return sigAlgorithm; }
    public Date getNotBefore() { return notBefore; }
    public Date getNotAfter() { return notAfter; }
    public String getKeyAlgorithm() { return keyAlgorithm; }
    public int getKeySize() { return keySize; }
    public String getCertFingerprint() { return certFingerprint; }
    public String getPublicKeyFingerprint() { return publicKeyFingerprint; }
    public String getKeyUsage() { return keyUsage; }
    public String getExtendedKeyUsage() { return extendedKeyUsage; }
    public String getSan() { return san; }
    public boolean isCA() { return isCA; }

    public boolean isExpired() {
        if (notAfter == null) return false;
        return new Date().after(notAfter);
    }

    public boolean isNotYetValid() {
        if (notBefore == null) return false;
        return new Date().before(notBefore);
    }

    public static String sha256Fingerprint(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(data);
            return formatFingerprint(hash);
        } catch (Exception e) {
            return "N/A";
        }
    }

    public static String sha256Fingerprint(PublicKey key) {
        return sha256Fingerprint(key.getEncoded());
    }

    private static String formatFingerprint(byte[] hash) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < hash.length; i++) {
            if (i > 0) sb.append(":");
            sb.append(HexFormat.of().formatHex(new byte[]{hash[i]}).toUpperCase());
        }
        return sb.toString();
    }
}
