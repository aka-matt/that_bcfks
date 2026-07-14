package com.thatbcfks.fips.rules;

import com.thatbcfks.analysis.model.*;
import java.util.List;

public class KeyUsageCheck {
    private static final String REQUIRED_FOR_TLS = "Key Encipherment";

    public DetailCheck check(List<EntryInfo> entries) {
        for (EntryInfo entry : entries) {
            if (entry.getType() != EntryType.CERTIFICATE && entry.getType() != EntryType.PRIVATE_KEY) {
                continue;
            }
            String keyUsage = entry.getKeyUsage();
            if (keyUsage == null || keyUsage.equals("Not specified") || keyUsage.equals("Unable to extract")) {
                return new DetailCheck(
                    "Key Usage",
                    CheckStatus.FAIL,
                    "❌ Key Usage extension not found - required for FIPS TLS",
                    "Certificate must have Key Usage extension with Digital Signature and Key Encipherment",
                    5
                );
            }
            if (!keyUsage.contains("Digital Signature")) {
                return new DetailCheck(
                    "Key Usage",
                    CheckStatus.FAIL,
                    "❌ Key Usage missing Digital Signature - not FIPS compliant",
                    "Key Usage must include Digital Signature for TLS authentication",
                    5
                );
            }
            if (!keyUsage.contains("Key Encipherment")) {
                return new DetailCheck(
                    "Key Usage",
                    CheckStatus.FAIL,
                    "❌ Key Usage missing Key Encipherment - not FIPS compliant",
                    "Key Usage must include Key Encipherment for RSA key exchange",
                    5
                );
            }
        }
        return new DetailCheck(
            "Key Usage",
            CheckStatus.PASS,
            "✅ Key Usage extension present with required flags",
            "Digital Signature and Key Encipherment are present",
            4
        );
    }
}
