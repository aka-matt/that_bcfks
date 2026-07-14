package com.thatbcfks.fips.rules;

import com.thatbcfks.analysis.model.*;
import java.util.List;

public class ExtendedKeyUsageCheck {
    private static final String TLS_WEB_SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
    private static final String TLS_WEB_SERVER_AUTH_NAME = "TLS Web Server Authentication";

    public DetailCheck check(List<EntryInfo> entries) {
        for (EntryInfo entry : entries) {
            if (entry.getType() != EntryType.CERTIFICATE && entry.getType() != EntryType.PRIVATE_KEY) {
                continue;
            }
            String eku = entry.getExtendedKeyUsage();
            if (eku == null || eku.equals("Not specified") || eku.equals("Unable to extract")) {
                return new DetailCheck(
                    "Extended Key Usage",
                    CheckStatus.FAIL,
                    "❌ Extended Key Usage extension not found - required for FIPS TLS",
                    "Certificate must have Extended Key Usage with TLS Web Server Authentication (1.3.6.1.5.5.7.3.1)",
                    5
                );
            }
            if (!eku.contains(TLS_WEB_SERVER_AUTH) && !eku.contains(TLS_WEB_SERVER_AUTH_NAME)) {
                return new DetailCheck(
                    "Extended Key Usage",
                    CheckStatus.FAIL,
                    "❌ Extended Key Usage missing TLS Web Server Authentication - not FIPS compliant",
                    "Extended Key Usage must include 1.3.6.1.5.5.7.3.1 (TLS Web Server Authentication)",
                    5
                );
            }
        }
        return new DetailCheck(
            "Extended Key Usage",
            CheckStatus.PASS,
            "✅ Extended Key Usage contains TLS Web Server Authentication",
            "All required OIDs are present",
            4
        );
    }
}
