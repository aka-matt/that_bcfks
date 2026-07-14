package com.thatbcfks.fips.rules;

import com.thatbcfks.analysis.model.*;
import java.util.List;

public class SanCheck {

    public DetailCheck check(List<EntryInfo> entries) {
        for (EntryInfo entry : entries) {
            if (entry.getType() != EntryType.CERTIFICATE && entry.getType() != EntryType.PRIVATE_KEY) {
                continue;
            }
            String san = entry.getSan();
            if (san == null || san.equals("Not present") || san.equals("Unable to extract")) {
                return new DetailCheck(
                    "Subject Alternative Name",
                    CheckStatus.FAIL,
                    "❌ Subject Alternative Name (SAN) is missing - modern TLS libraries reject CN-only certificates",
                    "Certificate must include SAN extension with DNS name or IP address for TLS server authentication",
                    4
                );
            }
        }
        return new DetailCheck(
            "Subject Alternative Name",
            CheckStatus.PASS,
            "✅ Subject Alternative Name present",
            "SAN extension is configured",
            3
        );
    }
}
