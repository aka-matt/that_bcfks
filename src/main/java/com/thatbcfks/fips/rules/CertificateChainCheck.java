package com.thatbcfks.fips.rules;

import com.thatbcfks.analysis.model.*;
import java.util.List;

public class CertificateChainCheck {

    public DetailCheck check(List<EntryInfo> entries) {
        if (entries == null || entries.isEmpty()) {
            return new DetailCheck(
                "Certificate Chain",
                CheckStatus.INFO,
                "ℹ️ No certificates found in keystore",
                "Cannot verify certificate chain",
                1
            );
        }

        int caCount = 0;
        int endEntityCount = 0;

        for (EntryInfo entry : entries) {
            if (entry.isCA()) {
                caCount++;
            } else {
                endEntityCount++;
            }
        }

        if (endEntityCount == 0 && caCount > 0) {
            return new DetailCheck(
                "Certificate Chain",
                CheckStatus.INFO,
                "ℹ️ Only CA certificate(s) found - no end-entity certificate",
                "This may be a CA/trust anchor keystore",
                2
            );
        }

        if (endEntityCount > 1 && caCount == 0) {
            return new DetailCheck(
                "Certificate Chain",
                CheckStatus.WARN,
                "⚠️ Multiple end-entity certificates but no CA certificate - may cause trust issues",
                "Consider adding the CA certificate or root certificate to establish trust chain",
                3
            );
        }

        if (caCount > 0) {
            return new DetailCheck(
                "Certificate Chain",
                CheckStatus.PASS,
                "✅ CA certificate present - trust chain can be established",
                "Found " + caCount + " CA certificate(s) and " + endEntityCount + " end-entity certificate(s)",
                3
            );
        }

        return new DetailCheck(
            "Certificate Chain",
            CheckStatus.INFO,
            "ℹ️ No CA certificate found - verify this certificate is self-signed and trusted",
            "For TLS server authentication, ensure this certificate is added to the trust store",
            2
        );
    }
}
