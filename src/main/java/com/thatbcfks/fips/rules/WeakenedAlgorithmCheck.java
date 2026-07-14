package com.thatbcfks.fips.rules;

import com.thatbcfks.analysis.model.*;
import java.util.List;

public class WeakenedAlgorithmCheck {
    private static final String[] WEAK_SYMMETRIC = {"DES", "RC4", "RC2", "IDEA"};

    public DetailCheck check(List<EntryInfo> entries) {
        for (EntryInfo entry : entries) {
            String keyAlg = entry.getKeyAlgorithm();
            if (keyAlg == null) continue;

            String upper = keyAlg.toUpperCase();
            for (String weak : WEAK_SYMMETRIC) {
                if (upper.contains(weak)) {
                    return new DetailCheck(
                        "Weakened Algorithm Check",
                        CheckStatus.FAIL,
                        "❌ Found weak or non-FIPS-friendly algorithm: " + keyAlg,
                        "Symmetric algorithm " + weak + " is not FIPS-approved",
                        3
                    );
                }
            }
        }
        return new DetailCheck(
            "Weakened Algorithm Check",
            CheckStatus.PASS,
            "✅ No weakened algorithms detected",
            "All detected algorithms appear FIPS-friendly",
            3
        );
    }
}