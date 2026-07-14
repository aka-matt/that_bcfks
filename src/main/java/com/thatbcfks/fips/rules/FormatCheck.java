package com.thatbcfks.fips.rules;

import com.thatbcfks.analysis.model.*;
import java.util.List;

public class FormatCheck {
    public DetailCheck check(boolean isBCFKS, String keystoreType) {
        if (isBCFKS) {
            return new DetailCheck(
                "BCFKS Format",
                CheckStatus.PASS,
                "✅ File format is BCFKS",
                "File is recognized as a valid BCFKS keystore",
                5
            );
        } else {
            return new DetailCheck(
                "BCFKS Format",
                CheckStatus.FAIL,
                "❌ File is not recognized as a valid BCFKS keystore",
                "Keystore type: " + keystoreType + " (expected BCFKS)",
                5
            );
        }
    }
}