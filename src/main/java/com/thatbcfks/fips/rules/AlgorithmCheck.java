package com.thatbcfks.fips.rules;

import com.thatbcfks.analysis.model.*;
import java.util.List;

public class AlgorithmCheck {
    private static final String[] WEAK_ALGORITHMS = {"SHA1", "MD5", "MD4", "MD2", "DSA"};

    public DetailCheck check(List<EntryInfo> entries) {
        for (EntryInfo entry : entries) {
            String sigAlg = entry.getSigAlgorithm();
            if (sigAlg != null) {
                String upper = sigAlg.toUpperCase();
                for (String weak : WEAK_ALGORITHMS) {
                    if (upper.contains(weak)) {
                        return new DetailCheck(
                            "Certificate Signature Algorithm",
                            CheckStatus.FAIL,
                            "❌ Certificate uses " + sigAlg + " signature, not acceptable for FIPS",
                            "Weak signature algorithm detected: " + weak,
                            4
                        );
                    }
                }
            }
        }
        return new DetailCheck(
            "Certificate Signature Algorithm",
            CheckStatus.PASS,
            "✅ Certificate signature algorithm is acceptable",
            "No weak signature algorithms detected",
            4
        );
    }
}