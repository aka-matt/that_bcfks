package com.thatbcfks.fips.rules;

import com.thatbcfks.analysis.model.*;
import java.util.List;

public class KeySizeCheck {
    private static final int MIN_RSA_KEY_SIZE = 2048;
    private static final String[] ACCEPTABLE_EC_CURVES = {"P-256", "P-384", "P-521"};

    public DetailCheck check(List<EntryInfo> entries) {
        for (EntryInfo entry : entries) {
            String keyAlg = entry.getKeyAlgorithm();
            int keySize = entry.getKeySize();
            if (keyAlg == null) continue;

            if (keyAlg.contains("RSA")) {
                if (keySize < MIN_RSA_KEY_SIZE) {
                    return new DetailCheck(
                        "Key Size Check",
                        CheckStatus.FAIL,
                        "❌ RSA key size too small: " + keySize + " bits (minimum: " + MIN_RSA_KEY_SIZE + ")",
                        "RSA keys must be at least " + MIN_RSA_KEY_SIZE + " bits for FIPS compliance",
                        4
                    );
                }
            } else if (keyAlg.contains("EC") || keyAlg.contains("ECDSA")) {
                boolean acceptableCurve = false;
                for (String curve : ACCEPTABLE_EC_CURVES) {
                    if (keyAlg.contains(curve)) {
                        acceptableCurve = true;
                        break;
                    }
                }
                if (!acceptableCurve) {
                    return new DetailCheck(
                        "Key Size Check",
                        CheckStatus.FAIL,
                        "❌ EC curve not acceptable for FIPS: " + keyAlg,
                        "EC keys must use P-256, P-384, or P-521",
                        4
                    );
                }
            }
        }
        return new DetailCheck(
            "Key Size Check",
            CheckStatus.PASS,
            "✅ All key sizes are acceptable for FIPS",
            "RSA keys >= 2048 bits, EC keys use approved curves",
            4
        );
    }
}