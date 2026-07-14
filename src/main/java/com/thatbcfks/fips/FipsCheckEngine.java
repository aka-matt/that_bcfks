package com.thatbcfks.fips;

import com.thatbcfks.analysis.model.*;
import com.thatbcfks.fips.rules.*;

import java.util.ArrayList;
import java.util.List;

public class FipsCheckEngine {
    private final FormatCheck formatCheck = new FormatCheck();
    private final AlgorithmCheck algorithmCheck = new AlgorithmCheck();
    private final KeySizeCheck keySizeCheck = new KeySizeCheck();
    private final WeakenedAlgorithmCheck weakenedAlgorithmCheck = new WeakenedAlgorithmCheck();
    private final KeyUsageCheck keyUsageCheck = new KeyUsageCheck();
    private final ExtendedKeyUsageCheck extendedKeyUsageCheck = new ExtendedKeyUsageCheck();
    private final SanCheck sanCheck = new SanCheck();
    private final CertificateChainCheck certificateChainCheck = new CertificateChainCheck();

    public List<DetailCheck> runAllChecks(AnalysisResult result) {
        List<DetailCheck> checks = new ArrayList<>();
        checks.add(formatCheck.check(result.isBCFKS(), result.getKeystoreType()));
        if (result.getEntries() != null && !result.getEntries().isEmpty()) {
            checks.add(algorithmCheck.check(result.getEntries()));
            checks.add(keySizeCheck.check(result.getEntries()));
            checks.add(weakenedAlgorithmCheck.check(result.getEntries()));
            checks.add(keyUsageCheck.check(result.getEntries()));
            checks.add(extendedKeyUsageCheck.check(result.getEntries()));
            checks.add(sanCheck.check(result.getEntries()));
            checks.add(certificateChainCheck.check(result.getEntries()));
        }
        return checks;
    }

    public FipsStatus determineOverallStatus(List<DetailCheck> checks) {
        boolean hasFail = checks.stream().anyMatch(c -> c.getStatus() == CheckStatus.FAIL);
        if (hasFail) return FipsStatus.NON_COMPLIANT;

        boolean hasWarn = checks.stream().anyMatch(c -> c.getStatus() == CheckStatus.WARN);
        if (hasWarn) return FipsStatus.INCONCLUSIVE;

        return FipsStatus.COMPLIANT;
    }

    public List<String> generateRecommendations(List<DetailCheck> checks) {
        List<String> recs = new ArrayList<>();
        for (DetailCheck check : checks) {
            if (check.getStatus() == CheckStatus.FAIL) {
                switch (check.getCheckName()) {
                    case "Key Size Check" -> recs.add("Replace key with RSA 2048 or higher, or use an approved EC curve");
                    case "Certificate Signature Algorithm" -> recs.add("Re-generate certificate using SHA-256 or stronger with RSA or ECDSA");
                    case "Weakened Algorithm Check" -> recs.add("Remove or replace weak symmetric keys");
                    case "Key Usage" -> recs.add("Re-generate certificate with Key Usage extension including Digital Signature and Key Encipherment");
                    case "Extended Key Usage" -> recs.add("Add Extended Key Usage extension with TLS Web Server Authentication (1.3.6.1.5.5.7.3.1)");
                    case "Subject Alternative Name" -> recs.add("Add Subject Alternative Name extension with DNS name or IP address for the server");
                }
            }
        }
        return recs;
    }
}