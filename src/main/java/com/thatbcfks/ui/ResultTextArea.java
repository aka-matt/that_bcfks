package com.thatbcfks.ui;

import com.thatbcfks.analysis.model.*;
import javafx.scene.control.TextArea;
import java.text.SimpleDateFormat;
import java.util.List;

public class ResultTextArea {
    private static final SimpleDateFormat DATE_FORMAT = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");

    public static void render(TextArea textArea, AnalysisResult result) {
        StringBuilder sb = new StringBuilder();

        if (result.getErrorMessage() != null) {
            sb.append("❌ ").append(result.getErrorMessage()).append("\n");
            textArea.setText(sb.toString());
            return;
        }

        // File Information
        sb.append("📄 File Information\n");
        sb.append("   Name: ").append(nullSafe(result.getFileName())).append("\n");
        sb.append("   Path: ").append(nullSafe(result.getFilePath())).append("\n");
        sb.append("   Size: ").append(formatSize(result.getFileSize())).append("\n\n");

        // BCFKS Summary
        sb.append("📦 BCFKS Summary\n");
        sb.append(result.isBCFKS() ? "   ✅ File recognized as BCFKS keystore\n" : "   ❌ File is NOT recognized as BCFKS keystore\n");
        sb.append("   Entry count: ").append(result.getEntries() != null ? result.getEntries().size() : 0).append("\n");
        if (result.getEntries() != null && !result.getEntries().isEmpty()) {
            sb.append("   Aliases: ");
            sb.append(result.getEntries().stream().map(EntryInfo::getAlias).reduce((a, b) -> a + ", " + b).orElse("none"));
            sb.append("\n");
        }
        sb.append("\n");

        // Certificate Details
        if (result.getEntries() != null && !result.getEntries().isEmpty()) {
            sb.append("📜 Certificate Details\n");
            for (EntryInfo entry : result.getEntries()) {
                sb.append("   ─── Alias: ").append(entry.getAlias()).append(" ───\n");
                sb.append("   Type: ").append(entry.getType()).append(entry.isCA() ? " (CA Certificate)" : "").append("\n");
                sb.append("   Subject: ").append(entry.getSubject()).append("\n");
                sb.append("   Issuer: ").append(entry.getIssuer()).append("\n");
                sb.append("   Validity:\n");
                sb.append("      Not Before: ").append(formatDate(entry.getNotBefore())).append("\n");
                sb.append("      Not After:  ").append(formatDate(entry.getNotAfter())).append("\n");
                if (entry.isExpired()) {
                    sb.append("      ⚠️ Certificate is EXPIRED\n");
                } else if (entry.isNotYetValid()) {
                    sb.append("      ⚠️ Certificate is NOT YET VALID\n");
                } else {
                    sb.append("      ✅ Certificate is valid\n");
                }
                sb.append("   Signature Algorithm: ").append(entry.getSigAlgorithm()).append("\n");
                sb.append("   Public Key:\n");
                sb.append("      Algorithm: ").append(entry.getKeyAlgorithm()).append("\n");
                sb.append("      Size: ").append(entry.getKeySize()).append(" bits\n");
                sb.append("      SHA-256: ").append(fingerprint(entry.getPublicKeyFingerprint())).append("\n");
                sb.append("   Certificate SHA-256:\n      ").append(fingerprint(entry.getCertFingerprint())).append("\n");
                sb.append("   Extensions:\n");
                sb.append("      Key Usage: ").append(entry.getKeyUsage()).append("\n");
                sb.append("      Extended Key Usage: ").append(entry.getExtendedKeyUsage()).append("\n");
                sb.append("      Subject Alt Name: ").append(entry.getSan()).append("\n");
                sb.append("\n");
            }
        }

        // FIPS Overall Result
        sb.append("🛡️ FIPS Overall Result\n");
        FipsStatus status = result.getOverallFipsStatus();
        if (status == FipsStatus.COMPLIANT) {
            sb.append("   🟢 ✅ FIPS Status: COMPLIANT\n");
        } else if (status == FipsStatus.NON_COMPLIANT) {
            sb.append("   🔴 ❌ FIPS Status: NON-COMPLIANT\n");
        } else {
            sb.append("   🟡 ⚠️ FIPS Status: INCONCLUSIVE\n");
        }
        sb.append("   Reason: ").append(nullSafe(result.getOverallSummary())).append("\n\n");

        // Detailed Checks
        sb.append("🔍 Detailed Checks\n");
        List<DetailCheck> checks = result.getDetailChecks();
        if (checks != null) {
            for (DetailCheck check : checks) {
                sb.append("   ").append(check.getMessage()).append("\n");
            }
        }
        sb.append("\n");

        // Recommendations
        List<String> recs = result.getRecommendations();
        if (recs != null && !recs.isEmpty()) {
            sb.append("📜 Recommendations\n");
            for (String rec : recs) {
                sb.append("   - ").append(rec).append("\n");
            }
        }

        textArea.setText(sb.toString());
        textArea.positionCaret(0);
    }

    private static String nullSafe(String s) {
        return s != null ? s : "N/A";
    }

    private static String formatSize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format("%.1f KB", bytes / 1024.0);
        return String.format("%.1f MB", bytes / (1024.0 * 1024.0));
    }

    private static String formatDate(java.util.Date date) {
        if (date == null) return "N/A";
        return DATE_FORMAT.format(date);
    }

    private static String fingerprint(String fp) {
        if (fp == null || fp.isEmpty()) return "N/A";
        // Format fingerprint with line breaks for readability
        StringBuilder sb = new StringBuilder();
        String[] parts = fp.split(":");
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) {
                if (i % 8 == 0) {
                    sb.append("\n      ");
                } else {
                    sb.append(":");
                }
            }
            sb.append(parts[i]);
        }
        return sb.toString();
    }
}