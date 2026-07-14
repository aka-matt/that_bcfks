package com.thatbcfks.export;

import com.thatbcfks.analysis.model.*;
import java.io.*;
import java.nio.file.Files;
import java.util.List;

public class ReportExporter {

    public static void export(AnalysisResult result, String format, String filePath) throws IOException {
        String content = switch (format.toUpperCase()) {
            case "HTML" -> toHtml(result);
            case "JSON" -> toJson(result);
            default -> toTxt(result);
        };
        Files.writeString(new File(filePath).toPath(), content);
    }

    private static String toTxt(AnalysisResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== that_bcfks Analysis Report ===\n\n");

        sb.append("📄 File Information\n");
        sb.append("Name: ").append(nullSafe(result.getFileName())).append("\n");
        sb.append("Path: ").append(nullSafe(result.getFilePath())).append("\n");
        sb.append("Size: ").append(formatSize(result.getFileSize())).append("\n\n");

        sb.append("📦 BCFKS Summary\n");
        sb.append(result.isBCFKS() ? "Status: Valid BCFKS keystore\n" : "Status: NOT a BCFKS keystore\n");
        sb.append("Entry count: ").append(countEntries(result)).append("\n\n");

        sb.append("🛡️ FIPS Overall Result\n");
        FipsStatus status = result.getOverallFipsStatus();
        sb.append("Status: ").append(switch (status) {
            case COMPLIANT -> "COMPLIANT";
            case NON_COMPLIANT -> "NON-COMPLIANT";
            case INCONCLUSIVE -> "INCONCLUSIVE";
        }).append("\n");
        sb.append("Summary: ").append(nullSafe(result.getOverallSummary())).append("\n\n");

        sb.append("🔍 Detailed Checks\n");
        List<DetailCheck> checks = result.getDetailChecks();
        if (checks != null) {
            for (DetailCheck check : checks) {
                sb.append("  [").append(check.getStatus().name()).append("] ");
                sb.append(check.getCheckName()).append(": ");
                sb.append(check.getMessage()).append("\n");
            }
        }
        return sb.toString();
    }

    private static String toHtml(AnalysisResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html>\n<html><head><meta charset=\"UTF-8\"><title>that_bcfks Report</title>");
        sb.append("<style>body{font-family:monospace;padding:20px;} .pass{color:green;} .fail{color:red;} .warn{color:orange;} .info{color:#666;}</style>");
        sb.append("</head><body>\n");
        sb.append("<h1>that_bcfks Analysis Report</h1>\n");

        sb.append("<h2>📄 File Information</h2>\n");
        sb.append("<p class=\"info\">Name: ").append(esc(nullSafe(result.getFileName()))).append("</p>\n");
        sb.append("<p class=\"info\">Path: ").append(esc(nullSafe(result.getFilePath()))).append("</p>\n");
        sb.append("<p class=\"info\">Size: ").append(formatSize(result.getFileSize())).append("</p>\n");

        sb.append("<h2>🛡️ FIPS Result: ");
        FipsStatus status = result.getOverallFipsStatus();
        String statusClass = switch (status) {
            case COMPLIANT -> "pass";
            case NON_COMPLIANT -> "fail";
            case INCONCLUSIVE -> "warn";
        };
        sb.append("<span class=\"").append(statusClass).append("\">").append(status.name()).append("</span></h2>\n");

        sb.append("<h2>🔍 Detailed Checks</h2><ul>\n");
        List<DetailCheck> checks = result.getDetailChecks();
        if (checks != null) {
            for (DetailCheck check : checks) {
                sb.append("<li class=\"").append(check.getStatus().name().toLowerCase()).append("\">");
                sb.append(esc(check.getMessage())).append("</li>\n");
            }
        }
        sb.append("</ul>\n</body></html>");
        return sb.toString();
    }

    private static String toJson(AnalysisResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"fileName\": \"").append(esc(nullSafe(result.getFileName()))).append("\",\n");
        sb.append("  \"filePath\": \"").append(esc(nullSafe(result.getFilePath()))).append("\",\n");
        sb.append("  \"fileSize\": ").append(result.getFileSize()).append(",\n");
        sb.append("  \"isBCFKS\": ").append(result.isBCFKS()).append(",\n");
        sb.append("  \"fipsStatus\": \"").append(result.getOverallFipsStatus().name()).append("\",\n");
        sb.append("  \"detailChecks\": [\n");
        List<DetailCheck> checks = result.getDetailChecks();
        if (checks != null) {
            for (int i = 0; i < checks.size(); i++) {
                DetailCheck c = checks.get(i);
                sb.append("    {\"checkName\":\"").append(esc(c.getCheckName())).append("\",");
                sb.append("\"status\":\"").append(c.getStatus().name()).append("\",");
                sb.append("\"message\":\"").append(esc(c.getMessage())).append("\"}");
                if (i < checks.size() - 1) sb.append(",");
                sb.append("\n");
            }
        }
        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    private static String nullSafe(String s) { return s != null ? s : "N/A"; }
    private static String formatSize(long b) {
        if (b < 1024) return b + " B";
        if (b < 1024*1024) return String.format("%.1f KB", b/1024.0);
        return String.format("%.1f MB", b/(1024.0*1024.0));
    }
    private static String esc(String s) { return s.replace("\\","\\\\").replace("\"","\\\"").replace("\n","\\n"); }
    private static int countEntries(AnalysisResult r) {
        return r.getEntries() != null ? r.getEntries().size() : 0;
    }
}
