package com.thatbcfks.analysis.model;

import java.util.List;

public class AnalysisResult {
    private final String fileName;
    private final String filePath;
    private final long fileSize;
    private final boolean readable;
    private final String keystoreType;
    private final boolean isBCFKS;
    private final FipsStatus overallFipsStatus;
    private final String overallSummary;
    private final List<DetailCheck> detailChecks;
    private final List<String> recommendations;
    private final List<String> warnings;
    private final List<EntryInfo> entries;
    private final String errorMessage;

    private AnalysisResult(Builder builder) {
        this.fileName = builder.fileName;
        this.filePath = builder.filePath;
        this.fileSize = builder.fileSize;
        this.readable = builder.readable;
        this.keystoreType = builder.keystoreType;
        this.isBCFKS = builder.isBCFKS;
        this.overallFipsStatus = builder.overallFipsStatus;
        this.overallSummary = builder.overallSummary;
        this.detailChecks = builder.detailChecks;
        this.recommendations = builder.recommendations;
        this.warnings = builder.warnings;
        this.entries = builder.entries;
        this.errorMessage = builder.errorMessage;
    }

    public static class Builder {
        private String fileName;
        private String filePath;
        private long fileSize;
        private boolean readable;
        private String keystoreType;
        private boolean isBCFKS;
        private FipsStatus overallFipsStatus;
        private String overallSummary;
        private List<DetailCheck> detailChecks;
        private List<String> recommendations;
        private List<String> warnings;
        private List<EntryInfo> entries;
        private String errorMessage;

        public Builder fileName(String v) { this.fileName = v; return this; }
        public Builder filePath(String v) { this.filePath = v; return this; }
        public Builder fileSize(long v) { this.fileSize = v; return this; }
        public Builder readable(boolean v) { this.readable = v; return this; }
        public Builder keystoreType(String v) { this.keystoreType = v; return this; }
        public Builder isBCFKS(boolean v) { this.isBCFKS = v; return this; }
        public Builder overallFipsStatus(FipsStatus v) { this.overallFipsStatus = v; return this; }
        public Builder overallSummary(String v) { this.overallSummary = v; return this; }
        public Builder detailChecks(List<DetailCheck> v) { this.detailChecks = v; return this; }
        public Builder recommendations(List<String> v) { this.recommendations = v; return this; }
        public Builder warnings(List<String> v) { this.warnings = v; return this; }
        public Builder entries(List<EntryInfo> v) { this.entries = v; return this; }
        public Builder errorMessage(String v) { this.errorMessage = v; return this; }

        public AnalysisResult build() { return new AnalysisResult(this); }
    }

    public String getFileName() { return fileName; }
    public String getFilePath() { return filePath; }
    public long getFileSize() { return fileSize; }
    public boolean isReadable() { return readable; }
    public String getKeystoreType() { return keystoreType; }
    public boolean isBCFKS() { return isBCFKS; }
    public FipsStatus getOverallFipsStatus() { return overallFipsStatus; }
    public String getOverallSummary() { return overallSummary; }
    public List<DetailCheck> getDetailChecks() { return detailChecks; }
    public List<String> getRecommendations() { return recommendations; }
    public List<String> getWarnings() { return warnings; }
    public List<EntryInfo> getEntries() { return entries; }
    public String getErrorMessage() { return errorMessage; }
}
