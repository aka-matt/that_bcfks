package com.thatbcfks.analysis;

import com.thatbcfks.analysis.model.*;
import com.thatbcfks.fips.FipsCheckEngine;

import java.util.ArrayList;
import java.util.List;

public class BcfksAnalyzer {
    private final FileInfoExtractor fileInfoExtractor = new FileInfoExtractor();
    private final KeystoreReader keystoreReader = new KeystoreReader();
    private final FipsCheckEngine fipsCheckEngine = new FipsCheckEngine();

    public AnalysisResult analyze(String filePath, char[] password) {
        FileInfoExtractor.FileInfo fileInfo = fileInfoExtractor.extract(filePath);

        if (fileInfo.error() != null) {
            return new AnalysisResult.Builder()
                .filePath(filePath)
                .readable(false)
                .errorMessage(fileInfo.error())
                .build();
        }

        KeystoreReader.ReadResult readResult = keystoreReader.read(filePath, password);

        if (readResult.error() != null) {
            return new AnalysisResult.Builder()
                .fileName(fileInfo.name())
                .filePath(filePath)
                .fileSize(fileInfo.size())
                .readable(true)
                .errorMessage(readResult.error())
                .build();
        }

        AnalysisResult.Builder builder = new AnalysisResult.Builder()
            .fileName(fileInfo.name())
            .filePath(filePath)
            .fileSize(fileInfo.size())
            .readable(true)
            .keystoreType(readResult.keystoreType())
            .isBCFKS(readResult.isBCFKS())
            .entries(readResult.entries());

        List<DetailCheck> checks = fipsCheckEngine.runAllChecks(builder.build());
        FipsStatus overallStatus = fipsCheckEngine.determineOverallStatus(checks);
        List<String> recommendations = fipsCheckEngine.generateRecommendations(checks);

        String summary = switch (overallStatus) {
            case COMPLIANT -> "All inspected items satisfy the configured FIPS validation rules.";
            case NON_COMPLIANT -> "One or more required checks failed. See details below.";
            case INCONCLUSIVE -> "The file appears structurally valid, but full FIPS compliance cannot be determined from file contents alone.";
        };

        return builder
            .overallFipsStatus(overallStatus)
            .overallSummary(summary)
            .detailChecks(checks)
            .recommendations(recommendations)
            .build();
    }
}