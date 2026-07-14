package com.thatbcfks.ui;

import com.thatbcfks.analysis.BcfksAnalyzer;
import com.thatbcfks.analysis.model.AnalysisResult;
import com.thatbcfks.export.ReportExporter;
import javafx.application.Platform;
import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import java.io.File;

public class MainWindowController {
    @FXML private TextField filePathField;
    @FXML private TextArea resultArea;
    @FXML private PasswordField passwordField;
    @FXML private ComboBox<String> exportFormatCombo;
    @FXML private Label statusLabel;

    private final BcfksAnalyzer analyzer = new BcfksAnalyzer();
    private String currentFilePath;

    @FXML
    private void initialize() {
        exportFormatCombo.getItems().addAll("TXT", "HTML", "JSON");
        exportFormatCombo.setValue("TXT");
        updateStatus("🟡 Waiting for file selection");
    }

    @FXML
    private void selectFile() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Select BCFKS File");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("BCFKS Files", "*.bcfks", "*.*"));
        File file = chooser.showOpenDialog(new Stage());
        if (file != null) {
            currentFilePath = file.getAbsolutePath();
            filePathField.setText(currentFilePath);
            updateStatus("🔍 File selected: " + file.getName());
        }
    }

    @FXML
    private void analyze() {
        if (currentFilePath == null || currentFilePath.isEmpty()) {
            updateStatus("❌ No file selected");
            return;
        }
        updateStatus("🔍 Analyzing file...");
        String password = passwordField.getText();
        char[] passwordChars = password.isEmpty() ? new char[0] : password.toCharArray();

        Thread analysisThread = new Thread(() -> {
            AnalysisResult result = analyzer.analyze(currentFilePath, passwordChars);
            Platform.runLater(() -> {
                ResultTextArea.render(resultArea, result);
                updateStatusFromResult(result);
            });
        });
        analysisThread.start();
    }

    @FXML
    private void exportReport() {
        String format = exportFormatCombo.getValue();
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Export Report");
        chooser.setInitialFileName("bcfks-report");
        String ext = format.toLowerCase();
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter(format + " Files", "*." + ext));

        File file = chooser.showSaveDialog(new Stage());
        if (file != null) {
            try {
                AnalysisResult result = analyzer.analyze(currentFilePath,
                    passwordField.getText().toCharArray());
                ReportExporter.export(result, format, file.getAbsolutePath());
                updateStatus("✅ Report exported to " + file.getName());
            } catch (Exception e) {
                updateStatus("❌ Export failed: " + e.getMessage());
            }
        }
    }

    private void updateStatus(String status) {
        statusLabel.setText(status);
    }

    private void updateStatusFromResult(AnalysisResult result) {
        if (result.getErrorMessage() != null) {
            updateStatus("❌ Failed to analyze file");
        } else {
            updateStatus("✅ Analysis completed");
        }
    }
}