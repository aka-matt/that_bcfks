package com.thatbcfks.analysis;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.attribute.BasicFileAttributes;

public class FileInfoExtractor {

    public record FileInfo(String name, String path, long size, long lastModified, boolean readable, String error) {}

    public FileInfo extract(String filePath) {
        File file = new File(filePath);
        if (!file.exists()) {
            return new FileInfo(null, filePath, 0, 0, false, "File not found");
        }
        if (!file.canRead()) {
            return new FileInfo(file.getName(), filePath, file.length(), file.lastModified(), false, "Cannot read file: permission denied");
        }
        if (file.length() == 0) {
            return new FileInfo(file.getName(), filePath, 0, file.lastModified(), true, "File is empty");
        }
        return new FileInfo(file.getName(), filePath, file.length(), file.lastModified(), true, null);
    }
}