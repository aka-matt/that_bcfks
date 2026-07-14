package com.thatbcfks.analysis.model;

public class DetailCheck {
    private final String checkName;
    private final CheckStatus status;
    private final String message;
    private final String reason;
    private final int severity;

    public DetailCheck(String checkName, CheckStatus status, String message, String reason, int severity) {
        this.checkName = checkName;
        this.status = status;
        this.message = message;
        this.reason = reason;
        this.severity = severity;
    }

    public String getCheckName() { return checkName; }
    public CheckStatus getStatus() { return status; }
    public String getMessage() { return message; }
    public String getReason() { return reason; }
    public int getSeverity() { return severity; }
}
