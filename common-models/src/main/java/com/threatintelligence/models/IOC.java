package com.threatintelligence.models;

import jakarta.persistence.Column;
import jakarta.persistence.MappedSuperclass;

import java.time.LocalDateTime;

@MappedSuperclass
public class IOC {
    @Column(name = "value", nullable = false, length = 512)
    private String value;

    @Column(name = "type", nullable = false, length = 30)
    private String type;

    @Column(name = "source", nullable = false, length = 120)
    private String source;

    @Column(name = "timestamp")
    private LocalDateTime timestamp;

    @Column(name = "raw_report_id", length = 36)
    private String rawReportId;

    @Column(name = "context", length = 2048)
    private String context;

    @Column(name = "tags", length = 512)
    private String tags;

    @Column(name = "confidence")
    private int confidence;

    @Column(name = "status", length = 30)
    private String status;

    public IOC() {
    }

    public IOC(String value, String type, String source, LocalDateTime timestamp) {
        this(value, type, source, timestamp, null, null, null, 50, "EXTRACTED");
    }

    public IOC(
            String value,
            String type,
            String source,
            LocalDateTime timestamp,
            String rawReportId,
            String context,
            String tags,
            int confidence,
            String status
    ) {
        this.value = value;
        this.type = type;
        this.source = source;
        this.timestamp = timestamp;
        this.rawReportId = rawReportId;
        this.context = context;
        this.tags = tags;
        this.confidence = confidence;
        this.status = status;
    }

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }

    public String getType() {
        return type;
    }

    public void setType(String type) {
        this.type = type;
    }

    public String getSource() {
        return source;
    }

    public void setSource(String source) {
        this.source = source;
    }

    public LocalDateTime getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(LocalDateTime timestamp) {
        this.timestamp = timestamp;
    }

    public String getRawReportId() {
        return rawReportId;
    }

    public void setRawReportId(String rawReportId) {
        this.rawReportId = rawReportId;
    }

    public String getContext() {
        return context;
    }

    public void setContext(String context) {
        this.context = context;
    }

    public String getTags() {
        return tags;
    }

    public void setTags(String tags) {
        this.tags = tags;
    }

    public int getConfidence() {
        return confidence;
    }

    public void setConfidence(int confidence) {
        this.confidence = confidence;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }
}
