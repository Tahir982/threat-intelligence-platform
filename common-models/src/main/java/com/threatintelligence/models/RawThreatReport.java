package com.threatintelligence.models;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;
import java.util.UUID;

public class RawThreatReport {
    private String reportId;
    private String source;
    private String title;
    private String description;
    private String rawText;
    private String severityHint;
    private String reporter;
    private LocalDateTime observedAt;
    private List<String> tags = new ArrayList<>();
    private Map<String, String> indicators = new LinkedHashMap<>();
    private Map<String, Object> attributes = new LinkedHashMap<>();

    public RawThreatReport() {
    }

    public RawThreatReport(String source, String title, String description, String rawText, String severityHint) {
        this.source = source;
        this.title = title;
        this.description = description;
        this.rawText = rawText;
        this.severityHint = severityHint;
    }

    public void prepareForSubmission() {
        if (reportId == null || reportId.isBlank()) {
            reportId = UUID.randomUUID().toString();
        }
        if (source == null || source.isBlank()) {
            source = "manual";
        }
        if (observedAt == null) {
            observedAt = LocalDateTime.now();
        }
    }

    public String collectEvidenceText() {
        StringJoiner joiner = new StringJoiner(" ");
        addIfPresent(joiner, title);
        addIfPresent(joiner, description);
        addIfPresent(joiner, rawText);
        indicators.forEach((key, value) -> addIfPresent(joiner, value));
        attributes.forEach((key, value) -> addIfPresent(joiner, value == null ? null : String.valueOf(value)));
        return joiner.toString();
    }

    private void addIfPresent(StringJoiner joiner, String value) {
        if (value != null && !value.isBlank()) {
            joiner.add(value);
        }
    }

    public String getReportId() {
        return reportId;
    }

    public void setReportId(String reportId) {
        this.reportId = reportId;
    }

    public String getSource() {
        return source;
    }

    public void setSource(String source) {
        this.source = source;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public String getRawText() {
        return rawText;
    }

    public void setRawText(String rawText) {
        this.rawText = rawText;
    }

    public String getSeverityHint() {
        return severityHint;
    }

    public void setSeverityHint(String severityHint) {
        this.severityHint = severityHint;
    }

    public String getReporter() {
        return reporter;
    }

    public void setReporter(String reporter) {
        this.reporter = reporter;
    }

    public LocalDateTime getObservedAt() {
        return observedAt;
    }

    public void setObservedAt(LocalDateTime observedAt) {
        this.observedAt = observedAt;
    }

    public List<String> getTags() {
        return tags;
    }

    public void setTags(List<String> tags) {
        this.tags = tags == null ? new ArrayList<>() : tags;
    }

    public Map<String, String> getIndicators() {
        return indicators;
    }

    public void setIndicators(Map<String, String> indicators) {
        this.indicators = indicators == null ? new LinkedHashMap<>() : indicators;
    }

    public Map<String, Object> getAttributes() {
        return attributes;
    }

    public void setAttributes(Map<String, Object> attributes) {
        this.attributes = attributes == null ? new LinkedHashMap<>() : attributes;
    }
}
