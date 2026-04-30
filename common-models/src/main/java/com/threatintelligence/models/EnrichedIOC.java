package com.threatintelligence.models;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

import java.time.LocalDateTime;

@Entity
@Table(
        name = "threats",
        indexes = {
                @Index(name = "idx_threat_type_value", columnList = "type,value"),
                @Index(name = "idx_threat_score", columnList = "severity_score"),
                @Index(name = "idx_threat_last_seen", columnList = "last_seen")
        },
        uniqueConstraints = @UniqueConstraint(name = "uk_threat_type_value", columnNames = {"type", "value"})
)
public class EnrichedIOC extends IOC {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "severity_score")
    private int severityScore;

    @Column(name = "severity_level", length = 20)
    private String severityLevel;

    @Column(name = "threat_category", length = 80)
    private String threatCategory;

    @Column(name = "recommendation", length = 1024)
    private String recommendation;

    @Column(name = "score_explanation", length = 2048)
    private String scoreExplanation;

    @Column(name = "first_seen")
    private LocalDateTime firstSeen;

    @Column(name = "last_seen")
    private LocalDateTime lastSeen;

    @Column(name = "occurrence_count")
    private int occurrenceCount;

    public EnrichedIOC() {
    }

    public EnrichedIOC(String value, String type, String source, LocalDateTime timestamp, int severityScore) {
        super(value, type, source, timestamp);
        this.severityScore = severityScore;
        this.severityLevel = resolveSeverityLevel(severityScore);
        this.firstSeen = timestamp;
        this.lastSeen = timestamp;
        this.occurrenceCount = 1;
    }

    public EnrichedIOC(IOC ioc, int severityScore, String threatCategory, String recommendation, String scoreExplanation) {
        super(
                ioc.getValue(),
                ioc.getType(),
                ioc.getSource(),
                ioc.getTimestamp(),
                ioc.getRawReportId(),
                ioc.getContext(),
                ioc.getTags(),
                ioc.getConfidence(),
                "RANKED"
        );
        this.severityScore = severityScore;
        this.severityLevel = resolveSeverityLevel(severityScore);
        this.threatCategory = threatCategory;
        this.recommendation = recommendation;
        this.scoreExplanation = scoreExplanation;
        this.firstSeen = ioc.getTimestamp();
        this.lastSeen = ioc.getTimestamp();
        this.occurrenceCount = 1;
    }

    public static String resolveSeverityLevel(int score) {
        if (score >= 85) {
            return "CRITICAL";
        }
        if (score >= 70) {
            return "HIGH";
        }
        if (score >= 45) {
            return "MEDIUM";
        }
        return "LOW";
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public int getSeverityScore() {
        return severityScore;
    }

    public void setSeverityScore(int severityScore) {
        this.severityScore = severityScore;
        this.severityLevel = resolveSeverityLevel(severityScore);
    }

    public String getSeverityLevel() {
        return severityLevel;
    }

    public void setSeverityLevel(String severityLevel) {
        this.severityLevel = severityLevel;
    }

    public String getThreatCategory() {
        return threatCategory;
    }

    public void setThreatCategory(String threatCategory) {
        this.threatCategory = threatCategory;
    }

    public String getRecommendation() {
        return recommendation;
    }

    public void setRecommendation(String recommendation) {
        this.recommendation = recommendation;
    }

    public String getScoreExplanation() {
        return scoreExplanation;
    }

    public void setScoreExplanation(String scoreExplanation) {
        this.scoreExplanation = scoreExplanation;
    }

    public LocalDateTime getFirstSeen() {
        return firstSeen;
    }

    public void setFirstSeen(LocalDateTime firstSeen) {
        this.firstSeen = firstSeen;
    }

    public LocalDateTime getLastSeen() {
        return lastSeen;
    }

    public void setLastSeen(LocalDateTime lastSeen) {
        this.lastSeen = lastSeen;
    }

    public int getOccurrenceCount() {
        return occurrenceCount;
    }

    public void setOccurrenceCount(int occurrenceCount) {
        this.occurrenceCount = occurrenceCount;
    }
}
