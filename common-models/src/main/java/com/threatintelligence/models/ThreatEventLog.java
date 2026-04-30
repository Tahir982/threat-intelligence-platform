package com.threatintelligence.models;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.LocalDateTime;

@Entity
@Table(name = "threat_logs")
public class ThreatEventLog {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "event_type", nullable = false, length = 80)
    private String eventType;

    @Column(name = "service_name", nullable = false, length = 80)
    private String serviceName;

    @Column(name = "threat_value", length = 512)
    private String threatValue;

    @Column(name = "message", nullable = false, length = 2048)
    private String message;

    @Column(name = "created_at")
    private LocalDateTime createdAt;

    public ThreatEventLog() {
    }

    public ThreatEventLog(String eventType, String serviceName, String threatValue, String message) {
        this.eventType = eventType;
        this.serviceName = serviceName;
        this.threatValue = threatValue;
        this.message = message;
        this.createdAt = LocalDateTime.now();
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getEventType() {
        return eventType;
    }

    public void setEventType(String eventType) {
        this.eventType = eventType;
    }

    public String getServiceName() {
        return serviceName;
    }

    public void setServiceName(String serviceName) {
        this.serviceName = serviceName;
    }

    public String getThreatValue() {
        return threatValue;
    }

    public void setThreatValue(String threatValue) {
        this.threatValue = threatValue;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }
}
