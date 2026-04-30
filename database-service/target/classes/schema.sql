CREATE TABLE IF NOT EXISTS threats (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    value VARCHAR(512) NOT NULL,
    type VARCHAR(30) NOT NULL,
    source VARCHAR(120) NOT NULL,
    timestamp DATETIME,
    raw_report_id VARCHAR(36),
    context VARCHAR(2048),
    tags VARCHAR(512),
    confidence INT,
    status VARCHAR(30),
    severity_score INT NOT NULL,
    severity_level VARCHAR(20),
    threat_category VARCHAR(80),
    recommendation VARCHAR(1024),
    score_explanation VARCHAR(2048),
    first_seen DATETIME,
    last_seen DATETIME,
    occurrence_count INT NOT NULL DEFAULT 1,
    CONSTRAINT uk_threat_type_value UNIQUE (type, value)
);

CREATE INDEX idx_threat_type_value ON threats (type, value);
CREATE INDEX idx_threat_score ON threats (severity_score);
CREATE INDEX idx_threat_last_seen ON threats (last_seen);

CREATE TABLE IF NOT EXISTS threat_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    event_type VARCHAR(80) NOT NULL,
    service_name VARCHAR(80) NOT NULL,
    threat_value VARCHAR(512),
    message VARCHAR(2048) NOT NULL,
    created_at DATETIME
);
