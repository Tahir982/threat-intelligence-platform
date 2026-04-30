# Architecture Notes

## End-to-End Flow

```text
Data Source -> Ingestion API -> Kafka -> Extraction -> Kafka -> Processing -> Kafka -> Ranking -> Kafka -> Database -> Analytics API -> Dashboard
```

## Kafka Topics

| Topic | Producer | Consumer | Payload |
| --- | --- | --- | --- |
| `raw-threat-data` | ingestion-service | extraction-service | `RawThreatReport` |
| `extracted-iocs` | extraction-service | processing-service | `IOC` |
| `validated-iocs` | processing-service | ranking-service | `IOC` |
| `enriched-iocs` | ranking-service | database-service | `EnrichedIOC` |

## Data Model

| Model | Role |
| --- | --- |
| `RawThreatReport` | Raw analyst/API submission with free-text evidence and optional structured indicators |
| `IOC` | Extracted and validated indicator with type, source, confidence, tags, status, and context |
| `EnrichedIOC` | Persisted ranked threat with score, severity, category, recommendation, and occurrence tracking |
| `ThreatEventLog` | Audit trail for database persistence events |

## Evaluation Coverage

- Real business logic: regex-based IOC extraction, validation, normalization, severity scoring.
- End-to-end flow: Kafka topics connect all services from ingestion to storage.
- API layer: every service exposes a direct REST endpoint and a health endpoint.
- Database design: `threats` and `threat_logs` tables with repositories and summary queries.
- UI: dashboard served by query-analytics-service.
- DevOps: Docker Compose includes Kafka, MySQL, and every service.
