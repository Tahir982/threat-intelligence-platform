# Threat Intelligence Platform

A Spring Boot microservices platform that ingests raw threat reports, extracts indicators of compromise, validates them, ranks their severity, stores them in MySQL, and exposes analytics through REST APIs and a dashboard.

## Architecture

```mermaid
flowchart LR
    A["REST Submit Threat<br/>ingestion-service :8081"] --> B["Kafka topic<br/>raw-threat-data"]
    B --> C["extraction-service :8082<br/>IP, domain, URL, hash parsing"]
    C --> D["Kafka topic<br/>extracted-iocs"]
    D --> E["processing-service :8083<br/>validation and normalization"]
    E --> F["Kafka topic<br/>validated-iocs"]
    F --> G["ranking-service :8084<br/>deterministic severity scoring"]
    G --> H["Kafka topic<br/>enriched-iocs"]
    H --> I["database-service :8085<br/>MySQL persistence and logs"]
    I --> J["MySQL<br/>threats, threat_logs"]
    J --> K["query-analytics-service :8086<br/>REST analytics and dashboard"]
```

## Services

| Service | Port | Responsibility |
| --- | ---: | --- |
| ingestion-service | 8081 | Accepts raw reports and publishes `raw-threat-data` |
| extraction-service | 8082 | Extracts IPs, domains, URLs, MD5, and SHA-256 indicators |
| processing-service | 8083 | Validates formats, rejects private IPs, normalizes indicators |
| ranking-service | 8084 | Assigns deterministic severity score, level, category, and recommendation |
| database-service | 8085 | Upserts enriched indicators, tracks occurrence count, writes logs |
| query-analytics-service | 8086 | Provides ranked threats, alerts, summaries, logs, and dashboard UI |

## Run Locally

Build all services:

```powershell
mvn clean package
```

Start Kafka, MySQL, and all services:

```powershell
docker compose up --build
```

Open the dashboard:

```text
http://localhost:8086/
```

Submit a sample report:

```powershell
curl -X POST http://localhost:8081/api/threats/sample
```

Submit custom data:

```powershell
curl -X POST http://localhost:8081/api/threats `
  -H "Content-Type: application/json" `
  --data-binary "@docs/sample-threat.json"
```

## Key APIs

| Method | Endpoint | Purpose |
| --- | --- | --- |
| POST | `/api/threats` | Submit raw threat report |
| POST | `/api/threats/sample` | Queue a viva/demo report |
| POST | `/api/extraction` | Directly test IOC extraction |
| POST | `/api/processing` | Directly test validation |
| POST | `/api/ranking` | Directly test scoring |
| GET | `/api/database/threats` | Read persisted threats |
| GET | `/api/database/summary` | Read persistence summary |
| GET | `/api/analytics/ranked-threats` | Read top ranked threats |
| GET | `/api/analytics/alerts` | Read high-severity alerts |
| GET | `/api/analytics/summary` | Read dashboard metrics |

## Database Schema

The database service persists:

- `threats`: indicator value, type, source, confidence, status, severity score, severity level, category, recommendation, first seen, last seen, occurrence count.
- `threat_logs`: event type, service name, threat value, message, created timestamp.

Schema reference: `database-service/src/main/resources/schema.sql`.

##  Demo Flow

1. Run `mvn clean package`.
2. Run `docker compose up --build`.
3. Open `http://localhost:8086/`.
4. Click `Submit Sample Threat` or call `POST http://localhost:8081/api/threats/sample`.
5. Refresh the dashboard and show the indicator moving into ranked threats, alerts, severity breakdown, and logs.

 