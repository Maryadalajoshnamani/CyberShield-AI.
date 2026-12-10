
# CyberShield AI – Database Design

## 1. Introduction

CyberShield AI uses SQLite to store network threat detection results, security alerts, and audit events.

The database maintains three main tables:

1. detection_history
2. threat_alerts
3. audit_logs

## 2. Database Tables

### Table 1: detection_history

This table stores the results of network traffic detection.

| Column | Description |
|---|---|
| id | Unique detection ID |
| timestamp | Date and time of detection |
| sample_index | Dataset record index |
| prediction | Predicted traffic category |
| actual_label | Actual dataset category |
| confidence | Model prediction confidence |
| status | Detection status |
| severity | Threat severity |
| summary | Detection summary |
| risk_score | Calculated risk score |
| risk_level | LOW, MEDIUM or HIGH |

### Table 2: threat_alerts

This table stores automatically generated high-risk security alerts.

| Column | Description |
|---|---|
| id | Unique alert ID |
| detection_id | Related detection ID |
| timestamp | Alert creation time |
| threat_type | Detected threat category |
| risk_score | Associated risk score |
| risk_level | Alert risk level |
| alert_message | Alert description |
| status | OPEN, INVESTIGATING or RESOLVED |

### Table 3: audit_logs

This table maintains a record of important security operations.

| Column | Description |
|---|---|
| id | Unique audit event ID |
| timestamp | Event date and time |
| event_type | Type of security event |
| description | Event description |
| detection_id | Related detection ID, if available |
| alert_id | Related alert ID, if available |
| performed_by | User or system performing the action |

## 3. Entity Relationship Diagram (ER Diagram)

```mermaid
erDiagram
    DETECTION_HISTORY ||--o{ THREAT_ALERTS : generates
    DETECTION_HISTORY ||--o{ AUDIT_LOGS : records
    THREAT_ALERTS ||--o{ AUDIT_LOGS : references

    DETECTION_HISTORY {
        INTEGER id PK
        TEXT timestamp
        INTEGER sample_index
        TEXT prediction
        TEXT actual_label
        REAL confidence
        TEXT status
        TEXT severity
        TEXT summary
        REAL risk_score
        TEXT risk_level
    }

    THREAT_ALERTS {
        INTEGER id PK
        INTEGER detection_id FK
        TEXT timestamp
        TEXT threat_type
        REAL risk_score
        TEXT risk_level
        TEXT alert_message
        TEXT status
    }

    AUDIT_LOGS {
        INTEGER id PK
        TEXT timestamp
        TEXT event_type
        TEXT description
        INTEGER detection_id
        INTEGER alert_id
        TEXT performed_by
    }
```

Note: The diagram represents the logical relationships. The detection-to-alert relationship uses the detection_id foreign key. Audit log references are recorded as related IDs.

## 4. Database Relationships

### Detection History and Threat Alerts

- One detection can generate a security alert.
- An alert belongs to a detection record.
- The detection_id connects the two tables.

### Detection History and Audit Logs

- A detection can produce multiple audit events.
- Audit logs record detection-related activities.

### Threat Alerts and Audit Logs

- Alert creation and alert status changes are recorded in audit logs.
- The alert_id identifies the related alert when available.

## 5. Alert Status Management

The system supports three alert statuses:

| Status | Meaning |
|---|---|
| OPEN | Alert requires investigation |
| INVESTIGATING | Alert is being reviewed |
| RESOLVED | Alert investigation is completed |

## 6. Database Workflow

1. The Detection Agent classifies network traffic.
2. The application stores the detection result in detection_history.
3. If the risk level is HIGH, a security alert is created in threat_alerts.
4. The application records important events in audit_logs.
5. Users can review detection history and security alerts.
6. Alert statuses can be updated through the dashboard.
7. Status changes are recorded in the audit logs.

## 7. Database Summary

| Feature | Implementation |
|---|---|
| Database | SQLite |
| Detection storage | detection_history |
| Alert storage | threat_alerts |
| Audit storage | audit_logs |
| Alert management | OPEN, INVESTIGATING, RESOLVED |
| Database file | cybershield.db |

## 8. Conclusion

The SQLite database provides persistent storage for detection results, security alerts, and audit events.

It helps CyberShield AI maintain detection history, manage high-risk alerts, and track important security operations through the dashboard.
