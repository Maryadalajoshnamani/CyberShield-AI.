
# CyberShield AI – Testing and Results Report

## 1. Introduction

This document describes the functional testing performed on the CyberShield AI Agentic AI Cybersecurity Threat Detection System.

The testing verifies network traffic classification, risk scoring, threat investigation, SHAP explainability, database operations, alert management, audit logging, and dashboard functionality.

## 2. Testing Environment

| Component | Technology |
|---|---|
| Operating System | Windows |
| Programming Language | Python |
| Backend | Flask |
| Machine Learning | Random Forest |
| Explainable AI | SHAP |
| Database | SQLite |
| Frontend | HTML, CSS, JavaScript |
| Dataset | CIC-IDS2017 |
| Development Environment | Visual Studio Code |

## 3. Functional Test Cases

| Test ID | Test Scenario | Expected Result | Observed Result |
|---|---|---|---|
| TC01 | Start Flask application | Server starts successfully | Successful |
| TC02 | Check system health | Server status is displayed | Successful |
| TC03 | Load dataset summary | Dataset statistics are displayed | Successful |
| TC04 | Detect benign traffic | BENIGN prediction | Successful |
| TC05 | Detect PortScan traffic | PORTSCAN prediction | Successful |
| TC06 | Calculate risk score | Risk score and level are generated | Successful |
| TC07 | Generate investigation report | Network observations are displayed | Successful |
| TC08 | Generate SHAP explanation | Important feature contributions are displayed | Successful |
| TC09 | Save detection result | Record is stored in SQLite | Successful |
| TC10 | Generate high-risk alert | Security alert is created | Successful |
| TC11 | Update alert status | Alert status changes successfully | Successful |
| TC12 | Record audit event | Security event is stored | Successful |
| TC13 | Load detection history | Saved records are displayed | Successful |
| TC14 | Load analytics | Detection statistics are displayed | Successful |
| TC15 | Select custom sample | Selected dataset record is analyzed | Successful |

## 4. Sample Detection Results

### Test Case 1: Benign Traffic

| Parameter | Result |
|---|---|
| Dataset Sample Index | 0 |
| Actual Label | BENIGN |
| Predicted Label | BENIGN |
| Model Confidence | 100% |
| Risk Score | 0 / 100 |
| Risk Level | LOW |
| Detection Status | NORMAL TRAFFIC |

### Test Case 2: PortScan Traffic

| Parameter | Result |
|---|---|
| Dataset Sample Index | 1449 |
| Actual Label | PortScan |
| Predicted Label | PORTSCAN |
| Model Confidence | 82% |
| Risk Score | 82 / 100 |
| Risk Level | HIGH |
| Detection Status | THREAT DETECTED |

### Additional Demonstration

A later random sample produced:

| Parameter | Result |
|---|---|
| Dataset Sample Index | 118253 |
| Actual Label | PortScan |
| Predicted Label | PORTSCAN |
| Model Confidence | 100% |
| Risk Score | 100 / 100 |
| Risk Level | HIGH |
| Security Alert | Created |

## 5. Model Evaluation Results

The Random Forest model produced the following results on the current test split.

| Evaluation Metric | Result |
|---|---:|
| Accuracy | 99.99% |
| Precision | 100% |
| Recall | 99.98% |
| F1-score | 99.99% |

### Confusion Matrix

| Actual / Predicted | BENIGN | PORTSCAN |
|---|---:|---:|
| BENIGN | 24,617 | 0 |
| PORTSCAN | 4 | 18,135 |

**Important:** These metrics describe performance on the current random train-test split. They should not be interpreted as guaranteed real-world performance. Further validation using independent traffic captures and checks for duplicate records or data leakage is required.

## 6. Database Testing

The following database operations were verified:

- Detection records were saved in detection_history.
- High-risk alerts were saved in threat_alerts.
- Security operations were recorded in audit_logs.
- Alert status changes were reflected in the database.
- Detection history was displayed on the dashboard.

### Observed Dashboard Statistics

At the time of the recorded demonstration:

| Metric | Value |
|---|---:|
| Total Detections | 24 |
| Benign Detections | 16 |
| Threat Detections | 8 |
| Total Alerts | 7 |
| Total Audit Events | 19 |

These counts are from the recorded testing session and may change as additional tests are performed.

## 7. Explainability Testing

The SHAP Explainability Agent was tested with benign and PortScan samples.

The dashboard displayed:

- Explained prediction class.
- Important network traffic features.
- Feature values.
- SHAP values.
- Whether a feature increased or decreased the explained-class model output.

SHAP provides insight into model predictions; it does not independently confirm malicious activity.

## 8. Alert Management Testing

The alert management functionality was tested with high-risk detections.

The application supports:

| Alert Status | Description |
|---|---|
| OPEN | Alert requires investigation |
| INVESTIGATING | Alert is under review |
| RESOLVED | Alert has been resolved |

Alert status changes are also recorded in the security audit logs.

## 9. Testing Conclusion

The functional testing demonstrated that the major CyberShield AI components work together.

The system successfully performed network traffic classification, risk scoring, investigation reporting, SHAP explainability, database storage, high-risk alert generation, audit logging, and dashboard visualization.

Further independent model validation and security testing are recommended before production deployment.

---

**Project Name:** CyberShield AI

**Project Type:** Machine Learning and Agentic AI-based Cybersecurity Project

**Dataset:** CIC-IDS2017
