
# CyberShield AI – System Architecture

## Agentic AI Cybersecurity Threat Detection System

### 1. System Architecture Diagram

```mermaid
flowchart TD
    A["CIC-IDS2017 Dataset"] --> B["Data Preprocessing"]

    B --> C["Processed Features and Labels"]

    C --> D["Random Forest Model"]

    D --> E["Detection Agent"]

    E --> F["Risk Scoring Agent"]
    E --> G["Investigation Agent"]
    E --> H["Explainability Agent"]

    F --> I["Risk Score and Risk Level"]
    G --> J["Threat Investigation Report"]
    H --> K["SHAP Feature Explanations"]

    I --> L["Flask Backend"]
    J --> L
    K --> L

    L --> M["SQLite Database"]
    L --> N["Threat Alert Management"]
    L --> O["Security Audit Logger"]

    M --> P["CyberShield AI Dashboard"]
    N --> P
    O --> P

    P --> Q["Detection History"]
    P --> R["Threat Analytics"]
    P --> S["Security Alerts"]
    P --> T["SHAP Explainability Reports"]
```

---

### 2. Architecture Components

**1. Dataset Layer**

- Uses the CIC-IDS2017 dataset.
- Contains benign and PortScan network traffic records.
- Provides input data for model training and testing.

**2. Data Preprocessing Layer**

- Loads network traffic data.
- Separates features and labels.
- Prepares the processed data for machine learning.

**3. Machine Learning Layer**

- Uses a trained Random Forest Classifier.
- Predicts BENIGN or PORTSCAN traffic.
- Generates prediction confidence.

**4. Agent Layer**

The system contains four specialized agents.

- Detection Agent: Classifies network traffic.
- Risk Scoring Agent: Calculates risk scores and severity levels.
- Investigation Agent: Analyzes network traffic features and generates investigation reports.
- Explainability Agent: Uses SHAP to explain model predictions.

**5. Backend Layer**

- Developed using Python and Flask.
- Connects the agents with the dashboard.
- Handles detection requests and API responses.

**6. Database Layer**

- Uses SQLite.
- Stores detection history.
- Stores security alerts.
- Maintains audit logs.

**7. Frontend Layer**

- Developed using HTML, CSS, and JavaScript.
- Displays detection results.
- Shows investigation reports and SHAP explanations.
- Provides alert management and analytics.

---

### 3. Data Flow

1. Network traffic data is loaded from CIC-IDS2017.
2. Data preprocessing prepares the features.
3. The Random Forest model predicts the traffic category.
4. The Detection Agent returns the prediction.
5. The Risk Scoring Agent calculates the risk score.
6. The Investigation Agent analyzes network characteristics.
7. The Explainability Agent generates SHAP explanations.
8. The Flask backend collects the results.
9. High-risk detections generate security alerts.
10. Results are stored in the SQLite database.
11. The dashboard displays detection results, alerts, and analytics.

---

### 4. Architecture Summary

CyberShield AI combines machine learning, explainable AI, specialized agent workflows, database management, and web technologies to demonstrate network intrusion detection and security monitoring.

**Project Name:** CyberShield AI

**Model:** Random Forest Classifier

**Dataset:** CIC-IDS2017

**Backend:** Python Flask

**Frontend:** HTML, CSS, JavaScript

**Database:** SQLite

**Explainable AI:** SHAP
