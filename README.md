
# CyberShield AI
## Agentic AI Cybersecurity Threat Detection System

CyberShield AI is a machine-learning-based network intrusion detection system designed to identify suspicious network traffic, investigate potential threats, calculate risk scores, and explain model predictions.

The system uses a Random Forest classifier trained on the CIC-IDS2017 dataset and provides an interactive web dashboard built with Flask, HTML, CSS, and JavaScript.

---

## 1. Project Objectives

- Detect benign and potentially malicious network traffic.
- Identify PortScan activity using a machine learning model.
- Investigate detected network traffic using an investigation agent.
- Calculate risk scores and classify threat severity.
- Explain model predictions using SHAP.
- Generate security alerts for high-risk detections.
- Store detection history and security events in SQLite.
- Display detection results and analytics through a web dashboard.

---

## 2. Technologies Used

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Machine Learning | Scikit-learn |
| ML Algorithm | Random Forest Classifier |
| Explainable AI | SHAP |
| Data Processing | Pandas, NumPy |
| Backend | Flask |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Data Visualization | Matplotlib, Seaborn, JavaScript charts |
| Model Storage | Joblib |
| Dataset | CIC-IDS2017 |

---

## 3. Dataset

**Dataset:** CIC-IDS2017

The project uses network traffic records from the CIC-IDS2017 dataset.

The current implementation uses two traffic categories:

- BENIGN – Normal network traffic.
- PortScan – Network traffic associated with port scanning activity.

### Dataset Summary

| Category | Records |
|---|---:|
| Total Records | 213,777 |
| Benign | 123,083 |
| PortScan | 90,694 |

The labels are mapped as follows:

- BENIGN = 0
- PortScan = 1

---

## 4. Machine Learning Model

The system uses a Random Forest Classifier to classify network traffic.

### Model Configuration

- Algorithm: Random Forest
- Number of estimators: 100
- Random state: 42
- Class weight: Balanced
- Train-test split: 80:20
- Stratified sampling: Enabled

### Model Evaluation

The current test split produced the following results:

| Metric | Result |
|---|---:|
| Accuracy | 99.99% |
| Precision | 100% |
| Recall | 99.98% |
| F1-score | 99.99% |

**Note:** These are results from the current dataset split. They do not guarantee equivalent performance on unseen real-world network traffic. Independent validation and leakage checks are required before making production performance claims.

---

## 5. Agent Architecture

CyberShield AI uses four specialized software agents.

### 1. Detection Agent

- Loads the trained Random Forest model.
- Accepts network traffic features.
- Predicts whether traffic is BENIGN or PORTSCAN.
- Returns the prediction and confidence score.

### 2. Risk Scoring Agent

- Receives the detection prediction and confidence.
- Calculates a risk score from 0 to 100.
- Assigns a risk level.

Risk levels:

- LOW: Below 30
- MEDIUM: 30 to below 70
- HIGH: 70 to 100

### 3. Investigation Agent

- Examines selected network traffic features.
- Analyzes packet counts, flow duration, throughput, flags, and destination port.
- Generates observations and a threat investigation summary.
- Provides security recommendations.

### 4. Explainability Agent

- Uses SHAP to explain model predictions.
- Identifies important network traffic features.
- Displays positive and negative feature contributions.
- Helps users understand why the model made a prediction.

---

## 6. System Workflow

1. Network traffic records are loaded from the dataset.
2. Data preprocessing prepares the model features and labels.
3. The trained Random Forest model predicts the traffic category.
4. The Detection Agent returns the prediction and confidence.
5. The Risk Scoring Agent calculates the risk score.
6. The Investigation Agent analyzes network traffic characteristics.
7. The Explainability Agent generates SHAP explanations.
8. High-risk detections generate security alerts.
9. Detection results, alerts, and audit events are stored in SQLite.
10. The Flask dashboard displays the results and analytics.

---

## 7. Project Structure

```text
Cybersecurity-Threat-Detection/
│
├── agents/
│   ├── detection_agent.py
│   ├── investigation_agent.py
│   ├── risk_scoring_agent.py
│   └── explainability_agent.py
│
├── data/
│   ├── raw/
│   │   └── network_traffic.csv
│   ├── processed/
│   │   ├── features.csv
│   │   └── labels.csv
│   └── data_preprocessing.py
│
├── models/
│   ├── train_model.py
│   └── cybersecurity_model.pkl
│
├── templates/
│   └── index.html
│
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── dashboard.js
│
├── database.py
├── audit_logger.py
├── app.py
├── cybershield.db
└── README.md
```

---

## 8. Dashboard Features

The CyberShield AI dashboard provides:

- Security overview and dataset statistics.
- Network traffic detection.
- Random, benign, PortScan, and custom sample selection.
- AI investigation reports.
- SHAP explainability reports.
- Risk scoring and severity classification.
- Automatic high-risk security alerts.
- Alert investigation and resolution management.
- Security audit logs.
- Detection history.
- Threat analytics and charts.
- System health status.

---

## 9. Database Design

The application uses SQLite.

### Detection History

Stores:
- Detection ID
- Timestamp
- Dataset sample index
- Prediction
- Actual label
- Confidence
- Severity
- Risk score
- Risk level
- Detection status

### Threat Alerts

Stores:
- Alert ID
- Related detection ID
- Timestamp
- Threat type
- Risk score
- Risk level
- Alert message
- Alert status

### Audit Logs

Stores:
- Audit ID
- Timestamp
- Event type
- Description
- Detection ID
- Alert ID
- Performed by

---

## 10. Installation and Execution

### Prerequisites

- Python 3.10 or compatible version
- Visual Studio Code
- pip

### Step 1: Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd Cybersecurity-Threat-Detection
```

### Step 2: Create a virtual environment

```bash
python -m venv .venv
```

### Step 3: Install dependencies

```bash
pip install flask pandas numpy scikit-learn matplotlib seaborn joblib shap
```

### Step 4: Run the application

On Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe app.py
```

### Step 5: Open the dashboard

Open the following address in your browser:

```text
http://127.0.0.1:5000/
```

---

## 11. API Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | GET | Open dashboard |
| `/health` | GET | Check system status |
| `/dataset-summary` | GET | View dataset statistics |
| `/demo-detect` | POST | Run threat detection |
| `/detection-history` | GET | View saved detections |
| `/analytics` | GET | View detection analytics |
| `/alerts` | GET | View threat alerts |
| `/alerts/<alert_id>/status` | PUT | Update alert status |
| `/audit-logs` | GET | View security audit logs |

---

## 12. Testing Results

The application has been tested with benign and PortScan dataset samples.

Example results:

| Sample | Prediction | Risk Level |
|---|---|---|
| 0 | BENIGN | LOW |
| 1449 | PORTSCAN | HIGH |

The application successfully demonstrated:

- Network traffic classification.
- Risk score calculation.
- Threat investigation.
- SHAP-based explainability.
- Database record creation.
- High-risk alert generation.
- Alert status updates.
- Audit event recording.
- Dashboard analytics.

These are functional demonstration results using the selected dataset samples, not proof of production-level security effectiveness.

---

## 13. Future Enhancements

- Support additional intrusion categories.
- Validate using independent network traffic captures.
- Integrate live network traffic monitoring.
- Add authentication and role-based access control.
- Add email or SMS security notifications.
- Improve investigation using threat intelligence sources.
- Introduce controlled automated response workflows.
- Deploy the application to a secure cloud environment.

---

## 14. Conclusion

CyberShield AI demonstrates how machine learning, explainable AI, specialized agent workflows, and web technologies can be combined to build a network intrusion detection dashboard.

The system classifies network traffic, investigates potential threats, calculates risk scores, explains predictions, manages alerts, and maintains security audit records.

**Project Name:** CyberShield AI  
**Project Type:** Machine Learning and Agentic AI-based Cybersecurity Project  
**Dataset:** CIC-IDS2017
