
# CyberShield AI – Agent Workflow

## 1. Overview

CyberShield AI uses four specialized Python agents to process network traffic, identify potential threats, calculate risk, investigate suspicious activity, and explain machine learning predictions.

## 2. Agent Workflow Diagram

```mermaid
flowchart TD
    A["User selects network sample"] --> B["Flask receives detection request"]

    B --> C["Detection Agent"]
    C --> D["Load Random Forest Model"]
    D --> E["Predict BENIGN or PORTSCAN"]

    E --> F["Calculate Prediction Confidence"]

    F --> G["Risk Scoring Agent"]
    F --> H["Investigation Agent"]
    F --> I["Explainability Agent"]

    G --> J["Calculate Risk Score"]
    J --> K["Assign LOW, MEDIUM or HIGH"]

    H --> L["Analyze Network Features"]
    L --> M["Generate Investigation Report"]

    I --> N["Calculate SHAP Contributions"]
    N --> O["Identify Important Features"]

    K --> P["Flask Collects Agent Results"]
    M --> P
    O --> P

    P --> Q{"Is Risk Level HIGH?"}

    Q -->|Yes| R["Create Security Alert"]
    Q -->|No| S["Continue Without High-Risk Alert"]

    R --> T["Save Detection and Alert"]
    S --> U["Save Detection"]

    T --> V["Record Audit Event"]
    U --> V

    V --> W["Display Results on Dashboard"]
```

## 3. Agent Responsibilities

### Detection Agent

**Input:** Processed network traffic features.

**Processing:**
- Loads the trained Random Forest model.
- Predicts the traffic category.
- Calculates prediction confidence.

**Output:** Prediction label and confidence score.

### Risk Scoring Agent

**Input:** Prediction label and confidence score.

**Processing:**
- Calculates a risk score.
- Assigns a risk level.

**Output:** Risk score and severity classification.

### Investigation Agent

**Input:** Prediction and selected network traffic features.

**Processing:**
- Examines packet counts.
- Analyzes flow duration and throughput.
- Reviews network flags and destination-port information.
- Generates observations and recommendations.

**Output:** Investigation report.

### Explainability Agent

**Input:** Trained model and selected network traffic sample.

**Processing:**
- Uses SHAP to explain the model output.
- Identifies important feature contributions.
- Shows features that increase or decrease the predicted-class output.

**Output:** SHAP explainability report.

## 4. Risk Classification

| Risk Score | Risk Level |
|---|---|
| Below 30 | LOW |
| 30 to below 70 | MEDIUM |
| 70 to 100 | HIGH |

High-risk detections automatically generate security alerts in the current application.

## 5. Final Output

The dashboard displays:

- Predicted traffic category.
- Model confidence.
- Risk score and risk level.
- Investigation report.
- SHAP explainability report.
- Security alerts.
- Detection history.
- Audit logs.

## 6. Important Note

The agents currently operate through controlled Python functions and machine learning workflows. They do not independently make unrestricted decisions or execute network-blocking actions.
