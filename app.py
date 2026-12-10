
from flask import Flask, render_template, jsonify, request
import pandas as pd
import joblib

from pathlib import Path

from agents.investigation_agent import investigate_threat
from agents.explainability_agent import explain_prediction

from database import (
    create_table,
    save_detection,
    get_detection_history,
    get_detection_analytics,
    create_threat_alert,
    get_threat_alerts,
    update_alert_status
)

from audit_logger import (
    create_audit_table,
    log_audit_event,
    get_audit_logs
)


app = Flask(__name__)


# ==========================================
# PROJECT PATHS
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

MODEL_PATH = BASE_DIR / "models" / "cybersecurity_model.pkl"
FEATURES_PATH = BASE_DIR / "data" / "processed" / "features.csv"
LABELS_PATH = BASE_DIR / "data" / "processed" / "labels.csv"


# ==========================================
# INITIALIZE DATABASE AND MODEL
# ==========================================

create_table()
create_audit_table()

model = joblib.load(MODEL_PATH)

features_df = pd.read_csv(FEATURES_PATH)
labels_df = pd.read_csv(LABELS_PATH)

feature_names = list(features_df.columns)


# ==========================================
# AUDIT LOGGING HELPER
# ==========================================

def record_audit_event(
    event_type,
    description,
    detection_id=None,
    alert_id=None
):
    try:
        log_audit_event(
            event_type=event_type,
            description=description,
            detection_id=detection_id,
            alert_id=alert_id,
            performed_by="SYSTEM"
        )

    except Exception:
        app.logger.exception("Audit logging failed")


# ==========================================
# CONVERT MODEL PREDICTION
# ==========================================

def convert_prediction(value):

    if str(value) == "0":
        return "BENIGN"

    elif str(value) == "1":
        return "PORTSCAN"

    return str(value).upper()


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def home():
    return render_template("index.html")


# ==========================================
# SYSTEM HEALTH
# ==========================================

@app.route("/health")
def health():

    return jsonify({
        "status": "healthy",
        "message": "CyberShield AI server is running successfully."
    })


# ==========================================
# DATASET SUMMARY
# ==========================================

@app.route("/dataset-summary")
def dataset_summary():

    total_records = len(features_df)

    label_column = labels_df.iloc[:, 0]

    portscan_records = int(
        label_column.astype(str).str.upper().eq("PORTSCAN").sum()
    )

    if portscan_records == 0:

        portscan_records = int(
            label_column.astype(str).eq("1").sum()
        )

    benign_records = total_records - portscan_records

    return jsonify({

        "total_records": total_records,

        "portscan_records": portscan_records,

        "benign_records": benign_records

    })


# ==========================================
# THREAT DETECTION
# ==========================================

@app.route("/demo-detect", methods=["POST"])
def demo_detect():

    try:

        data = request.get_json(silent=True) or {}

        sample_index = int(data.get("sample_index", 0))

        if sample_index < 0 or sample_index >= len(features_df):

            return jsonify({
                "error": "Invalid dataset sample index."
            }), 400

        # Select network traffic record
        traffic = features_df.iloc[[sample_index]].copy()

        traffic = traffic[feature_names]

        # ======================================
        # RANDOM FOREST PREDICTION
        # ======================================

        raw_prediction = model.predict(traffic)[0]

        prediction_label = convert_prediction(raw_prediction)

        probabilities = model.predict_proba(traffic)[0]

        confidence = float(max(probabilities)) * 100

        # Determine traffic status
        if prediction_label == "PORTSCAN":

            status = "THREAT DETECTED"

        elif prediction_label == "BENIGN":

            status = "NORMAL TRAFFIC"

        else:

            status = "REVIEW REQUIRED"

        actual_label = str(labels_df.iloc[sample_index, 0])

        # ======================================
        # INVESTIGATION AGENT
        # ======================================

        investigation = investigate_threat(
            prediction_label,
            confidence,
            sample_features=traffic
        )

        # ======================================
        # SHAP EXPLAINABILITY AGENT
        # ======================================

        explainability = {
            "available": False,
            "explained_class": prediction_label,
            "top_features": [],
            "message": ""
        }

        try:

            shap_result = explain_prediction(traffic)

            explainability = {
                "available": True,
                "explained_class": shap_result["explained_class"],
                "top_features": [
                    {
                        "feature": str(item["feature"]),
                        "feature_value": float(item["feature_value"]),
                        "shap_value": float(item["shap_value"]),
                        "impact": str(item["impact"])
                    }
                    for item in shap_result["top_features"]
                ],
                "message": (
                    "SHAP explanation generated successfully."
                )
            }

        except Exception as shap_error:

            app.logger.exception(
                "SHAP explanation generation failed"
            )

            explainability["message"] = (
                "Detection succeeded, but SHAP explanation "
                f"could not be generated: {str(shap_error)}"
            )

        # ======================================
        # RISK SCORING AGENT
        # ======================================

        risk_score = int(investigation["risk_score"])

        risk_level = investigation["risk_level"]

        # ======================================
        # SAVE DETECTION TO DATABASE
        # ======================================

        detection_id = save_detection(

            sample_index=sample_index,

            prediction=prediction_label,

            actual_label=actual_label,

            confidence=round(confidence, 2),

            status=status,

            severity=investigation["severity"],

            summary=investigation["summary"],

            risk_score=risk_score,

            risk_level=risk_level

        )

        # ======================================
        # AUDIT: DETECTION RECORDED
        # ======================================

        event_type = (
            "THREAT_DETECTED"
            if prediction_label != "BENIGN"
            else "NORMAL_TRAFFIC_DETECTED"
        )

        record_audit_event(

            event_type=event_type,

            description=(
                f"{prediction_label} traffic detected. "
                f"Risk score: {risk_score}/100. "
                f"Risk level: {risk_level}. "
                f"Confidence: {confidence:.2f}%."
            ),

            detection_id=detection_id

        )

        # ======================================
        # AUTOMATIC HIGH-RISK ALERT CREATION
        # ======================================

        alert_id = None

        if risk_level == "HIGH":

            alert_message = (

                f"HIGH-RISK {prediction_label} detected. "

                f"Risk score: {risk_score}/100. "

                f"Confidence: {confidence:.2f}%."

            )

            alert_id = create_threat_alert(

                detection_id=detection_id,

                threat_type=prediction_label,

                risk_score=risk_score,

                risk_level=risk_level,

                alert_message=alert_message

            )

            # AUDIT: ALERT CREATED
            record_audit_event(

                event_type="ALERT_CREATED",

                description=alert_message,

                detection_id=detection_id,

                alert_id=alert_id

            )

        # ======================================
        # API RESPONSE
        # ======================================

        return jsonify({

            "detection_id": detection_id,

            "prediction": prediction_label,

            "status": status,

            "confidence": round(confidence, 2),

            "risk_score": risk_score,

            "risk_level": risk_level,

            "sample_index": sample_index,

            "actual_label": actual_label,

            "mode": "Offline dataset demonstration",

            "investigation": investigation,

            "explainability": explainability,

            "saved_to_database": True,

            "alert_created": alert_id is not None,

            "alert_id": alert_id

        })

    except Exception as error:

        app.logger.exception("Threat detection failed")

        return jsonify({
            "error": str(error)
        }), 500


# ==========================================
# DETECTION HISTORY
# ==========================================

@app.route("/detection-history")
def detection_history():

    try:

        history = get_detection_history()

        return jsonify({

            "total_detections": len(history),

            "history": history

        })

    except Exception as error:

        app.logger.exception("History retrieval failed")

        return jsonify({
            "error": str(error)
        }), 500


# ==========================================
# THREAT ANALYTICS API
# ==========================================

@app.route("/analytics")
def analytics():

    try:

        analytics_data = get_detection_analytics()

        return jsonify(analytics_data)

    except Exception as error:

        app.logger.exception("Analytics retrieval failed")

        return jsonify({
            "error": str(error)
        }), 500


# ==========================================
# THREAT ALERT HISTORY
# ==========================================

@app.route("/alerts")
def alerts():

    try:

        alert_history = get_threat_alerts()

        return jsonify({

            "total_alerts": len(alert_history),

            "alerts": alert_history

        })

    except Exception as error:

        app.logger.exception("Alert retrieval failed")

        return jsonify({
            "error": str(error)
        }), 500


# ==========================================
# UPDATE THREAT ALERT STATUS
# ==========================================

@app.route("/alerts/<int:alert_id>/status", methods=["PUT"])
def change_alert_status(alert_id):

    try:

        data = request.get_json(silent=True) or {}

        new_status = str(
            data.get("status", "")
        ).strip().upper()

        # Find existing alert
        existing_alerts = get_threat_alerts()

        existing_alert = next(

            (
                alert for alert in existing_alerts

                if int(alert["id"]) == alert_id
            ),

            None

        )

        if existing_alert is None:

            return jsonify({
                "error": "Alert not found."
            }), 404

        old_status = str(
            existing_alert["status"]
        ).upper()

        detection_id = existing_alert["detection_id"]

        # Update database
        updated = update_alert_status(
            alert_id,
            new_status
        )

        if not updated:

            return jsonify({
                "error": "Alert not found."
            }), 404

        # ======================================
        # AUDIT: ALERT STATUS CHANGED
        # ======================================

        record_audit_event(

            event_type="ALERT_STATUS_CHANGED",

            description=(
                f"Alert status changed from "
                f"{old_status} to {new_status}."
            ),

            detection_id=detection_id,

            alert_id=alert_id

        )

        return jsonify({

            "message": "Alert status updated successfully.",

            "alert_id": alert_id,

            "previous_status": old_status,

            "status": new_status

        })

    except ValueError as error:

        return jsonify({
            "error": str(error)
        }), 400

    except Exception as error:

        app.logger.exception("Alert status update failed")

        return jsonify({
            "error": str(error)
        }), 500


# ==========================================
# SECURITY AUDIT LOG API
# ==========================================

@app.route("/audit-logs", methods=["GET"])
def audit_logs():

    try:

        logs = get_audit_logs()

        return jsonify({

            "total_audit_logs": len(logs),

            "audit_logs": logs

        })

    except Exception as error:

        app.logger.exception("Audit log retrieval failed")

        return jsonify({
            "error": str(error)
        }), 500


# ==========================================
# RUN FLASK APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(debug=True)
