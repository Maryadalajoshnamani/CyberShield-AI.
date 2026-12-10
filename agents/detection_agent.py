
import pandas as pd
import joblib

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

MODEL_PATH = BASE_DIR / "models" / "cybersecurity_model.pkl"
FEATURES_PATH = BASE_DIR / "data" / "processed" / "features.csv"


class ThreatDetectionAgent:

    def __init__(self):

        print("Loading CyberShield AI model...")

        self.model = joblib.load(MODEL_PATH)

        # Read feature names and preserve training order
        self.feature_names = pd.read_csv(
            FEATURES_PATH,
            nrows=0
        ).columns.tolist()

        print("Threat Detection Agent is ready!")

    def predict_threat(self, traffic_data):

        # Convert incoming traffic into a DataFrame
        traffic = pd.DataFrame(
            [traffic_data],
            columns=self.feature_names
        )

        # Predict network traffic category
        prediction = self.model.predict(traffic)[0]

        probability = self.model.predict_proba(traffic)[0]

        if prediction == 1:
            result = "PortScan"
            status = "THREAT DETECTED"
        else:
            result = "BENIGN"
            status = "NORMAL TRAFFIC"

        confidence = max(probability) * 100

        return {
            "prediction": result,
            "status": status,
            "confidence": round(confidence, 2)
        }


if __name__ == "__main__":

    agent = ThreatDetectionAgent()

    # Example: use one existing dataset record
    sample = pd.read_csv(
        FEATURES_PATH,
        nrows=1
    )

    result = agent.predict_threat(
        sample.iloc[0].tolist()
    )

    print("\n========== DETECTION RESULT ==========")
    print("Prediction:", result["prediction"])
    print("Status:", result["status"])
    print("Confidence:", result["confidence"], "%")
