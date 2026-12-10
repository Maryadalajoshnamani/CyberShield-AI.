
def calculate_risk_score(prediction, confidence):
    """
    Calculate a rule-based risk score from 0 to 100.
    """

    prediction = str(prediction).strip().upper()
    confidence = max(0.0, min(100.0, float(confidence)))

    if prediction == "PORTSCAN":
        # Higher confidence in PortScan increases risk.
        risk_score = round(confidence)

    elif prediction == "BENIGN":
        # Lower confidence in BENIGN increases uncertainty.
        risk_score = round(100 - confidence)

    else:
        # Unknown predictions require manual review.
        risk_score = 50

    if risk_score < 30:
        risk_level = "LOW"

    elif risk_score < 70:
        risk_level = "MEDIUM"

    else:
        risk_level = "HIGH"

    return {
        "prediction": prediction,
        "confidence": round(confidence, 2),
        "risk_score": risk_score,
        "risk_level": risk_level
    }


# Independent test
if __name__ == "__main__":

    test_cases = [
        ("BENIGN", 100),
        ("PORTSCAN", 85),
        ("PORTSCAN", 45),
        ("BENIGN", 60)
    ]

    print("\nCYBERSHIELD AI - RISK SCORING REPORT")
    print("-" * 45)

    for prediction, confidence in test_cases:

        result = calculate_risk_score(
            prediction,
            confidence
        )

        print("\nPrediction:", result["prediction"])
        print("Confidence:", result["confidence"], "%")
        print("Risk Score:", result["risk_score"], "/ 100")
        print("Risk Level:", result["risk_level"])
