
# ============================================================
# CYBERSHIELD AI
# ADVANCED AI INVESTIGATION AGENT
# ============================================================

from math import isfinite

from agents.risk_scoring_agent import calculate_risk_score


# ============================================================
# 1. THREAT INTELLIGENCE KNOWLEDGE BASE
# ============================================================

THREAT_INTELLIGENCE = {

    "PORTSCAN": {

        "name": "Port Scanning Attack",

        "description": (
            "A PortScan attack occurs when a source system "
            "attempts to discover open ports and services "
            "on a target computer or network."
        ),

        "objective": (
            "An attacker may use port scanning to identify "
            "available network services and potential entry points."
        ),

        "indicators": [
            "Network traffic classified as PORTSCAN by the model.",
            "Connection-attempt patterns should be reviewed.",
            "Destination-port activity should be investigated."
        ],

        "recommendations": [
            "Investigate the source and destination IP addresses.",
            "Review connection attempts and destination ports.",
            "Check firewall and intrusion detection system logs.",
            "Restrict unnecessary open network ports.",
            "Monitor repeated connection attempts from suspicious sources."
        ]

    }

}


# ============================================================
# 2. IMPORTANT NETWORK FEATURES
# ============================================================

IMPORTANT_FEATURES = [

    "Flow Duration",

    "Total Fwd Packets",

    "Total Backward Packets",

    "Total Length of Fwd Packets",

    "Total Length of Bwd Packets",

    "Flow Bytes/s",

    "Flow Packets/s",

    "SYN Flag Count",

    "RST Flag Count",

    "Destination Port"

]


# ============================================================
# 3. SAFE NUMERIC CONVERSION
# ============================================================

def get_numeric_value(value):

    try:

        numeric_value = float(value)

        if not isfinite(numeric_value):

            return None

        return numeric_value

    except (TypeError, ValueError):

        return None


# ============================================================
# 4. EXTRACT NETWORK FEATURES
# ============================================================

def extract_network_features(sample_features=None):

    if sample_features is None:

        return {}

    try:

        # DataFrame input

        if hasattr(sample_features, "iloc"):

            if len(sample_features) == 0:

                return {}

            feature_data = sample_features.iloc[0].to_dict()

        # Dictionary input

        elif isinstance(sample_features, dict):

            feature_data = sample_features

        else:

            return {}

        extracted_features = {}

        for feature in IMPORTANT_FEATURES:

            if feature not in feature_data:

                continue

            value = get_numeric_value(
                feature_data[feature]
            )

            if value is not None:

                extracted_features[feature] = value

        return extracted_features

    except Exception:

        return {}


# ============================================================
# 5. NETWORK FEATURE ANALYSIS
# ============================================================

def analyze_network_features(sample_features=None):

    feature_data = extract_network_features(
        sample_features
    )

    findings = []

    if not feature_data:

        return [
            "No usable numeric network features were available."
        ]

    for feature, value in feature_data.items():

        findings.append(
            f"{feature}: {value:.4f}"
        )

    return findings


# ============================================================
# 6. NETWORK BEHAVIOUR OBSERVATIONS
# ============================================================

def generate_network_observations(sample_features=None):

    feature_data = extract_network_features(
        sample_features
    )

    observations = []

    if not feature_data:

        return [
            "Network observations could not be generated "
            "because usable feature values were unavailable."
        ]

    # Forward packet analysis

    forward_packets = feature_data.get(
        "Total Fwd Packets"
    )

    if forward_packets is not None:

        observations.append(
            f"Forward packet count observed: "
            f"{forward_packets:.0f}."
        )

    # Backward packet analysis

    backward_packets = feature_data.get(
        "Total Backward Packets"
    )

    if backward_packets is not None:

        observations.append(
            f"Backward packet count observed: "
            f"{backward_packets:.0f}."
        )

    # Flow duration analysis

    flow_duration = feature_data.get(
        "Flow Duration"
    )

    if flow_duration is not None:

        observations.append(
            f"Recorded flow duration: "
            f"{flow_duration:.4f}."
        )

    # Network throughput

    flow_bytes = feature_data.get(
        "Flow Bytes/s"
    )

    if flow_bytes is not None:

        observations.append(
            f"Recorded network throughput: "
            f"{flow_bytes:.4f} bytes/second."
        )

    # Packet rate

    flow_packets = feature_data.get(
        "Flow Packets/s"
    )

    if flow_packets is not None:

        observations.append(
            f"Recorded packet rate: "
            f"{flow_packets:.4f} packets/second."
        )

    # SYN flag analysis

    syn_count = feature_data.get(
        "SYN Flag Count"
    )

    if syn_count is not None:

        if syn_count > 0:

            observations.append(
                f"SYN flags were observed: "
                f"{syn_count:.0f}. "
                "Review connection initiation patterns."
            )

        else:

            observations.append(
                "No SYN flags were recorded in this flow."
            )

    # RST flag analysis

    rst_count = feature_data.get(
        "RST Flag Count"
    )

    if rst_count is not None:

        if rst_count > 0:

            observations.append(
                f"RST flags were observed: "
                f"{rst_count:.0f}. "
                "Review connection reset activity."
            )

        else:

            observations.append(
                "No RST flags were recorded in this flow."
            )

    # Destination port

    destination_port = feature_data.get(
        "Destination Port"
    )

    if destination_port is not None:

        observations.append(
            f"Destination port recorded: "
            f"{destination_port:.0f}."
        )

    observations.append(
        "These measurements describe the selected traffic record. "
        "They do not independently confirm an attack."
    )

    return observations


# ============================================================
# 7. INVESTIGATION AGENT
# ============================================================

def investigate_threat(
    prediction_label,
    confidence,
    sample_features=None
):

    # Normalize prediction

    prediction = str(
        prediction_label
    ).strip().upper()

    # Normalize confidence

    confidence = max(
        0.0,
        min(100.0, float(confidence))
    )

    # ========================================================
    # RISK SCORING
    # ========================================================

    risk_information = calculate_risk_score(
        prediction,
        confidence
    )

    risk_score = risk_information["risk_score"]

    risk_level = risk_information["risk_level"]

    # ========================================================
    # FEATURE ANALYSIS
    # ========================================================

    feature_analysis = analyze_network_features(
        sample_features
    )

    network_observations = generate_network_observations(
        sample_features
    )

    # ========================================================
    # BENIGN TRAFFIC INVESTIGATION
    # ========================================================

    if prediction == "BENIGN":

        return {

            "prediction": prediction,

            "confidence": confidence,

            "risk_score": risk_score,

            "risk_level": risk_level,

            "severity": "LOW",

            "threat_name": "No Known Threat Detected",

            "summary": (
                "The Random Forest model classified this "
                "network traffic as normal. No PortScan threat "
                "was identified in this record."
            ),

            "threat_objective": (
                "No PortScan objective was identified for "
                "this network traffic record."
            ),

            "indicators": [

                "Network traffic classified as BENIGN.",

                "No PortScan classification from the model."

            ],

            "feature_analysis": feature_analysis,

            "network_observations": network_observations,

            "recommendations": [

                "Continue monitoring network traffic.",

                "Review alerts if unusual activity appears.",

                "Do not treat this prediction as proof "
                "that the network is safe.",

                "Periodically evaluate the detection model "
                "using independent network traffic data."

            ]

        }

    # ========================================================
    # PORTSCAN INVESTIGATION
    # ========================================================

    if prediction == "PORTSCAN":

        threat = THREAT_INTELLIGENCE["PORTSCAN"]

        return {

            "prediction": prediction,

            "confidence": confidence,

            "risk_score": risk_score,

            "risk_level": risk_level,

            "severity": risk_level,

            "threat_name": threat["name"],

            "summary": threat["description"],

            "threat_objective": threat["objective"],

            "indicators": threat["indicators"],

            "feature_analysis": feature_analysis,

            "network_observations": network_observations,

            "recommendations": threat["recommendations"]

        }

    # ========================================================
    # UNKNOWN TRAFFIC CLASSIFICATION
    # ========================================================

    return {

        "prediction": prediction,

        "confidence": confidence,

        "risk_score": risk_score,

        "risk_level": risk_level,

        "severity": "UNKNOWN",

        "threat_name": "Unknown Classification",

        "summary": (
            "The investigation agent received an "
            "unrecognized prediction label."
        ),

        "threat_objective": (
            "The threat objective could not be determined."
        ),

        "indicators": [

            "Unrecognized prediction label: " + prediction

        ],

        "feature_analysis": feature_analysis,

        "network_observations": network_observations,

        "recommendations": [

            "Review the model prediction and input features.",

            "Verify that the model labels are configured correctly.",

            "Investigate the traffic manually before taking action."

        ]

    }


# ============================================================
# 8. TEST INVESTIGATION AGENT
# ============================================================

if __name__ == "__main__":

    # Test network traffic record

    test_features = {

        "Flow Duration": 120000,

        "Total Fwd Packets": 25,

        "Total Backward Packets": 10,

        "Total Length of Fwd Packets": 2500,

        "Total Length of Bwd Packets": 1200,

        "Flow Bytes/s": 1250.5,

        "Flow Packets/s": 35.5,

        "SYN Flag Count": 3,

        "RST Flag Count": 1,

        "Destination Port": 80

    }

    # Run investigation

    test_report = investigate_threat(

        prediction_label="PORTSCAN",

        confidence=85.0,

        sample_features=test_features

    )

    # Print report

    print("\n")

    print("=" * 60)

    print("CYBERSHIELD AI - ADVANCED INVESTIGATION REPORT")

    print("=" * 60)

    print("\nTHREAT INFORMATION")

    print("Threat Name:", test_report["threat_name"])

    print("Prediction:", test_report["prediction"])

    print("Confidence:", test_report["confidence"], "%")

    print(
        "Risk Score:",
        test_report["risk_score"],
        "/ 100"
    )

    print("Risk Level:", test_report["risk_level"])

    print("Threat Severity:", test_report["severity"])

    print("\nINVESTIGATION SUMMARY")

    print(test_report["summary"])

    print("\nTHREAT OBJECTIVE")

    print(test_report["threat_objective"])

    print("\nTHREAT INDICATORS")

    for item in test_report["indicators"]:

        print("-", item)

    print("\nNETWORK FEATURE ANALYSIS")

    for item in test_report["feature_analysis"]:

        print("-", item)

    print("\nNETWORK OBSERVATIONS")

    for item in test_report["network_observations"]:

        print("-", item)

    print("\nSECURITY RECOMMENDATIONS")

    for item in test_report["recommendations"]:

        print("-", item)

    print("\n")

    print("=" * 60)
