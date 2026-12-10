
import pandas as pd
import joblib

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

BASE_DIR = Path(__file__).resolve().parent.parent

FEATURES_PATH = BASE_DIR / "data" / "processed" / "features.csv"
LABELS_PATH = BASE_DIR / "data" / "processed" / "labels.csv"
MODEL_PATH = BASE_DIR / "models" / "cybersecurity_model.pkl"

print("Loading cybersecurity dataset...")

X = pd.read_csv(FEATURES_PATH)
y = pd.read_csv(LABELS_PATH).iloc[:, 0]

y = y.map({
    "BENIGN": 0,
    "PortScan": 1
})

if y.isna().any():
    raise ValueError("Unexpected labels found.")

X = X.replace([float("inf"), float("-inf")], float("nan"))
X = X.fillna(X.median())

X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("Training Random Forest...")

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    class_weight="balanced",
    n_jobs=-1
)

model.fit(X_train, y_train)

predictions = model.predict(X_test)

print("\n========== MODEL RESULTS ==========")

print("Accuracy:", accuracy_score(y_test, predictions))
print("Precision:", precision_score(y_test, predictions))
print("Recall:", recall_score(y_test, predictions))
print("F1 Score:", f1_score(y_test, predictions))

print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    target_names=["BENIGN", "PortScan"]
))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

joblib.dump(model, MODEL_PATH)

print("\nModel saved successfully!")
print("Location:", MODEL_PATH)
