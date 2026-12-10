
import joblib
import pandas as pd
import shap

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

MODEL_PATH = BASE_DIR / "models" / "cybersecurity_model.pkl"


def get_class_name(class_value):
    """Convert the model's encoded class into its readable name."""

    if str(class_value) == "0":
        return "BENIGN"

    if str(class_value) == "1":
        return "PortScan"

    return str(class_value).upper()


def explain_prediction(sample_features):
    """
    Explain the model's predicted class using SHAP.

    Positive SHAP values increase the predicted-class output.
    Negative SHAP values decrease the predicted-class output.
    """

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Model not found: {MODEL_PATH}"
        )

    model = joblib.load(MODEL_PATH)

    if isinstance(sample_features, pd.DataFrame):
        sample = sample_features.copy()
    else:
        sample = pd.DataFrame([sample_features])

    if len(sample) != 1:
        raise ValueError(
            "Please provide exactly one network record."
        )

    # Maintain the original training feature order.
    training_columns = model.feature_names_in_

    missing_columns = [
        column for column in training_columns
        if column not in sample.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing model features: {missing_columns}"
        )

    sample = sample.loc[:, training_columns]

    sample = sample.replace(
        [float("inf"), float("-inf")],
        float("nan")
    )

    sample = sample.fillna(0)

    # Identify the class actually predicted by the model.
    predicted_class = model.predict(sample)[0]

    predicted_class_index = list(model.classes_).index(
        predicted_class
    )

    predicted_class_name = get_class_name(predicted_class)

    # Generate SHAP explanation.
    explainer = shap.TreeExplainer(model)

    shap_values = explainer.shap_values(sample)

    # Support different SHAP output formats.
    if isinstance(shap_values, list):

        values = shap_values[predicted_class_index][0]

    elif len(shap_values.shape) == 3:

        values = shap_values[
            0, :, predicted_class_index
        ]

    else:

        values = shap_values[0]

    # Build feature contribution results.
    results = pd.DataFrame({

        "feature": training_columns,

        "shap_value": values,

        "feature_value": sample.iloc[0].values

    })

    def get_impact(value):

        if value > 0:
            return f"Increases {predicted_class_name} prediction"

        elif value < 0:
            return f"Decreases {predicted_class_name} prediction"

        return "No significant contribution"

    results["impact"] = results["shap_value"].apply(
        get_impact
    )

    results["absolute_impact"] = (
        results["shap_value"].abs()
    )

    results = results.sort_values(
        by="absolute_impact",
        ascending=False
    )

    top_features = results.head(10)

    return {

        "explained_class": predicted_class_name,

        "top_features": top_features[
            [
                "feature",
                "feature_value",
                "shap_value",
                "impact"
            ]
        ].to_dict(orient="records")

    }


if __name__ == "__main__":

    print("SHAP Explainability Agent is ready.")
