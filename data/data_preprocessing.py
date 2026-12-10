
import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
RAW_DIR = DATA_DIR / "raw"
PROCESSED_DIR = DATA_DIR / "processed"

PROCESSED_DIR.mkdir(parents=True, exist_ok=True)


def load_dataset(file_path):
    """Load the network traffic CSV dataset."""

    print("Loading cybersecurity dataset...")

    df = pd.read_csv(file_path)

    print("Dataset loaded successfully!")
    print("Dataset shape:", df.shape)

    return df


def clean_dataset(df):
    """Clean missing and invalid values."""

    print("\nCleaning dataset...")

    df.columns = df.columns.str.strip()

    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna()

    df = df.drop_duplicates()

    print("Cleaning completed!")
    print("Remaining records:", len(df))

    return df


def prepare_features(df, target_column):
    """Separate input features and target labels."""

    if target_column not in df.columns:
        raise ValueError(
            f"Target column '{target_column}' not found."
        )

    X = df.drop(columns=[target_column])
    y = df[target_column].astype(str).str.strip()

    # Keep numeric features for the first ML model
    X = X.select_dtypes(include=["number"])

    # Replace invalid numeric values
    X = X.replace([np.inf, -np.inf], np.nan)
    X = X.fillna(X.median())

    print("\nFeature preparation completed!")
    print("Number of features:", X.shape[1])
    print("Traffic classes:", y.nunique())

    return X, y


def save_processed_data(X, y):
    """Save processed features and labels."""

    X.to_csv(PROCESSED_DIR / "features.csv", index=False)
    y.to_csv(PROCESSED_DIR / "labels.csv", index=False)

    print("\nProcessed data saved successfully!")


if __name__ == "__main__":

    print("CYBERSHIELD AI - DATA PREPROCESSING")

    dataset_path = RAW_DIR / "network_traffic.csv"

    if not dataset_path.exists():
        print("\nDataset not found!")
        print("Expected location:", dataset_path)
        print("Place your network traffic CSV in data/raw.")
    else:
        dataset = load_dataset(dataset_path)

        dataset = clean_dataset(dataset)

        X, y = prepare_features(
            dataset,
            target_column="Label"
        )

        save_processed_data(X, y)

        print("\nData preprocessing completed!")
