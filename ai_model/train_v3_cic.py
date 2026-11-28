
from pathlib import Path
import json
import time

import joblib
import numpy as np
import pandas as pd
import sklearn

from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.pipeline import Pipeline


ROOT = Path(__file__).resolve().parent.parent
PROCESSED = ROOT / "dataset" / "processed"
MODEL_DIR = ROOT / "ai_model" / "models"

TRAIN_FILE = PROCESSED / "cic_v3_train.csv"
VALIDATION_FILE = PROCESSED / "cic_v3_validation.csv"

MODEL_FILE = MODEL_DIR / "cic_v3.joblib"
METRICS_FILE = MODEL_DIR / "cic_v3_metrics.json"

CIC_CLASSES = [
    "BENIGN",
    "DoS",
    "PortScan",
    "Brute Force",
    "Bot",
    "Web Attack",
    "Infiltration",
    "Heartbleed",
]

RANDOM_STATE = 42


def load_dataset(path):
    print(f"\nLoading: {path.name}")

    data = pd.read_csv(path, low_memory=False)

    if "label" not in data.columns:
        raise ValueError(f"Missing label column in {path.name}")

    if "source_file" not in data.columns:
        raise ValueError(f"Missing source_file column in {path.name}")

    X = data.drop(columns=["label", "source_file"])
    y = data["label"].astype(str)

    if list(y.unique()) == []:
        raise ValueError(f"No labels found in {path.name}")

    if not set(X.columns).issubset(set(data.columns)):
        raise ValueError("Invalid feature columns.")

    X = X.apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)

    unknown_classes = set(y.unique()) - set(CIC_CLASSES)

    if unknown_classes:
        raise ValueError(
            f"Unexpected classes in {path.name}: {unknown_classes}"
        )

    print(f"  Records: {len(data):,}")
    print(f"  Features: {X.shape[1]}")
    print("  Labels:")
    for label, count in y.value_counts().items():
        print(f"    {label}: {count:,}")

    return X, y


def main():
    print("=" * 85)
    print("AI-IPS CIC-IDS2017 V3 RANDOM FOREST TRAINING")
    print("=" * 85)

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    X_train, y_train = load_dataset(TRAIN_FILE)
    X_val, y_val = load_dataset(VALIDATION_FILE)

    if list(X_train.columns) != list(X_val.columns):
        raise ValueError(
            "Training and validation feature schemas do not match."
        )

    missing_classes = set(CIC_CLASSES) - set(y_train.unique())

    if missing_classes:
        raise ValueError(
            f"Training data is missing classes: {missing_classes}"
        )

    print("\n" + "=" * 85)
    print("MODEL CONFIGURATION")
    print("=" * 85)

    model = Pipeline([
        (
            "imputer",
            SimpleImputer(strategy="median"),
        ),
        (
            "classifier",
            RandomForestClassifier(
                n_estimators=300,
                max_features="sqrt",
                min_samples_leaf=2,
                class_weight="balanced_subsample",
                random_state=RANDOM_STATE,
                n_jobs=-1,
            ),
        ),
    ])

    print("Algorithm: Random Forest")
    print("Trees: 300")
    print("Maximum features: sqrt")
    print("Minimum samples per leaf: 2")
    print("Class weighting: balanced_subsample")
    print("Imputation: median")
    print("Random seed: 42")
    print("Parallel jobs: all available cores")

    print("\n" + "=" * 85)
    print("TRAINING")
    print("=" * 85)

    start_time = time.perf_counter()

    model.fit(X_train, y_train)

    training_seconds = time.perf_counter() - start_time

    print(f"\nTraining completed in {training_seconds:.2f} seconds.")

    print("\n" + "=" * 85)
    print("VALIDATION")
    print("=" * 85)

    y_pred = model.predict(X_val)

    accuracy = accuracy_score(y_val, y_pred)
    balanced_accuracy = balanced_accuracy_score(y_val, y_pred)
    macro_f1 = f1_score(
        y_val,
        y_pred,
        labels=CIC_CLASSES,
        average="macro",
        zero_division=0,
    )
    weighted_f1 = f1_score(
        y_val,
        y_pred,
        labels=CIC_CLASSES,
        average="weighted",
        zero_division=0,
    )

    matrix = confusion_matrix(
        y_val,
        y_pred,
        labels=CIC_CLASSES,
    )

    report = classification_report(
        y_val,
        y_pred,
        labels=CIC_CLASSES,
        output_dict=True,
        zero_division=0,
    )

    print(f"Accuracy:          {accuracy:.6f}")
    print(f"Balanced accuracy: {balanced_accuracy:.6f}")
    print(f"Macro F1:          {macro_f1:.6f}")
    print(f"Weighted F1:       {weighted_f1:.6f}")

    print("\nCLASSIFICATION REPORT")
    print(
        classification_report(
            y_val,
            y_pred,
            labels=CIC_CLASSES,
            zero_division=0,
        )
    )

    print("CONFUSION MATRIX")
    print("Class order:")
    print(CIC_CLASSES)
    print(matrix)

    metrics = {
        "dataset": "CIC-IDS2017 V3",
        "algorithm": "RandomForestClassifier",
        "classes": CIC_CLASSES,
        "features": list(X_train.columns),
        "feature_count": int(X_train.shape[1]),
        "training_records": int(len(X_train)),
        "validation_records": int(len(X_val)),
        "training_seconds": float(training_seconds),
        "random_state": RANDOM_STATE,
        "parameters": {
            "n_estimators": 300,
            "max_features": "sqrt",
            "min_samples_leaf": 2,
            "class_weight": "balanced_subsample",
            "imputation": "median",
        },
        "validation_metrics": {
            "accuracy": float(accuracy),
            "balanced_accuracy": float(balanced_accuracy),
            "macro_f1": float(macro_f1),
            "weighted_f1": float(weighted_f1),
            "classification_report": report,
            "confusion_matrix": matrix.tolist(),
        },
        "sklearn_version": sklearn.__version__,
        "holdout_used_during_training": False,
        "evaluation_note": (
            "Row-level stratified validation. "
            "Not independent-day validation. "
            "DDoS holdout remains untouched."
        ),
    }

    print("\n" + "=" * 85)
    print("SAVING MODEL AND METRICS")
    print("=" * 85)

    joblib.dump(model, MODEL_FILE)

    with open(METRICS_FILE, "w", encoding="utf-8") as file:
        json.dump(metrics, file, indent=4)

    print(f"Model:   {MODEL_FILE}")
    print(f"Metrics: {METRICS_FILE}")

    print("\n" + "=" * 85)
    print("CIC V3 TRAINING COMPLETE")
    print("=" * 85)


if __name__ == "__main__":
    main()
