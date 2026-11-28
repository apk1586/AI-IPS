
from pathlib import Path
from collections import Counter

import json
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split


# ============================================================
# CONFIGURATION
# ============================================================

PROJECT_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = PROJECT_DIR / "dataset" / "raw"
PROCESSED_DIR = PROJECT_DIR / "dataset" / "processed"

CHUNK_SIZE = 100_000
MAX_PER_CLASS_PER_CHUNK = 10_000
MAX_SAMPLES_PER_CLASS = 100_000

VALIDATION_SIZE = 0.20
RANDOM_STATE = 42

HOLDOUT_FILE = (
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)

OUTPUT_TRAIN = PROCESSED_DIR / "cic_v3_train.csv"
OUTPUT_VALIDATION = PROCESSED_DIR / "cic_v3_validation.csv"
OUTPUT_HOLDOUT = PROCESSED_DIR / "cic_v3_ddos_holdout.csv"
OUTPUT_METADATA = PROCESSED_DIR / "cic_v3_preprocessing_metadata.json"

DUPLICATE_FEATURE = "Fwd Header Length.1"


# ============================================================
# LABEL MAPPING
# ============================================================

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


def normalize_label(value):
    """Normalize CIC labels, including corrupted Web Attack text."""

    label = str(value).strip().lower()
    label = label.replace("\ufffd", " ")
    label = " ".join(label.split())

    if label == "benign":
        return "BENIGN"

    if label in {
        "dos hulk",
        "dos goldeneye",
        "dos slowloris",
        "dos slowhttptest",
    }:
        return "DoS"

    if label == "ddos":
        return "DoS"

    if label == "portscan":
        return "PortScan"

    if label in {"ftp-patator", "ssh-patator"}:
        return "Brute Force"

    if label == "web attack brute force":
        return "Brute Force"

    if label == "bot":
        return "Bot"

    if label in {
        "web attack xss",
        "web attack sql injection",
    }:
        return "Web Attack"

    if label == "infiltration":
        return "Infiltration"

    if label == "heartbleed":
        return "Heartbleed"

    return None


# ============================================================
# FILE VALIDATION
# ============================================================

def validate_input_files():
    if not RAW_DIR.exists():
        raise FileNotFoundError(f"Dataset directory not found: {RAW_DIR}")

    files = sorted(RAW_DIR.glob("*.csv"))

    if len(files) != 8:
        raise RuntimeError(
            f"Expected 8 CIC CSV files, found {len(files)}."
        )

    holdout_path = RAW_DIR / HOLDOUT_FILE

    if not holdout_path.exists():
        raise FileNotFoundError(
            f"Required DDoS holdout file not found: {holdout_path}"
        )

    return files


# ============================================================
# CHUNK PROCESSING AND SAMPLING
# ============================================================


def process_file(
    file_path,
    is_holdout,
    candidate_parts,
    quality_counts,
    source_counts,
):
    print(f"\nReading: {file_path.name}")

    chunk_number = 0
    total_rows = 0
    reference_features = None

    for chunk in pd.read_csv(
        file_path,
        encoding="utf-8-sig",
        chunksize=CHUNK_SIZE,
        low_memory=False,
    ):
        chunk_number += 1
        chunk.columns = chunk.columns.astype(str).str.strip()

        if "Label" not in chunk.columns:
            raise ValueError(
                f"Label column missing in {file_path.name}"
            )

        features = chunk.drop(columns=["Label"])

        if reference_features is None:
            reference_features = list(features.columns)
        elif list(features.columns) != reference_features:
            raise ValueError(
                f"Feature schema changed in {file_path.name}"
            )

        # Remove confirmed duplicate feature.
        if DUPLICATE_FEATURE in features.columns:
            features = features.drop(columns=[DUPLICATE_FEATURE])

        # Convert features to numeric.
        features = features.apply(
            pd.to_numeric,
            errors="coerce",
        )

        # Count and replace infinite values.
        infinity_mask = pd.DataFrame(
            np.isinf(features.to_numpy(dtype=float)),
            columns=features.columns,
            index=features.index,
        )

        for column in features.columns:
            quality_counts["infinite"][column] += int(
                infinity_mask[column].sum()
            )

        features = features.replace(
            [np.inf, -np.inf],
            np.nan,
        )

        for column in features.columns:
            quality_counts["missing"][column] += int(
                features[column].isna().sum()
            )

        # Normalize labels.
        mapped_labels = chunk["Label"].map(normalize_label)

        if mapped_labels.isna().any():
            unknown_values = (
                chunk.loc[mapped_labels.isna(), "Label"]
                .astype(str)
                .value_counts()
                .to_dict()
            )
            raise ValueError(
                f"Unrecognized labels in {file_path.name}: "
                f"{unknown_values}"
            )

        raw_labels = (
            chunk["Label"]
            .astype(str)
            .str.strip()
            .str.lower()
        )

        if not is_holdout and raw_labels.eq("ddos").any():
            raise ValueError(
                "DDoS records found outside the designated holdout."
            )

        data = features.copy()
        data["label"] = mapped_labels.values
        data["source_file"] = file_path.name

        total_rows += len(data)

        # Preserve every holdout record.
        # Apply sampling limits only to development data.
        for class_name, group in data.groupby("label", sort=False):

            if class_name not in CIC_CLASSES:
                raise ValueError(
                    f"Unexpected mapped class: {class_name}"
                )

            source_counts[class_name][file_path.name] += len(group)

            if is_holdout:
                candidate_parts[class_name].append(group.copy())
            else:
                sample_count = min(
                    len(group),
                    MAX_PER_CLASS_PER_CHUNK,
                )

                sampled = group.sample(
                    n=sample_count,
                    random_state=RANDOM_STATE + chunk_number,
                )

                candidate_parts[class_name].append(sampled)

        if chunk_number % 5 == 0:
            print(
                f"  Processed {total_rows:,} rows "
                f"across {chunk_number} chunks"
            )

    print(f"  Total rows read: {total_rows:,}")



# ============================================================
# FINAL CLASS SAMPLING
# ============================================================


def build_sample(candidate_parts, dataset_name):
    sampled_classes = []

    print(f"\nBuilding {dataset_name} dataset...")

    for class_name in CIC_CLASSES:
        parts = candidate_parts[class_name]

        if not parts:
            print(f"  {class_name}: 0")
            continue

        combined = pd.concat(
            parts,
            ignore_index=True,
        )

        # Never downsample the DDoS holdout.
        if dataset_name == "DDoS holdout":
            sample_count = len(combined)
        else:
            sample_count = min(
                len(combined),
                MAX_SAMPLES_PER_CLASS,
            )

        if sample_count == len(combined):
            sampled = combined
        else:
            sampled = combined.sample(
                n=sample_count,
                random_state=RANDOM_STATE,
            )

        sampled_classes.append(sampled)

        print(
            f"  {class_name}: "
            f"{len(combined):,} candidates -> "
            f"{len(sampled):,} selected"
        )

    if not sampled_classes:
        raise RuntimeError(
            f"No records were selected for {dataset_name}."
        )

    result = pd.concat(
        sampled_classes,
        ignore_index=True,
    )

    result = result.sample(
        frac=1,
        random_state=RANDOM_STATE,
    ).reset_index(drop=True)

    return result



# ============================================================
# MAIN
# ============================================================

def main():
    print("=" * 85)
    print("CIC-IDS2017 V3 MULTICLASS PREPROCESSING")
    print("=" * 85)

    PROCESSED_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    files = validate_input_files()

    training_candidates = {
        class_name: [] for class_name in CIC_CLASSES
    }

    holdout_candidates = {
        class_name: [] for class_name in CIC_CLASSES
    }

    quality_counts = {
        "missing": Counter(),
        "infinite": Counter(),
    }

    source_counts = {
        class_name: Counter()
        for class_name in CIC_CLASSES
    }

    # --------------------------------------------------------
    # Process all files. Entire DDoS file is held out.
    # --------------------------------------------------------

    for file_path in files:
        is_holdout = file_path.name == HOLDOUT_FILE

        destination = (
            holdout_candidates
            if is_holdout
            else training_candidates
        )

        process_file(
            file_path=file_path,
            is_holdout=is_holdout,
            candidate_parts=destination,
            quality_counts=quality_counts,
            source_counts=source_counts,
        )

    # --------------------------------------------------------
    # Build sampled datasets.
    # --------------------------------------------------------

    development_data = build_sample(
        training_candidates,
        "development",
    )

    holdout_data = build_sample(
        holdout_candidates,
        "DDoS holdout",
    )

    # --------------------------------------------------------
    # Stratified training / validation split.
    # --------------------------------------------------------

    class_counts = development_data["label"].value_counts()

    if (class_counts < 2).any():
        raise RuntimeError(
            "At least one development class has fewer than "
            "two records. Cannot perform stratified split."
        )

    train_data, validation_data = train_test_split(
        development_data,
        test_size=VALIDATION_SIZE,
        random_state=RANDOM_STATE,
        stratify=development_data["label"],
    )

    train_data = train_data.reset_index(drop=True)
    validation_data = validation_data.reset_index(drop=True)

    # --------------------------------------------------------
    # Save datasets.
    # --------------------------------------------------------

    train_data.to_csv(OUTPUT_TRAIN, index=False)
    validation_data.to_csv(OUTPUT_VALIDATION, index=False)
    holdout_data.to_csv(OUTPUT_HOLDOUT, index=False)

    # --------------------------------------------------------
    # Report distributions.
    # --------------------------------------------------------

    print("\n" + "=" * 85)
    print("FINAL DATASET DISTRIBUTIONS")
    print("=" * 85)

    datasets = {
        "TRAIN": train_data,
        "VALIDATION": validation_data,
        "DDOS HOLDOUT": holdout_data,
    }

    for name, dataset in datasets.items():
        print(f"\n{name}: {len(dataset):,} records")

        for class_name, count in (
            dataset["label"].value_counts().items()
        ):
            print(f"  {class_name}: {count:,}")

    # --------------------------------------------------------
    # Save metadata.
    # --------------------------------------------------------

    metadata = {
        "dataset": "CIC-IDS2017",
        "random_state": RANDOM_STATE,
        "chunk_size": CHUNK_SIZE,
        "max_per_class_per_chunk": MAX_PER_CLASS_PER_CHUNK,
        "max_samples_per_class": MAX_SAMPLES_PER_CLASS,
        "validation_fraction": VALIDATION_SIZE,
        "classes": CIC_CLASSES,
        "other_attack_note": (
            "Other Attack is part of the shared system label "
            "schema but has no CIC mapping in this experiment."
        ),
        "label_mapping": {
            "BENIGN": "BENIGN",
            "DoS Hulk": "DoS",
            "DoS GoldenEye": "DoS",
            "DoS slowloris": "DoS",
            "DoS Slowhttptest": "DoS",
            "DDoS": "DoS (holdout only)",
            "PortScan": "PortScan",
            "FTP-Patator": "Brute Force",
            "SSH-Patator": "Brute Force",
            "Web Attack Brute Force": "Brute Force",
            "Web Attack XSS": "Web Attack",
            "Web Attack Sql Injection": "Web Attack",
            "Bot": "Bot",
            "Infiltration": "Infiltration",
            "Heartbleed": "Heartbleed",
        },
        "excluded_feature": DUPLICATE_FEATURE,
        "invalid_value_handling": (
            "Positive and negative infinity converted to NaN. "
            "Missing values retained for training-pipeline imputation."
        ),
        "split_strategy": (
            "Entire Friday DDoS source file held out. Remaining "
            "seven files sampled, then stratified 80/20 row split. "
            "Most attack classes occur on only one capture day; "
            "validation is not an independent-day evaluation."
        ),
        "record_counts": {
            name: int(len(dataset))
            for name, dataset in datasets.items()
        },
        "class_counts": {
            name: {
                str(label): int(count)
                for label, count in (
                    dataset["label"].value_counts().items()
                )
            }
            for name, dataset in datasets.items()
        },
        "source_counts": {
            class_name: {
                source: int(count)
                for source, count in counts.items()
            }
            for class_name, counts in source_counts.items()
        },
        "full_input_quality_counts": {
            issue: {
                feature: int(count)
                for feature, count in counts.items()
                if count > 0
            }
            for issue, counts in quality_counts.items()
        },
        "features": [
            column
            for column in train_data.columns
            if column not in {"label", "source_file"}
        ],
        "source_column_note": (
            "source_file is retained for auditing and must be "
            "excluded from model input features."
        ),
    }

    with open(
        OUTPUT_METADATA,
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            metadata,
            file,
            indent=4,
        )

    print("\n" + "=" * 85)
    print("PREPROCESSING COMPLETE")
    print("=" * 85)

    print(f"Training:    {OUTPUT_TRAIN}")
    print(f"Validation:  {OUTPUT_VALIDATION}")
    print(f"DDoS holdout:{OUTPUT_HOLDOUT}")
    print(f"Metadata:    {OUTPUT_METADATA}")

    print("\nNo raw datasets or existing models were modified.")


if __name__ == "__main__":
    main()
