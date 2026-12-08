"""
Model training and evaluation pipeline for Phishing Website Detection.
Trains Decision Tree, Random Forest, SVM, MLP, and XGBoost models,
evaluates performance metrics, and saves the best model.
"""
import os
import sys
import pickle
import time
import pandas as pd
import numpy as np

from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.neural_network import MLPClassifier
from xgboost import XGBClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score
)

# Add project root to Python path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(PROJECT_ROOT)

from backend.feature_extraction import extract_features, FEATURE_NAMES

DATA_PATH = os.path.join(PROJECT_ROOT, "data", "phishing_dataset.csv")
MODEL_PATH = os.path.join(PROJECT_ROOT, "model", "best_model.pkl")


def prepare_features(df):
    """Extracts features for all URLs in the dataframe."""
    feature_rows = []
    total = len(df)
    print(f"\nExtracting features from {total} URLs...")

    start_time = time.time()
    for index, row in df.iterrows():
        url = str(row["url"])
        features = extract_features(url, check_live=False)
        feature_rows.append(features)

        if (index + 1) % 500 == 0 or (index + 1) == total:
            print(f"Processed {index + 1}/{total} URLs ({(time.time() - start_time):.1f}s)")

    feature_df = pd.DataFrame(feature_rows, columns=FEATURE_NAMES)
    return feature_df


def train_and_evaluate():
    """Trains 5 ML classifiers, benchmarks them, and saves the top performer."""
    if not os.path.exists(DATA_PATH):
        print(f"ERROR: Dataset not found at {DATA_PATH}")
        return

    print("Loading dataset...")
    df = pd.read_csv(DATA_PATH)

    required_columns = {"url", "label"}
    if not required_columns.issubset(df.columns):
        print("Dataset must contain 'url' and 'label' columns.")
        return

    # Clean data
    df = df.dropna(subset=["url", "label"])
    df = df.drop_duplicates(subset=["url"])

    print(f"Total Unique URLs: {len(df)}")
    print("\nClass distribution:")
    print(df["label"].value_counts())

    # Extract features
    X = prepare_features(df)
    y = df["label"].astype(int)

    print(f"\nFeature matrix shape: {X.shape}")
    print("Features used in training:")
    for i, feature in enumerate(FEATURE_NAMES, 1):
        print(f"  {i:2d}. {feature}")

    # 80:20 Train-Test Stratified Split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    print(f"\nTraining set size: {len(X_train)} samples")
    print(f"Testing set size:  {len(X_test)} samples")

    # Define candidate models
    models = {
        "Decision Tree": DecisionTreeClassifier(random_state=42, max_depth=15),
        "Random Forest": RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1),
        "SVM": SVC(kernel="rbf", probability=True, random_state=42),
        "MLP": MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=400, random_state=42),
        "XGBoost": XGBClassifier(eval_metric="logloss", random_state=42, n_estimators=100)
    }

    results = []
    best_model = None
    best_model_name = None
    best_f1 = -1
    best_metrics = {}

    print("\n" + "=" * 80)
    print("TRAINING AND COMPARING MACHINE LEARNING ALGORITHMS")
    print("=" * 80)

    for name, model in models.items():
        print(f"\nTraining {name}...")
        t0 = time.time()
        model.fit(X_train, y_train)
        train_time = time.time() - t0

        predictions = model.predict(X_test)

        acc = accuracy_score(y_test, predictions)
        prec = precision_score(y_test, predictions, zero_division=0)
        rec = recall_score(y_test, predictions, zero_division=0)
        f1 = f1_score(y_test, predictions, zero_division=0)

        metrics = {
            "Model": name,
            "Accuracy": round(acc, 4),
            "Precision": round(prec, 4),
            "Recall": round(rec, 4),
            "F1 Score": round(f1, 4),
            "Train Time (s)": round(train_time, 2)
        }
        results.append(metrics)
        print(f"-> {name} achieved: Accuracy={acc:.4f}, Precision={prec:.4f}, Recall={rec:.4f}, F1={f1:.4f}")

        # Prefer ensemble models (Random Forest or XGBoost) over single decision tree on ties
        model_priority = {"Random Forest": 5, "XGBoost": 4, "MLP": 3, "SVM": 2, "Decision Tree": 1}
        is_better = (f1 > best_f1) or (
            abs(f1 - best_f1) < 1e-4 and model_priority.get(name, 0) > model_priority.get(best_model_name, 0)
        )

        if is_better:
            best_f1 = f1
            best_model = model
            best_model_name = name
            best_metrics = metrics

    # Print summary table
    results_df = pd.DataFrame(results)
    print("\n" + "=" * 80)
    print("FINAL BENCHMARK COMPARISON TABLE")
    print("=" * 80)
    print(results_df.to_string(index=False))
    print("=" * 80)

    print(f"\n[BEST] Best Model Selected: {best_model_name} with F1-Score: {best_f1:.4f}")

    # Save model package
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    model_package = {
        "model": best_model,
        "model_name": best_model_name,
        "feature_names": FEATURE_NAMES,
        "label_mapping": {
            0: "Legitimate Website",
            1: "Phishing Website"
        },
        "metrics": best_metrics,
        "all_results": results
    }

    with open(MODEL_PATH, "wb") as f:
        pickle.dump(model_package, f)

    print(f"Model package saved successfully to: {MODEL_PATH}\n")


if __name__ == "__main__":
    train_and_evaluate()