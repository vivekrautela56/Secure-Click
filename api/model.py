# api/model.py
import os
import joblib
import json
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score

# Paths
ARTIFACT_DIR = os.path.join(os.path.dirname(__file__), "model_artifacts")
MODEL_FILE = os.path.join(ARTIFACT_DIR, "secureclick_rf_model.pkl")
META_FILE = os.path.join(ARTIFACT_DIR, "feature_metadata.json")

# Ensure artifact dir exists
os.makedirs(ARTIFACT_DIR, exist_ok=True)

def train_model(train_csv_path, target_col="label", test_size=0.2, sample_frac=None, random_state=42, n_estimators=200):
    """
    Train RandomForest on the provided CSV and save model + feature metadata.
    """
    print("Loading dataset:", train_csv_path)
    df = pd.read_csv(train_csv_path)

    if sample_frac is not None and 0 < sample_frac < 1.0:
        print(f"Sampling {sample_frac*100:.1f}% of data for training")
        df = df.sample(frac=sample_frac, random_state=random_state).reset_index(drop=True)

    if target_col not in df.columns:
        raise ValueError(f"Target column '{target_col}' not found in dataset")

    # Drop obvious text columns that should not be features
    text_cols_candidates = [c for c in df.columns if c.lower() in ('url','domain','title','tld','raw','link','website')]
    if text_cols_candidates:
        print("Dropping text columns:", text_cols_candidates)
        df = df.drop(columns=[c for c in text_cols_candidates if c in df.columns], errors='ignore')

    # Separate features and label
    X = df.drop(columns=[target_col])
    y = df[target_col].astype(int)

    # Coerce all columns to numeric when possible, otherwise NaN -> fill with 0
    X = X.apply(lambda col: pd.to_numeric(col, errors='coerce'))
    # After coercion, fill NA with 0 (safe default)
    X = X.fillna(0.0)

    # Drop columns that are still non-numeric (should be none) or constant
    nunique = X.nunique(dropna=True)
    const_cols = nunique[nunique <= 1].index.tolist()
    if const_cols:
        print(f"Dropping constant columns: {const_cols}")
        X = X.drop(columns=const_cols)

    # Final feature names (order matters)
    feature_names = X.columns.tolist()
    print(f"Number of features after cleanup: {len(feature_names)}")

    # Train/test split
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=test_size, random_state=random_state, stratify=y if len(y.unique()) > 1 else None)

    # Train RandomForest
    model = RandomForestClassifier(n_estimators=n_estimators, n_jobs=-1, random_state=random_state)
    print("Training RandomForest...")
    model.fit(X_train, y_train)

    # Evaluate
    print("Evaluating on test split...")
    y_pred = model.predict(X_test)
    print("Accuracy:", accuracy_score(y_test, y_pred))
    print(classification_report(y_test, y_pred))

    # Persist model and metadata
    joblib.dump(model, MODEL_FILE)
    meta = {"feature_names": feature_names}
    with open(META_FILE, "w") as f:
        json.dump(meta, f)
    print("Saved model ->", MODEL_FILE)
    print("Saved metadata ->", META_FILE)

    return MODEL_FILE, META_FILE

    

def load_model():
    """
    Load trained model and feature metadata; raise if missing.
    Returns (model, feature_names)
    """
    if not os.path.exists(MODEL_FILE) or not os.path.exists(META_FILE):
        raise FileNotFoundError("Trained model or metadata not found. Call train_model() first.")
    model = joblib.load(MODEL_FILE)
    import json
    with open(META_FILE, "r") as f:
        meta = json.load(f)
    feature_names = meta.get("feature_names", [])
    return model, feature_names

def predict_phishing(features: dict):
    """
    Predict phishing probability given a feature dict.
    - features: mapping of feature_name -> value (can be subset)
    Returns: dict { probability: float (0..1), error: optional }
    """
    try:
        model, feature_names = load_model()
    except Exception as e:
        return {"error": f"Model not found: {e}"}

    # Ensure order and default missing features to 0
    x = [ float(features.get(fn, 0.0)) for fn in feature_names ]
    arr = np.array([x])
    if not hasattr(model, "predict_proba"):
        return {"error": "Model does not support predict_proba"}
    prob = model.predict_proba(arr)[0][1]
    return {"probability": float(prob)}

# Convenience CLI when run directly
if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--train_csv", default=os.path.join("data", "final_secureclick_train.csv"), help="Merged training CSV")
    p.add_argument("--sample_frac", type=float, default=None, help="Optional fraction to sample for training (0-1)")
    p.add_argument("--test_size", type=float, default=0.2)
    p.add_argument("--n_estimators", type=int, default=200)
    args = p.parse_args()
    train_model(args.train_csv, test_size=args.test_size, sample_frac=args.sample_frac, n_estimators=args.n_estimators)
