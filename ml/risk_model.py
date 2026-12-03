"""Modules 4 & 5 - ML-based risk classification and prediction.

A RandomForest classifier predicts the risk level (Low/Medium/High/Critical) of a finding from
nine numeric features (public exposure, data sensitivity, privilege level, ...).

IMPORTANT: no labelled public dataset of AWS misconfigurations exists, so the model is trained on
a synthetic dataset generated from an expert-defined risk formula plus noise. This teaches the model
the *shape* of the risk function and lets it generalise smoothly between rules. To improve it, add
rows labelled by your security team to data/labelled_findings.csv (same columns as FEATURE_NAMES
plus a 'label' column); they are merged into the training set automatically.
"""
import json
import os

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

import config
from core.models import FEATURE_NAMES, SEVERITIES

MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "model.joblib")
METRICS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "metrics.json")
LABELLED_CSV = os.path.join(config.DATA_DIR, "labelled_findings.csv")


def expert_score(f):
    """Expert risk formula, 0-100. Used to label the synthetic training data."""
    public, sens, priv, enc, mfa, log, age, unused, wild = f
    s = (35 * public + 8 * sens + 10 * priv + 6 * enc + 10 * mfa + 3 * log
         + 8 * min(age, 365) / 365 + 4 * min(unused, 365) / 365 + 8 * wild)
    if public and sens >= 2:
        s += 10  # exposed sensitive data is worse than the sum of its parts
    if priv >= 3 and mfa:
        s += 8   # admin without MFA
    return min(s, 100)


def score_to_label(score):
    if score >= 60:
        return 3
    if score >= 40:
        return 2
    if score >= 20:
        return 1
    return 0


def _synthetic(n=8000, seed=42):
    rng = np.random.default_rng(seed)
    X = np.column_stack([
        rng.choice([0, 0.5, 1], n, p=[0.6, 0.1, 0.3]),    # public_exposure
        rng.integers(1, 4, n),                             # data_sensitivity
        rng.integers(0, 4, n),                             # privilege_level
        rng.integers(0, 2, n),                             # encryption_missing
        rng.choice([0, 0.5, 1], n, p=[0.6, 0.1, 0.3]),     # mfa_missing
        rng.integers(0, 2, n),                             # logging_missing
        rng.choice([0, 30, 90, 200, 400, 700], n),         # key_age_days
        rng.choice([0, 0, 50, 100, 200, 365], n),          # unused_days
        rng.integers(0, 2, n),                             # wildcard_scope
    ]).astype(float)
    scores = np.array([expert_score(r) for r in X]) + rng.normal(0, 3, n)  # label noise
    y = np.array([score_to_label(s) for s in scores])
    return X, y


def _load_labelled():
    if not os.path.exists(LABELLED_CSV):
        return None
    import pandas as pd
    df = pd.read_csv(LABELLED_CSV)
    if not set(FEATURE_NAMES + ["label"]).issubset(df.columns):
        return None
    y = df["label"].map({s: i for i, s in enumerate(SEVERITIES)}).fillna(df["label"]).astype(int)
    return df[FEATURE_NAMES].to_numpy(float), y.to_numpy()


def train(force=False):
    global MODEL_PATH, METRICS_PATH
    if os.path.exists(MODEL_PATH) and not force:
        try:
            return joblib.load(MODEL_PATH)
        except Exception:  # noqa: BLE001  (e.g. scikit-learn version mismatch) -> retrain
            pass
    if config.ON_VERCEL:  # project folder is read-only there
        os.makedirs(config.DATA_DIR, exist_ok=True)
        MODEL_PATH = os.path.join(config.DATA_DIR, "model.joblib")
        METRICS_PATH = os.path.join(config.DATA_DIR, "metrics.json")
    X, y = _synthetic()
    extra = _load_labelled()
    if extra is not None:
        X, y = np.vstack([X, extra[0]]), np.concatenate([y, extra[1]])
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, random_state=1, stratify=y)
    model = RandomForestClassifier(n_estimators=150, max_depth=12, random_state=1, n_jobs=-1)
    model.fit(X_tr, y_tr)
    pred = model.predict(X_te)
    metrics = {
        "accuracy": round(float(accuracy_score(y_te, pred)), 4),
        "train_rows": int(len(X_tr)), "test_rows": int(len(X_te)),
        "feature_importance": {n: round(float(i), 4) for n, i in
                               sorted(zip(FEATURE_NAMES, model.feature_importances_), key=lambda t: -t[1])},
        "report": classification_report(y_te, pred, target_names=SEVERITIES, output_dict=True, zero_division=0),
    }
    joblib.dump(model, MODEL_PATH)
    with open(METRICS_PATH, "w") as fh:
        json.dump(metrics, fh, indent=2)
    return model


def load_metrics():
    shipped = os.path.join(os.path.dirname(os.path.abspath(__file__)), "metrics.json")
    for path in (METRICS_PATH, shipped):
        try:
            with open(path) as fh:
                return json.load(fh)
        except (OSError, ValueError):
            continue
    return None


class RiskPredictor:
    def __init__(self):
        self.model = train()

    def predict(self, finding):
        x = np.array([[finding["features"][n] for n in FEATURE_NAMES]], dtype=float)
        proba = self.model.predict_proba(x)[0]
        classes = list(self.model.classes_)
        full = np.zeros(4)
        for c, p in zip(classes, proba):
            full[int(c)] = p
        idx = int(full.argmax())
        score = float(full @ np.array([10, 30, 50, 80]))  # expected risk, 0-100
        return SEVERITIES[idx], float(full[idx]), round(score, 1)
