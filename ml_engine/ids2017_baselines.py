"""
IDS2017 baselines: is XGBoost really the best choice?

Usage:
    python ids2017_baselines.py --path dataset/MachineLearningCSV
    python ids2017_baselines.py --path dataset/MachineLearningCSV --stride 2   (if RAM is low)
"""
import argparse
import os
import time

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

from ids2017_honesty_check import (SHORTCUTS, cap_per_category, load_all,
                                   map_ids2017, new_model)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", required=True)
    ap.add_argument("--stride", type=int, default=1)
    ap.add_argument("--cap", type=int, default=50_000)
    ap.add_argument("--reports", default="reports")
    args = ap.parse_args()

    print("Loading data...")
    data, feats = load_all(args.path, args.stride)
    data = data.drop_duplicates(subset=feats + ["label"]).reset_index(drop=True)
    data["category"] = data["label"].map(map_ids2017)
    cols = [c for c in feats if c not in SHORTCUTS]

    # same time-ordered split as the final model
    data["pos"] = data.groupby("file").cumcount()
    data["n"] = data.groupby("file")["pos"].transform("max") + 1
    tr = cap_per_category(data[data["pos"] < 0.7 * data["n"]], args.cap)
    te = data[data["pos"] >= 0.7 * data["n"]]

    classes = sorted(tr["category"].unique())
    enc = LabelEncoder().fit(classes)
    te = te[te["category"].isin(classes)]
    X_tr, y_tr = tr[cols], enc.transform(tr["category"])
    X_te, y = te[cols], enc.transform(te["category"])
    present = sorted(set(y))
    botnet = classes.index("Botnet")
    dos = classes.index("DoS/DDoS")

    models = {
        "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=300)),
        "Decision Tree": DecisionTreeClassifier(max_depth=20, random_state=42),
        "Random Forest": RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=42),
        "XGBoost": new_model(),
    }

    rows = []
    for name, model in models.items():
        print(f"\nTraining {name}...")
        t0 = time.perf_counter()
        model.fit(X_tr, y_tr)
        train_s = time.perf_counter() - t0

        t0 = time.perf_counter()
        pred = model.predict(X_te)
        pred_s = time.perf_counter() - t0

        rec = lambda k: float((pred[y == k] == k).mean()) if (y == k).any() else np.nan
        rows.append({
            "model": name,
            "macro_f1": f1_score(y, pred, labels=present, average="macro", zero_division=0),
            "accuracy": accuracy_score(y, pred),
            "recall_Botnet": rec(botnet),
            "recall_DoS/DDoS": rec(dos),
            "train_seconds": train_s,
            "predict_rows_per_sec": len(X_te) / pred_s,
        })
        print(f"  macro_f1={rows[-1]['macro_f1']:.4f}  train={train_s:.0f}s  "
              f"speed={rows[-1]['predict_rows_per_sec']:,.0f} rows/s")

    out = pd.DataFrame(rows).round(4)
    os.makedirs(args.reports, exist_ok=True)
    out.to_csv(os.path.join(args.reports, "ids2017_baselines.csv"), index=False)
    pd.set_option("display.width", 200, "display.max_columns", 20)
    print("\n================ BASELINE COMPARISON ================")
    print(out.to_string(index=False))
    print(f"\nSaved -> {args.reports}/ids2017_baselines.csv")


if __name__ == "__main__":
    main()