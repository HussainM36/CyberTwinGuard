"""
Anomaly detection on CIC-IDS2017: learn NORMAL traffic (Monday), flag anything unusual.

Usage:
    python anomaly_ids2017.py --path dataset/MachineLearningCSV
    python anomaly_ids2017.py --path dataset/MachineLearningCSV --stride 2   (if RAM is low)
"""
import argparse
import os

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import QuantileTransformer

from ids2017_honesty_check import SHORTCUTS, load_all


def clean_label(s):
    return s.str.replace(r"[^\x00-\x7F]+", "-", regex=True).str.strip()


def batched(fn, X, bs=200_000):
    return np.concatenate([fn(X.iloc[i:i + bs]) for i in range(0, len(X), bs)])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", required=True)
    ap.add_argument("--stride", type=int, default=1)
    ap.add_argument("--train-rows", type=int, default=200_000)
    ap.add_argument("--far", type=float, default=0.01, help="target false alarm rate")
    ap.add_argument("--out", default="models")
    ap.add_argument("--reports", default="reports")
    args = ap.parse_args()

    print("Loading data...")
    data, feats = load_all(args.path, args.stride)
    data = data.drop_duplicates(subset=feats + ["label"]).reset_index(drop=True)
    data["label"] = clean_label(data["label"])
    cols = [c for c in feats if c not in SHORTCUTS]

    data["pos"] = data.groupby("file").cumcount()
    data["frac"] = data["pos"] / (data.groupby("file")["pos"].transform("max") + 1)

    monday = data[data["day"] == "monday"]
    print("Labels seen on Monday:", monday["label"].unique())
    mon_tr = monday[monday["frac"] < 0.7]
    mon_va = monday[monday["frac"] >= 0.7]
    rest = data[data["day"] != "monday"].reset_index(drop=True)

    X_tr = mon_tr[cols].sample(min(args.train_rows, len(mon_tr)), random_state=42)
    print(f"\nTraining on {len(X_tr):,} normal rows | threshold set on {len(mon_va):,} "
          f"held-out normal rows | testing on {len(rest):,} rows from Tue-Fri")

    # ---- detector 1: Isolation Forest
    print("\nTraining Isolation Forest...")
    iso = IsolationForest(n_estimators=200, max_samples=512, n_jobs=-1, random_state=42)
    iso.fit(X_tr)
    iso_score = lambda X: -iso.score_samples(X)

    # ---- detector 2: autoencoder (learns to rebuild normal traffic)
    print("Training autoencoder (a few minutes)...")
    qt = QuantileTransformer(n_quantiles=1000, output_distribution="normal",
                             subsample=200_000, random_state=42).fit(X_tr)
    Z_tr = qt.transform(X_tr)
    ae = MLPRegressor(hidden_layer_sizes=(48, 16, 48), max_iter=40, batch_size=512,
                      early_stopping=True, n_iter_no_change=5, random_state=42)
    ae.fit(Z_tr, Z_tr)

    def ae_score(X):
        Z = qt.transform(X)
        return ((Z - ae.predict(Z)) ** 2).mean(axis=1)

    detectors = {"IsolationForest": iso_score, "Autoencoder": ae_score}

    # ---- thresholds from held-out NORMAL traffic only (no attacks used)
    thr = {}
    for name, fn in detectors.items():
        s = batched(fn, mon_va[cols])
        thr[name] = float(np.percentile(s, 100 * (1 - args.far)))
        print(f"  {name}: threshold = {thr[name]:.4f}")

    # ---- score Tuesday-Friday
    print("\nScoring Tuesday-Friday...")
    for name, fn in detectors.items():
        rest[name] = batched(fn, rest[cols])
        rest[name + "_flag"] = rest[name] > thr[name]

    benign = rest[rest["label"] == "BENIGN"]
    ben_sample = benign.sample(min(100_000, len(benign)), random_state=42)

    print("\n=== False alarms on NORMAL traffic ===")
    print(f"Target: {args.far*100:.1f}% (set on Monday)")
    for name in detectors:
        print(f"  {name:16s} real false alarm rate on Tue-Fri normal traffic: "
              f"{benign[name + '_flag'].mean()*100:.2f}%")

    rows = []
    for lab, g in rest[rest["label"] != "BENIGN"].groupby("label"):
        row = {"attack": lab, "day": g["day"].iloc[0], "rows": len(g)}
        for name in detectors:
            row[f"{name}_detected_%"] = round(g[name + "_flag"].mean() * 100, 1)
            y = np.r_[np.zeros(len(ben_sample)), np.ones(len(g))]
            sc = np.r_[ben_sample[name].values, g[name].values]
            row[f"{name}_AUC"] = round(roc_auc_score(y, sc), 3)
        rows.append(row)
    res = pd.DataFrame(rows).sort_values("day")

    pd.set_option("display.width", 250, "display.max_columns", 20)
    print("\n=== How much of each attack is flagged as 'unusual'? (none of these attacks were used in training) ===")
    print(res.to_string(index=False))

    os.makedirs(args.reports, exist_ok=True)
    res.to_csv(os.path.join(args.reports, "anomaly_ids2017.csv"), index=False)
    os.makedirs(args.out, exist_ok=True)
    joblib.dump({"iforest": iso, "quantile": qt, "autoencoder": ae,
                 "thresholds": thr, "features": cols, "far": args.far},
                os.path.join(args.out, "anomaly_ids2017.pkl"))
    print("\nSaved -> models/anomaly_ids2017.pkl and reports/anomaly_ids2017.csv")
    print("Compare with the supervised model on unseen attacks: "
          "reports/ids2017_unseen_attacks.txt (about 0% for Botnet, PortScan, DDoS).")


if __name__ == "__main__":
    main()