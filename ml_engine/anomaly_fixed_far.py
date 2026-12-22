"""
Anomaly detectors at fixed false-alarm rates (0.1%, 1%, 5%).
Needs models/anomaly_ids2017.pkl from anomaly_ids2017.py.

Usage:
    python anomaly_fixed_far.py --path dataset/MachineLearningCSV
"""
import argparse
import os

import joblib
import numpy as np
import pandas as pd

from anomaly_ids2017 import batched, clean_label
from ids2017_honesty_check import SHORTCUTS, load_all

FARS = [0.001, 0.01, 0.05]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", required=True)
    ap.add_argument("--stride", type=int, default=1)
    ap.add_argument("--model", default="models/anomaly_ids2017.pkl")
    ap.add_argument("--reports", default="reports")
    args = ap.parse_args()

    bundle = joblib.load(args.model)
    iso, qt, ae, cols = bundle["iforest"], bundle["quantile"], bundle["autoencoder"], bundle["features"]

    def ae_score(X):
        Z = qt.transform(X)
        return ((Z - ae.predict(Z)) ** 2).mean(axis=1)

    scorers = {"IsolationForest": lambda X: -iso.score_samples(X), "Autoencoder": ae_score}

    print("Loading data...")
    data, feats = load_all(args.path, args.stride)
    data = data.drop_duplicates(subset=feats + ["label"]).reset_index(drop=True)
    data["label"] = clean_label(data["label"])
    rest = data[data["day"] != "monday"].reset_index(drop=True)

    print(f"Scoring {len(rest):,} rows (several minutes)...")
    for name, fn in scorers.items():
        rest[name] = batched(fn, rest[cols])

    benign = rest[rest["label"] == "BENIGN"]
    rng = np.random.default_rng(42)
    half = rng.random(len(benign)) < 0.5
    calib, held = benign[half], benign[~half]      # set the alarm level / check it
    attacks = rest[rest["label"] != "BENIGN"]

    thr = {n: {f: float(np.quantile(calib[n], 1 - f)) for f in FARS} for n in scorers}

    print("\n=== Did we really get the false-alarm rate we asked for? (checked on unseen normal traffic) ===")
    for n in scorers:
        print(f"  {n:16s}", "  ".join(
            f"target {f*100:g}% -> real {((held[n] > thr[n][f]).mean())*100:.2f}%" for f in FARS))

    rows = []
    for lab, g in attacks.groupby("label"):
        row = {"attack": lab, "rows": len(g)}
        for n in scorers:
            for f in FARS:
                row[f"{n[:3]}@{f*100:g}%"] = round((g[n] > thr[n][f]).mean() * 100, 1)
        rows.append(row)
    res = pd.DataFrame(rows)

    big = res[res["rows"] >= 100]
    avg = {"attack": "AVERAGE (attacks with >=100 rows)", "rows": int(big["rows"].sum())}
    for c in res.columns[2:]:
        avg[c] = round(big[c].mean(), 1)
    res = pd.concat([res, pd.DataFrame([avg])], ignore_index=True)

    pd.set_option("display.width", 250, "display.max_columns", 20)
    print("\n=== % of each attack flagged at each allowed false-alarm rate ===")
    print("(Iso = Isolation Forest, Aut = Autoencoder; @0.1% means only 1 in 1000 normal flows may be wrongly flagged)")
    print(res.to_string(index=False))

    os.makedirs(args.reports, exist_ok=True)
    res.to_csv(os.path.join(args.reports, "anomaly_ids2017_fixed_far.csv"), index=False)
    print(f"\nSaved -> {args.reports}/anomaly_ids2017_fixed_far.csv")


if __name__ == "__main__":
    main()