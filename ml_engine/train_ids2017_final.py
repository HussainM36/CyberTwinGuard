"""
Final IDS2017 model: deduplicated, no Destination Port.

Usage:
    python train_ids2017_final.py --path dataset/MachineLearningCSV
    python train_ids2017_final.py --path dataset/MachineLearningCSV --stride 2   (if RAM is low)
"""
import argparse
import os

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.preprocessing import LabelEncoder

from ids2017_honesty_check import (SHORTCUTS, cap_per_category, load_all,
                                   map_ids2017, new_model)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", required=True)
    ap.add_argument("--stride", type=int, default=1)
    ap.add_argument("--cap", type=int, default=80_000, help="max training rows per category")
    ap.add_argument("--out", default="models")
    ap.add_argument("--reports", default="reports")
    args = ap.parse_args()

    print("Loading data...")
    data, feats = load_all(args.path, args.stride)
    before = len(data)
    data = data.drop_duplicates(subset=feats + ["label"]).reset_index(drop=True)
    print(f"Duplicates removed: {before - len(data):,}")
    data["category"] = data["label"].map(map_ids2017)
    cols = [c for c in feats if c not in SHORTCUTS]

    # ---- Part 1: honest evaluation (first 70% of each day = train, last 30% = test)
    data["pos"] = data.groupby("file").cumcount()
    data["n"] = data.groupby("file")["pos"].transform("max") + 1
    tr = cap_per_category(data[data["pos"] < 0.7 * data["n"]], args.cap)
    te = data[data["pos"] >= 0.7 * data["n"]]

    classes = sorted(tr["category"].unique())
    enc = LabelEncoder().fit(classes)
    te = te[te["category"].isin(classes)]

    print("\nTraining evaluation model...")
    model = new_model()
    model.fit(tr[cols], enc.transform(tr["category"]))
    y = enc.transform(te["category"])
    pred = model.predict(te[cols])

    present = sorted(set(y))  # only classes that really appear in the test part
    names = [classes[i] for i in present]
    text = classification_report(y, pred, labels=present, target_names=names,
                                 digits=4, zero_division=0)
    print("\n=== Honest test (time-ordered split, no Destination Port) ===")
    print(text)

    os.makedirs(args.reports, exist_ok=True)
    with open(os.path.join(args.reports, "classification_report_ids2017_final.txt"), "w") as f:
        f.write("Time-ordered split, deduplicated, Destination Port dropped\n\n" + text)

    cm = confusion_matrix(y, pred, labels=present, normalize="true")
    plt.figure(figsize=(9, 7))
    sns.heatmap(cm, annot=True, fmt=".2f", cmap="Blues", xticklabels=names, yticklabels=names)
    plt.xlabel("Predicted"); plt.ylabel("Actual")
    plt.title("Normalized Confusion Matrix - CIC-IDS2017 (time-ordered test)")
    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()
    plt.savefig(os.path.join(args.reports, "confusion_ids2017_final.png"), dpi=200)
    plt.close()

    # ---- Part 2: final model trained on ALL data (this is the one the project uses)
    print("Training final model on all data...")
    all_c = cap_per_category(data, args.cap)
    classes_all = sorted(all_c["category"].unique())
    enc_all = LabelEncoder().fit(classes_all)
    final = new_model()
    final.fit(all_c[cols], enc_all.transform(all_c["category"]))

    os.makedirs(args.out, exist_ok=True)
    out_file = os.path.join(args.out, "threat_model_ids2017_final.pkl")
    joblib.dump({"model": final, "encoder": enc_all, "features": cols,
                 "note": "dedup, no Destination Port"}, out_file)
    print(f"\nSaved final model -> {out_file}")
    print("Reminder: report the scores above, not scores from the final model "
          "(it has seen all the data).")


if __name__ == "__main__":
    main()