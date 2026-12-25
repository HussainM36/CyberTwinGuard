"""
IDS2017 honesty check: is 99.92% real?

Usage:
    python ids2017_honesty_check.py --path dataset/MachineLearningCSV
    python ids2017_honesty_check.py --path dataset/MachineLearningCSV --stride 2   (if RAM is low)
"""
import argparse
import glob
import os

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday"]
SHORTCUTS = ["Destination Port"]


def map_ids2017(label):
    l = str(label).strip().lower()
    if l == "benign":
        return "Benign"
    if l.startswith("web attack"):
        return "Web Attack"
    if "patator" in l:
        return "Brute Force"
    if l == "portscan":
        return "Reconnaissance"
    if l == "bot":
        return "Botnet"
    if l == "infiltration":
        return "Infiltration"
    if "dos" in l or "ddos" in l or l == "heartbleed":
        return "DoS/DDoS"
    return "Other"


def load_all(path, stride):
    files = sorted(glob.glob(os.path.join(path, "**", "*.csv"), recursive=True))
    if not files:
        raise SystemExit(f"No CSV files found under {path}")
    parts, feats = [], None
    for f in files:
        name = os.path.basename(f)
        day = next((d for d in DAYS if name.lower().startswith(d)), "unknown")
        df = pd.read_csv(f, encoding="latin-1", low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        label_col = next(c for c in df.columns if c.lower() == "label")
        df = df.rename(columns={label_col: "label"})
        if feats is None:
            feats = [c for c in df.columns if c != "label"]
        df[feats] = df[feats].apply(pd.to_numeric, errors="coerce")
        df = df.replace([np.inf, -np.inf], np.nan).dropna()
        df[feats] = df[feats].astype("float32")
        df = df.iloc[::stride]
        df["day"], df["file"] = day, name
        parts.append(df)
        print(f"  loaded {name}: {len(df):,} rows (day={day})")
    return pd.concat(parts, ignore_index=True), feats


def cap_per_category(df, cap):
    return pd.concat([g.sample(min(len(g), cap), random_state=42)
                      for _, g in df.groupby("category")])


def new_model(binary=False):
    return XGBClassifier(
        n_estimators=150, max_depth=8, learning_rate=0.1, tree_method="hist",
        n_jobs=-1, random_state=42,
        objective="binary:logistic" if binary else "multi:softprob")


def run_multiclass(name, tr, te, feats, drop, cap=50_000, show_importance=False):
    cols = [c for c in feats if c not in drop]
    tr = cap_per_category(tr, cap)
    classes = sorted(tr["category"].unique())
    enc = LabelEncoder().fit(classes)
    not_in_train = sorted(set(te["category"]) - set(classes))
    te = te[te["category"].isin(classes)]

    model = new_model()
    model.fit(tr[cols], enc.transform(tr["category"]))
    y = enc.transform(te["category"])
    pred = model.predict(te[cols])

    row = {"experiment": name, "train_rows": len(tr), "test_rows": len(te),
           "accuracy": accuracy_score(y, pred),
           "macro_f1": f1_score(y, pred, average="macro"),
           "classes_missing_from_train": ", ".join(not_in_train) or "-"}
    for i, c in enumerate(classes):
        m = y == i
        row[f"recall_{c}"] = float((pred[m] == i).mean()) if m.any() else np.nan

    if show_importance:
        imp = pd.Series(model.feature_importances_, index=cols).nlargest(8)
        print("\nTop 8 features in E1 (is one column dominating?):")
        print(imp.round(4).to_string())
    print(f"  done: {name}  acc={row['accuracy']:.4f}  macro_f1={row['macro_f1']:.4f}")
    return row


def run_unseen_attacks(data, feats, drop):
    cols = [c for c in feats if c not in drop]
    tr = cap_per_category(data[data["day"].isin(["monday", "tuesday", "wednesday"])], 60_000)
    te = data[data["day"].isin(["thursday", "friday"])].reset_index(drop=True)
    model = new_model(binary=True)
    model.fit(tr[cols], (tr["category"] != "Benign").astype(int))
    pred = model.predict(te[cols])
    lines = ["Trained on Mon-Wed attack types: " + ", ".join(
        sorted(set(tr["category"]) - {"Benign"}))]
    for cat in sorted(te["category"].unique()):
        m = (te["category"] == cat).values
        if cat == "Benign":
            lines.append(f"  Benign   -> false alarm rate: {pred[m].mean()*100:.2f}%  (n={m.sum():,})")
        else:
            lines.append(f"  {cat:15s} (NEVER seen in training) -> detected: "
                         f"{pred[m].mean()*100:.1f}%  (n={m.sum():,})")
    return lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", required=True)
    ap.add_argument("--stride", type=int, default=1, help="keep every Nth row (saves RAM)")
    ap.add_argument("--reports", default="reports")
    args = ap.parse_args()

    print("Loading data (this can take a few minutes)...")
    data, feats = load_all(args.path, args.stride)

    before = len(data)
    data = data.drop_duplicates(subset=feats + ["label"]).reset_index(drop=True)
    print(f"\nDuplicates removed: {before - len(data):,} of {before:,} rows "
          f"({100*(before-len(data))/before:.1f}%)")
    data["category"] = data["label"].map(map_ids2017)
    print(data["category"].value_counts().to_string())

    rows = []

    print("\nE1: remove duplicates, random split")
    tr, te = train_test_split(data, test_size=0.2, stratify=data["category"], random_state=42)
    rows.append(run_multiclass("E1 dedup + random split", tr, te, feats, [], show_importance=True))

    print("E2: same, but drop Destination Port")
    rows.append(run_multiclass("E2 + drop Destination Port", tr, te, feats, SHORTCUTS))

    data["pos"] = data.groupby("file").cumcount()
    data["n"] = data.groupby("file")["pos"].transform("max") + 1
    o_tr, o_te = data[data["pos"] < 0.7 * data["n"]], data[data["pos"] >= 0.7 * data["n"]]

    print("E3: ordered split (first 70% of each day = train, last 30% = test)")
    rows.append(run_multiclass("E3 ordered split", o_tr, o_te, feats, []))

    print("E4: ordered split + drop Destination Port (strictest)")
    rows.append(run_multiclass("E4 ordered + drop port", o_tr, o_te, feats, SHORTCUTS))

    print("E5: unseen-attack test (binary)")
    unseen_lines = run_unseen_attacks(data, feats, SHORTCUTS)

    summary = pd.DataFrame(rows).round(4)
    os.makedirs(args.reports, exist_ok=True)
    summary.to_csv(os.path.join(args.reports, "ids2017_honesty_check.csv"), index=False)
    with open(os.path.join(args.reports, "ids2017_unseen_attacks.txt"), "w") as f:
        f.write("\n".join(unseen_lines))

    pd.set_option("display.width", 250, "display.max_columns", 30)
    print("\n================ SUMMARY ================")
    print(summary[["experiment", "accuracy", "macro_f1", "classes_missing_from_train"]].to_string(index=False))
    print("\nPer-class recall:")
    print(summary[["experiment"] + [c for c in summary.columns if c.startswith("recall_")]].to_string(index=False))
    print("\n=== E5: can it catch attacks it has never seen? ===")
    print("\n".join(unseen_lines))
    print(f"\nSaved in '{args.reports}/': ids2017_honesty_check.csv, ids2017_unseen_attacks.txt")


if __name__ == "__main__":
    main()