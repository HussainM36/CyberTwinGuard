"""
CyberTwinGuard - threat detection model training (XGBoost) + reports

Usage:
    python train_model.py --dataset ids2017 --path dataset/MachineLearningCSV
    python train_model.py --dataset iot2023 --path dataset/MERGED_CSV
"""
import argparse
import glob
import os

import joblib
import matplotlib
matplotlib.use("Agg")  # save images without opening a window
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier


def map_ids2017(label):
    l = label.strip().lower()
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


def map_iot2023(label):
    l = label.strip().lower()
    if l in ("benigntraffic", "benign"):
        return "Benign"
    if l.startswith("ddos") or l.startswith("dos"):
        return "DoS/DDoS"
    if l.startswith("recon") or "vulnerabilityscan" in l:
        return "Reconnaissance"
    if l.startswith("mirai"):
        return "Botnet"
    if "bruteforce" in l:
        return "Brute Force"
    if l.startswith("mitm") or "spoofing" in l:
        return "Spoofing/MITM"
    if any(k in l for k in ["sql", "xss", "commandinjection", "uploading", "browserhijacking"]):
        return "Web Attack"
    if "backdoor" in l:
        return "Malware"
    return "Other"


MAPPERS = {"ids2017": map_ids2017, "iot2023": map_iot2023}


def sample_per_label(df, cap):
    return pd.concat(
        [g.sample(min(len(g), cap), random_state=42) for _, g in df.groupby("label")]
    )


def load_dataset(path, cap_per_class, mapper):
    files = sorted(glob.glob(os.path.join(path, "**", "*.csv"), recursive=True))
    if not files:
        raise SystemExit(f"No CSV files found under: {path}")
    print(f"Found {len(files)} CSV files")

    parts = []
    for f in files:
        print("  reading", os.path.basename(f))
        for chunk in pd.read_csv(f, chunksize=200_000, encoding="latin-1", low_memory=False):
            chunk.columns = [c.strip() for c in chunk.columns]
            label_col = next((c for c in chunk.columns if c.lower() == "label"), None)
            if label_col is None:
                raise SystemExit(f"No 'label' column in {f}")
            chunk = chunk.rename(columns={label_col: "label"})
            parts.append(sample_per_label(chunk, cap_per_class))

    df = sample_per_label(pd.concat(parts, ignore_index=True), cap_per_class)
    df["category"] = df["label"].astype(str).map(mapper)
    return df.reset_index(drop=True)


def clean(df):
    feature_cols = [c for c in df.columns if c not in ("label", "category")]
    X = df[feature_cols].apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)
    keep = X.notna().all(axis=1)
    X, y = X[keep], df.loc[keep, "category"]
    X = X.loc[:, X.nunique() > 1]
    return X.astype("float32"), y


def save_reports(name, model, enc, X, y_te, pred, report_dir):
    os.makedirs(report_dir, exist_ok=True)
    labels = list(enc.classes_)

    # 1. classification report (text + csv)
    text = classification_report(y_te, pred, target_names=labels, digits=4)
    with open(os.path.join(report_dir, f"classification_report_{name}.txt"), "w") as f:
        f.write(text)
    pd.DataFrame(
        classification_report(y_te, pred, target_names=labels, output_dict=True)
    ).T.to_csv(os.path.join(report_dir, f"classification_report_{name}.csv"))

    # 2. normalized confusion matrix heatmap
    cm = confusion_matrix(y_te, pred, normalize="true")
    plt.figure(figsize=(9, 7))
    sns.heatmap(cm, annot=True, fmt=".2f", cmap="Blues",
                xticklabels=labels, yticklabels=labels)
    plt.xlabel("Predicted")
    plt.ylabel("Actual")
    plt.title(f"Normalized Confusion Matrix - {name}")
    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()
    plt.savefig(os.path.join(report_dir, f"confusion_{name}.png"), dpi=200)
    plt.close()

    # 3. top-15 feature importance
    imp = pd.Series(model.feature_importances_, index=X.columns).nlargest(15)
    plt.figure(figsize=(8, 6))
    imp[::-1].plot(kind="barh", color="#2b6cb0")
    plt.xlabel("Importance")
    plt.title(f"Top 15 Features - {name}")
    plt.tight_layout()
    plt.savefig(os.path.join(report_dir, f"feature_importance_{name}.png"), dpi=200)
    plt.close()

    print(f"\nReports saved in '{report_dir}/':")
    print(f"  classification_report_{name}.txt / .csv")
    print(f"  confusion_{name}.png")
    print(f"  feature_importance_{name}.png")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", choices=MAPPERS.keys(), required=True)
    ap.add_argument("--path", required=True)
    ap.add_argument("--cap", type=int, default=50_000)
    ap.add_argument("--out", default="models")
    ap.add_argument("--reports", default="reports")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    df = load_dataset(args.path, args.cap, MAPPERS[args.dataset])
    print("\nCategory counts:\n", df["category"].value_counts().to_string())

    X, y = clean(df)
    enc = LabelEncoder()
    y_enc = enc.fit_transform(y)

    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y_enc, test_size=0.2, stratify=y_enc, random_state=42
    )

    model = XGBClassifier(
        n_estimators=200, max_depth=8, learning_rate=0.1,
        tree_method="hist", objective="multi:softprob",
        n_jobs=-1, random_state=42,
    )
    print("\nTraining...")
    model.fit(X_tr, y_tr)

    pred = model.predict(X_te)
    print("\n=== Classification report ===")
    print(classification_report(y_te, pred, target_names=enc.classes_, digits=4))

    save_reports(args.dataset, model, enc, X, y_te, pred, args.reports)

    out_file = os.path.join(args.out, f"threat_model_{args.dataset}.pkl")
    joblib.dump({"model": model, "encoder": enc, "features": list(X.columns)}, out_file)
    print(f"\nSaved model -> {out_file}")


if __name__ == "__main__":
    main()