"""
CyberTwinGuard - insider threat / data theft detector (CERT r4.2)

Usage:
    python train_cert.py
    python train_cert.py --data dataset/r4.2/r4.2 --answers dataset/answers
"""
import argparse
import glob
import os
import re

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.metrics import (average_precision_score, classification_report,
                             confusion_matrix, roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit
from xgboost import XGBClassifier

ID_RE = re.compile(r"\{\w{4}-\w{8}-\w{8}\}")
INTERNAL_DOMAIN = "dtaa.com"


def load_malicious_ids(answers_dir):
    ids = set()
    files = [
        f for f in glob.glob(os.path.join(answers_dir, "**", "*"), recursive=True)
        if os.path.isfile(f) and re.search(r"r4\.2-\d", f.replace("\\", "/"))
    ]
    for f in files:
        with open(f, encoding="latin-1", errors="ignore") as fh:
            ids.update(ID_RE.findall(fh.read()))
    print(f"Answer files read: {len(files)} | malicious event IDs found: {len(ids)}")
    return ids


USECOLS = {
    "logon": ["id", "date", "user", "activity"],
    "device": ["id", "date", "user", "activity"],
    "file": ["id", "date", "user"],
    "email": ["id", "date", "user", "to", "cc", "bcc", "size", "attachments"],
}


def process(path, kind, mal_ids, chunksize=500_000):
    parts = []
    for chunk in pd.read_csv(path, usecols=USECOLS[kind], chunksize=chunksize,
                             encoding="latin-1"):
        dt = pd.to_datetime(chunk["date"], format="%m/%d/%Y %H:%M:%S", errors="coerce")
        after = ((dt.dt.hour < 7) | (dt.dt.hour >= 18)).astype(int)
        weekend = (dt.dt.dayofweek >= 5).astype(int)

        out = pd.DataFrame({"user": chunk["user"], "day": dt.dt.normalize()})
        out[f"mal_{kind}"] = chunk["id"].isin(mal_ids).astype(int)

        if kind == "logon":
            on = (chunk["activity"] == "Logon").astype(int)
            out["logon_n"] = on
            out["logoff_n"] = 1 - on
            out["logon_after_hours"] = on * after
            out["logon_weekend"] = on * weekend
        elif kind == "device":
            con = (chunk["activity"] == "Connect").astype(int)
            out["usb_connect_n"] = con
            out["usb_after_hours"] = con * after
            out["usb_weekend"] = con * weekend
        elif kind == "file":
            out["file_n"] = 1
            out["file_after_hours"] = after
            out["file_weekend"] = weekend
        elif kind == "email":
            recips = (chunk["to"].fillna("") + ";" + chunk["cc"].fillna("")
                      + ";" + chunk["bcc"].fillna(""))
            external = recips.str.contains(rf"@(?!{re.escape(INTERNAL_DOMAIN)})",
                                           regex=True).astype(int)
            out["email_n"] = 1
            out["email_external_n"] = external
            out["email_attach_n"] = pd.to_numeric(chunk["attachments"], errors="coerce").fillna(0)
            out["email_size_sum"] = pd.to_numeric(chunk["size"], errors="coerce").fillna(0)
            out["email_after_hours"] = after

        out = out.dropna(subset=["day"])
        parts.append(out.groupby(["user", "day"], as_index=False).sum())
        print(f"  {kind}: processed {len(parts)} chunk(s)")

    return pd.concat(parts).groupby(["user", "day"], as_index=False).sum()


def save_reports(model, features, y_te, pred, proba, report_dir):
    os.makedirs(report_dir, exist_ok=True)
    labels = ["Normal", "Insider threat"]

    text = classification_report(y_te, pred, target_names=labels, digits=4, zero_division=0)
    with open(os.path.join(report_dir, "classification_report_cert42.txt"), "w") as f:
        f.write(text)
        f.write(f"\nPR-AUC : {average_precision_score(y_te, proba):.4f}\n")
        f.write(f"ROC-AUC: {roc_auc_score(y_te, proba):.4f}\n")

    cm = confusion_matrix(y_te, pred, labels=[0, 1], normalize="true")
    plt.figure(figsize=(5.5, 4.5))
    sns.heatmap(cm, annot=True, fmt=".2f", cmap="Blues",
                xticklabels=labels, yticklabels=labels)
    plt.xlabel("Predicted")
    plt.ylabel("Actual")
    plt.title("Normalized Confusion Matrix - CERT r4.2")
    plt.tight_layout()
    plt.savefig(os.path.join(report_dir, "confusion_cert42.png"), dpi=200)
    plt.close()

    imp = pd.Series(model.feature_importances_, index=features).nlargest(15)
    plt.figure(figsize=(8, 6))
    imp[::-1].plot(kind="barh", color="#2b6cb0")
    plt.xlabel("Importance")
    plt.title("Top Features - CERT r4.2 insider detector")
    plt.tight_layout()
    plt.savefig(os.path.join(report_dir, "feature_importance_cert42.png"), dpi=200)
    plt.close()
    print(f"\nReports saved in '{report_dir}/' (cert42)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="dataset/r4.2/r4.2")
    ap.add_argument("--answers", default="dataset/answers")
    ap.add_argument("--out", default="models")
    ap.add_argument("--reports", default="reports")
    args = ap.parse_args()

    mal_ids = load_malicious_ids(args.answers)
    if not mal_ids:
        raise SystemExit("No malicious IDs found. Check the --answers path "
                         "(it should contain the r4.2-1, r4.2-2, r4.2-3 folders).")

    feats = None
    for kind in ["logon", "device", "file", "email"]:
        path = os.path.join(args.data, f"{kind}.csv")
        print(f"\nProcessing {path}")
        agg = process(path, kind, mal_ids)
        feats = agg if feats is None else feats.merge(agg, on=["user", "day"], how="outer")

    feats = feats.fillna(0)
    mal_cols = [c for c in feats.columns if c.startswith("mal_")]
    feats["label"] = (feats[mal_cols].sum(axis=1) > 0).astype(int)
    feats = feats.drop(columns=mal_cols)
    feats["dow"] = feats["day"].dt.dayofweek

    n_pos, n_tot = int(feats["label"].sum()), len(feats)
    print(f"\nUser-days: {n_tot} | malicious user-days: {n_pos} "
          f"({100 * n_pos / n_tot:.3f}%) | insider users: "
          f"{feats.loc[feats.label == 1, 'user'].nunique()}")
    if n_pos == 0:
        raise SystemExit("No malicious user-days matched. The IDs may not match the log files.")

    feature_cols = [c for c in feats.columns if c not in ("user", "day", "label")]
    X, y, groups = feats[feature_cols].astype("float32"), feats["label"], feats["user"]

    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    tr, te = next(gss.split(X, y, groups))
    X_tr, X_te, y_tr, y_te = X.iloc[tr], X.iloc[te], y.iloc[tr], y.iloc[te]
    print(f"Train malicious: {int(y_tr.sum())} | Test malicious: {int(y_te.sum())}")

    model = XGBClassifier(
        n_estimators=300, max_depth=6, learning_rate=0.05,
        subsample=0.8, colsample_bytree=0.8,
        scale_pos_weight=(y_tr == 0).sum() / max(1, (y_tr == 1).sum()),
        tree_method="hist", eval_metric="aucpr", n_jobs=-1, random_state=42,
    )
    print("\nTraining...")
    model.fit(X_tr, y_tr)

    proba = model.predict_proba(X_te)[:, 1]
    pred = (proba >= 0.5).astype(int)
    print("\n=== Classification report (test users unseen in training) ===")
    print(classification_report(y_te, pred, target_names=["Normal", "Insider threat"],
                                digits=4, zero_division=0))
    print(f"PR-AUC : {average_precision_score(y_te, proba):.4f}")
    print(f"ROC-AUC: {roc_auc_score(y_te, proba):.4f}")

    save_reports(model, feature_cols, y_te, pred, proba, args.reports)

    os.makedirs(args.out, exist_ok=True)
    out_file = os.path.join(args.out, "threat_model_cert42.pkl")
    joblib.dump({"model": model, "features": feature_cols, "threshold": 0.5}, out_file)
    print(f"Saved model -> {out_file}")


if __name__ == "__main__":
    main()