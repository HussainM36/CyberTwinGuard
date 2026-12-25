"""
CyberTwinGuard - insider threat detector v2 (CERT r4.2) with per-user baselines

Usage:
    python train_cert_v2.py
    python train_cert_v2.py --rebuild     (re-read the raw CSVs and refresh the cache)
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
                             confusion_matrix, precision_recall_curve, roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit
from xgboost import XGBClassifier

ID_RE = re.compile(r"\{\w{4}-\w{8}-\w{8}\}")
INTERNAL_DOMAIN = "dtaa.com"
TAG = "cert42_v2"

USECOLS = {
    "logon": ["id", "date", "user", "pc", "activity"],
    "device": ["id", "date", "user", "activity"],
    "file": ["id", "date", "user"],
    "email": ["id", "date", "user", "to", "cc", "bcc", "size", "attachments"],
}

BASE_COLS = ["logon_n", "logon_after_hours", "logon_pc_n", "usb_connect_n",
             "usb_after_hours", "file_n", "file_after_hours", "email_n",
             "email_external_n", "email_attach_n", "email_size_sum"]
ROLL_COLS = ["usb_connect_n", "file_n", "email_external_n", "logon_after_hours"]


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


def process(path, kind, mal_ids, chunksize=500_000):
    parts = []
    for chunk in pd.read_csv(path, usecols=USECOLS[kind], chunksize=chunksize,
                             encoding="latin-1"):
        dt = pd.to_datetime(chunk["date"], format="%m/%d/%Y %H:%M:%S", errors="coerce")
        after = ((dt.dt.hour < 7) | (dt.dt.hour >= 18)).astype(int)
        weekend = (dt.dt.day_of_week >= 5).astype(int)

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
        summed = out.groupby(["user", "day"]).sum()
        if kind == "logon":  # distinct PCs per user-day (approximate across chunks)
            tmp = out[["user", "day"]].join(chunk["pc"])
            summed["logon_pc_n"] = tmp.groupby(["user", "day"])["pc"].nunique()
        parts.append(summed.reset_index())
        print(f"  {kind}: processed {len(parts)} chunk(s)")

    return pd.concat(parts).groupby(["user", "day"], as_index=False).sum()


def build_userdays(data_dir, mal_ids):
    feats = None
    for kind in ["logon", "device", "file", "email"]:
        path = os.path.join(data_dir, f"{kind}.csv")
        print(f"\nProcessing {path}")
        agg = process(path, kind, mal_ids)
        feats = agg if feats is None else feats.merge(agg, on=["user", "day"], how="outer")
    feats = feats.fillna(0)
    mal_cols = [c for c in feats.columns if c.startswith("mal_")]
    feats["label"] = (feats[mal_cols].sum(axis=1) > 0).astype(int)
    return feats.drop(columns=mal_cols)


def add_baseline_features(feats):
    """Compare each day with the user's OWN earlier history (past days only)."""
    feats = feats.sort_values(["user", "day"]).reset_index(drop=True)
    users = feats["user"]
    for c in BASE_COLS:
        shifted = feats.groupby("user")[c].shift(1)
        mean = shifted.groupby(users).expanding(min_periods=5).mean().reset_index(level=0, drop=True)
        std = shifted.groupby(users).expanding(min_periods=5).std().reset_index(level=0, drop=True)
        feats[f"{c}_z"] = ((feats[c] - mean) / (std.fillna(0) + 1)).fillna(0)
        feats[f"{c}_ratio"] = feats[c] / (mean.fillna(0) + 1)
    for c in ROLL_COLS:
        feats[f"{c}_last7"] = feats.groupby("user")[c].transform(
            lambda s: s.rolling(7, min_periods=1).sum())
    feats["dow"] = feats["day"].dt.day_of_week
    return feats


def best_threshold(y_val, proba_val):
    p, r, t = precision_recall_curve(y_val, proba_val)
    f1 = 2 * p[:-1] * r[:-1] / (p[:-1] + r[:-1] + 1e-9)
    return float(t[int(np.argmax(f1))])


def topk_report(y_te, proba, users_te, frac):
    k = max(1, int(len(proba) * frac))
    top = np.argsort(-proba)[:k]
    caught_days = int(y_te.values[top].sum())
    total_days = int(y_te.sum())
    insiders = set(users_te[y_te.values == 1])
    flagged = set(users_te.values[top])
    caught_users = len(insiders & flagged)
    return (f"Flag top {frac*100:.0f}% riskiest user-days ({k} days): "
            f"{caught_days}/{total_days} malicious days found "
            f"({100*caught_days/max(1,total_days):.1f}%), "
            f"{caught_users}/{len(insiders)} insider users caught "
            f"({100*caught_users/max(1,len(insiders)):.1f}%)")


def save_reports(model, features, y_te, pred, proba, extra_lines, report_dir):
    os.makedirs(report_dir, exist_ok=True)
    labels = ["Normal", "Insider threat"]
    text = classification_report(y_te, pred, target_names=labels, digits=4, zero_division=0)
    with open(os.path.join(report_dir, f"classification_report_{TAG}.txt"), "w") as f:
        f.write(text)
        f.write(f"\nPR-AUC : {average_precision_score(y_te, proba):.4f}\n")
        f.write(f"ROC-AUC: {roc_auc_score(y_te, proba):.4f}\n\n")
        f.write("\n".join(extra_lines) + "\n")

    cm = confusion_matrix(y_te, pred, labels=[0, 1], normalize="true")
    plt.figure(figsize=(5.5, 4.5))
    sns.heatmap(cm, annot=True, fmt=".2f", cmap="Blues",
                xticklabels=labels, yticklabels=labels)
    plt.xlabel("Predicted"); plt.ylabel("Actual")
    plt.title("Normalized Confusion Matrix - CERT r4.2 (v2)")
    plt.tight_layout()
    plt.savefig(os.path.join(report_dir, f"confusion_{TAG}.png"), dpi=200)
    plt.close()

    imp = pd.Series(model.feature_importances_, index=features).nlargest(15)
    plt.figure(figsize=(8, 6))
    imp[::-1].plot(kind="barh", color="#2b6cb0")
    plt.xlabel("Importance")
    plt.title("Top Features - CERT r4.2 insider detector (v2)")
    plt.tight_layout()
    plt.savefig(os.path.join(report_dir, f"feature_importance_{TAG}.png"), dpi=200)
    plt.close()
    print(f"\nReports saved in '{report_dir}/' ({TAG})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="dataset/r4.2/r4.2")
    ap.add_argument("--answers", default="dataset/answers")
    ap.add_argument("--out", default="models")
    ap.add_argument("--reports", default="reports")
    ap.add_argument("--cache", default="cache/cert42_userdays.pkl")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()

    if os.path.exists(args.cache) and not args.rebuild:
        print(f"Loading cached user-day table: {args.cache}")
        base = pd.read_pickle(args.cache)
    else:
        mal_ids = load_malicious_ids(args.answers)
        if not mal_ids:
            raise SystemExit("No malicious IDs found. Check the --answers path.")
        base = build_userdays(args.data, mal_ids)
        os.makedirs(os.path.dirname(args.cache), exist_ok=True)
        base.to_pickle(args.cache)
        print(f"Cached user-day table -> {args.cache}")

    feats = add_baseline_features(base)
    n_pos, n_tot = int(feats["label"].sum()), len(feats)
    print(f"\nUser-days: {n_tot} | malicious: {n_pos} ({100*n_pos/n_tot:.3f}%) | "
          f"insider users: {feats.loc[feats.label == 1, 'user'].nunique()}")

    feature_cols = [c for c in feats.columns if c not in ("user", "day", "label")]
    X = feats[feature_cols].astype("float32")
    y, groups = feats["label"], feats["user"]
    print(f"Number of features: {len(feature_cols)}")

    # users never overlap between train / validation / test
    trv, te = next(GroupShuffleSplit(1, test_size=0.2, random_state=42).split(X, y, groups))
    tr_rel, va_rel = next(GroupShuffleSplit(1, test_size=0.2, random_state=7)
                          .split(X.iloc[trv], y.iloc[trv], groups.iloc[trv]))
    tr, va = trv[tr_rel], trv[va_rel]
    print(f"Malicious days - train: {int(y.iloc[tr].sum())} | "
          f"val: {int(y.iloc[va].sum())} | test: {int(y.iloc[te].sum())}")

    model = XGBClassifier(
        n_estimators=400, max_depth=6, learning_rate=0.05,
        subsample=0.8, colsample_bytree=0.8,
        scale_pos_weight=(y.iloc[tr] == 0).sum() / max(1, (y.iloc[tr] == 1).sum()),
        tree_method="hist", eval_metric="aucpr", n_jobs=-1, random_state=42,
    )
    print("\nTraining...")
    model.fit(X.iloc[tr], y.iloc[tr])

    thr = best_threshold(y.iloc[va], model.predict_proba(X.iloc[va])[:, 1])
    proba = model.predict_proba(X.iloc[te])[:, 1]
    pred = (proba >= thr).astype(int)
    y_te, users_te = y.iloc[te], groups.iloc[te]

    print(f"\nThreshold chosen on validation users: {thr:.3f}")
    print("\n=== Classification report (test users unseen in training) ===")
    print(classification_report(y_te, pred, target_names=["Normal", "Insider threat"],
                                digits=4, zero_division=0))
    pr, roc = average_precision_score(y_te, proba), roc_auc_score(y_te, proba)
    print(f"PR-AUC : {pr:.4f}   (v1 was 0.2101)")
    print(f"ROC-AUC: {roc:.4f}   (v1 was 0.9035)")

    lines = [topk_report(y_te, proba, users_te, f) for f in (0.01, 0.05)]
    print("\n=== Risk-ranking view ===")
    print("\n".join(lines))

    save_reports(model, feature_cols, y_te, pred, proba, lines, args.reports)

    os.makedirs(args.out, exist_ok=True)
    out_file = os.path.join(args.out, f"threat_model_{TAG}.pkl")
    joblib.dump({"model": model, "features": feature_cols, "threshold": thr}, out_file)
    print(f"Saved model -> {out_file}")


if __name__ == "__main__":
    main()