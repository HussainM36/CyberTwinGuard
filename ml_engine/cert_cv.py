"""
CERT r4.2 evaluation: repeated grouped cross-validation, baselines,
scenario breakdown, optional peer-group (LDAP) features.

Needs cache/cert42_userdays.pkl (created by train_cert_v2.py).

Usage:
    python cert_cv.py --quick                      (1 repeat, no Random Forest: fast test)
    python cert_cv.py                              (full: 3 repeats x 5 folds)
    python cert_cv.py --ldap dataset/r4.2/r4.2/LDAP
"""
import argparse
import glob
import os
import re
from collections import Counter

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from train_cert_v2 import BASE_COLS, add_baseline_features


def user_scenarios(answers_dir):
    """File names look like r4.2-1-AAM0658.csv -> user AAM0658 belongs to scenario 1."""
    mapping = {}
    for f in glob.glob(os.path.join(answers_dir, "**", "*"), recursive=True):
        if os.path.isfile(f):
            hit = re.search(r"r4\.2-(\d)-([A-Za-z]{3}\d{4})", os.path.basename(f))
            if hit:
                mapping[hit.group(2)] = int(hit.group(1))
    print(f"Scenario mapping found for {len(mapping)} insider users")
    return mapping


def add_peer_features(feats, ldap_dir):
    files = sorted(glob.glob(os.path.join(ldap_dir, "*.csv")))
    if not files:
        print(f"No LDAP csv files in {ldap_dir}; skipping peer features")
        return feats, False
    ldap = pd.concat([pd.read_csv(f, encoding="latin-1") for f in files])
    ldap.columns = [c.strip().lower() for c in ldap.columns]
    if "user_id" not in ldap.columns:
        print(f"LDAP columns are {list(ldap.columns)}; no 'user_id', skipping peer features")
        return feats, False
    peer_col = next((c for c in ["role", "functional_unit", "department", "team",
                                 "business_unit"] if c in ldap.columns), None)
    if peer_col is None:
        print(f"No role/department column in LDAP ({list(ldap.columns)}); skipping")
        return feats, False
    groups = ldap.drop_duplicates("user_id", keep="last").set_index("user_id")[peer_col]
    feats = feats.copy()
    feats["peer"] = feats["user"].map(groups).fillna("unknown")
    for c in BASE_COLS:
        g = feats.groupby(["peer", "day"])[c]
        feats[f"{c}_peer_z"] = ((feats[c] - g.transform("mean"))
                                / (g.transform("std").fillna(0) + 1)).fillna(0)
    print(f"Peer features added using LDAP column '{peer_col}' "
          f"({feats['peer'].nunique()} groups)")
    return feats.drop(columns=["peer"]), True


def make_model(key, spw):
    if key == "XGBoost":
        return XGBClassifier(n_estimators=400, max_depth=6, learning_rate=0.05,
                             subsample=0.8, colsample_bytree=0.8, scale_pos_weight=spw,
                             tree_method="hist", n_jobs=-1, random_state=42)
    if key == "Random Forest":
        return RandomForestClassifier(n_estimators=150, max_depth=16, min_samples_leaf=3,
                                      class_weight="balanced_subsample", n_jobs=-1,
                                      random_state=42)
    return make_pipeline(StandardScaler(),
                         LogisticRegression(max_iter=300, class_weight="balanced"))


def evaluate(y, proba, users):
    k = max(1, int(len(y) * 0.01))
    top = np.argsort(-proba)[:k]
    pos_users = set(users[y == 1])
    caught = pos_users & set(users[top])
    return {
        "roc_auc": roc_auc_score(y, proba),
        "pr_auc": average_precision_score(y, proba),
        "precision_top1pct": float(y[top].mean()),
        "days_found_top1pct": float(y[top].sum() / max(1, y.sum())),
        "users_caught_top1pct": len(caught) / max(1, len(pos_users)),
    }, pos_users, caught


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default="cache/cert42_userdays.pkl")
    ap.add_argument("--answers", default="dataset/answers")
    ap.add_argument("--ldap", default=None)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--reports", default="reports")
    args = ap.parse_args()
    if args.quick:
        args.repeats = 1

    if not os.path.exists(args.cache):
        raise SystemExit("Cache not found. Run train_cert_v2.py once first.")
    feats = add_baseline_features(pd.read_pickle(args.cache))
    scen = user_scenarios(args.answers)

    own_cols = [c for c in feats.columns if c not in ("user", "day", "label")]
    peer_used = False
    if args.ldap:
        feats, peer_used = add_peer_features(feats, args.ldap)
    all_cols = [c for c in feats.columns if c not in ("user", "day", "label")]

    configs = [(m, m, own_cols) for m in
               (["XGBoost", "Logistic Regression"] if args.quick
                else ["XGBoost", "Random Forest", "Logistic Regression"])]
    if peer_used:
        configs.append(("XGBoost + peer features", "XGBoost", all_cols))

    X = feats[all_cols].astype("float32")
    y, users = feats["label"].values, feats["user"].values
    rows, tally = [], {name: {"total": Counter(), "caught": Counter()} for name, _, _ in configs}

    for rep in range(args.repeats):
        cv = StratifiedGroupKFold(n_splits=args.folds, shuffle=True, random_state=rep)
        for fold, (tr, te) in enumerate(cv.split(X, y, users)):
            spw = (y[tr] == 0).sum() / max(1, (y[tr] == 1).sum())
            for name, key, cols in configs:
                model = make_model(key, spw)
                model.fit(X.iloc[tr][cols], y[tr])
                proba = model.predict_proba(X.iloc[te][cols])[:, 1]
                res, pos_users, caught = evaluate(y[te], proba, users[te])
                rows.append({"model": name, "repeat": rep, "fold": fold, **res})
                for u in pos_users:
                    s = scen.get(u, 0)
                    tally[name]["total"][s] += 1
                    tally[name]["caught"][s] += int(u in caught)
                print(f"  repeat {rep+1}/{args.repeats} fold {fold+1}/{args.folds} "
                      f"{name:26s} PR-AUC={res['pr_auc']:.3f} "
                      f"users caught@1%={res['users_caught_top1pct']:.2f}")

    df = pd.DataFrame(rows)
    os.makedirs(args.reports, exist_ok=True)
    df.to_csv(os.path.join(args.reports, "cert_cv_folds.csv"), index=False)

    metrics = ["roc_auc", "pr_auc", "precision_top1pct", "days_found_top1pct",
               "users_caught_top1pct"]
    summary = []
    for name, _, _ in configs:
        d = df[df["model"] == name]
        summary.append({"model": name, **{m: f"{d[m].mean():.3f} ± {d[m].std():.3f}"
                                          for m in metrics}})
    summary = pd.DataFrame(summary)
    summary.to_csv(os.path.join(args.reports, "cert_cv_summary.csv"), index=False)

    scen_rows = []
    for name, _, _ in configs:
        for s in sorted(tally[name]["total"]):
            t, c = tally[name]["total"][s], tally[name]["caught"][s]
            scen_rows.append({"model": name,
                              "scenario": s if s else "unknown",
                              "insider_cases": t, "caught_in_top1pct": c,
                              "share": f"{100*c/t:.0f}%"})
    scen_df = pd.DataFrame(scen_rows)
    scen_df.to_csv(os.path.join(args.reports, "cert_cv_by_scenario.csv"), index=False)

    pd.set_option("display.width", 220, "display.max_columns", 20)
    print(f"\n===== {args.repeats} repeat(s) x {args.folds} folds, test users never seen in training =====")
    print(summary.to_string(index=False))
    print("\n===== Which insider scenario do we catch? (top 1% riskiest user-days) =====")
    print(scen_df.to_string(index=False))
    print(f"\nSaved in '{args.reports}/': cert_cv_summary.csv, cert_cv_by_scenario.csv, cert_cv_folds.csv")


if __name__ == "__main__":
    main()