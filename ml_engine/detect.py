"""
detect.py - one common alert format + detect() for CyberTwinGuard 2.0

Every detector (network model, CERT model, prompt-injection, anomaly, host rules)
returns a list of `Alert`. detect() runs them, then groups alerts that belong
together into `Incident`s and gives each a priority.

Replay mode (test on saved logs):
    python detect.py --sysmon-dir dataset/attack_data/datasets/attack_techniques/T1003.001/atomic_red_team
"""
import argparse
import glob
import itertools
import os
from collections import Counter
from dataclasses import dataclass, field, asdict
from datetime import datetime

# ------------------------------------------------------------------ alert format
@dataclass
class Alert:
    source: str                 # which detector: host_rules / ids2017 / cert / prompt_injection / anomaly
    category: str               # human-readable attack type
    severity: str               # low / medium / high
    timestamp: str              # ISO string
    entity: str                 # host, user or source IP the alert is about
    reason: str                 # one-line plain explanation
    confidence: float = 1.0     # 0-1 (model probability; rules use 1.0)
    mitre_id: str = ""
    mitre_name: str = ""
    tactic: str = ""
    mitre_confidence: str = "none"   # direct / inferred / none
    rule_id: str = ""
    evidence: dict = field(default_factory=dict)
    top_reasons: list = None    # filled later by SHAP (friend's part)


# ------------------------------------------------------------------ MITRE table
# category keyword -> (id, name, tactic, mitre_confidence)
# APPROXIMATE: confirm every ID on attack.mitre.org before putting it in a report.
MITRE_MAP = {
    "brute force":      ("T1110",     "Brute Force",                          "Credential Access", "direct"),
    "recon":            ("T1046",     "Network Service Discovery",            "Discovery",         "direct"),
    "portscan":         ("T1046",     "Network Service Discovery",            "Discovery",         "direct"),
    "dos":              ("T1498",     "Network Denial of Service",            "Impact",            "direct"),
    "web attack":       ("T1190",     "Exploit Public-Facing Application",    "Initial Access",    "direct"),
    "botnet":           ("T1071",     "Application Layer Protocol (C2)",      "Command and Control", "inferred"),
    "infiltration":     ("T1105",     "Ingress Tool Transfer",                "Command and Control", "inferred"),
    "insider":          ("T1078",     "Valid Accounts",                       "Defense Evasion",   "inferred"),
    "credential dumping": ("T1003.001", "OS Credential Dumping: LSASS Memory", "Credential Access", "direct"),
    "prompt injection": ("AML.T0051", "LLM Prompt Injection (MITRE ATLAS)",   "ATLAS",             "direct"),  # ID unverified
}


def mitre_for(category):
    c = category.lower()
    for key, val in MITRE_MAP.items():
        if key in c:
            return val
    return ("", "", "", "none")


def make_alert(source, category, severity, timestamp, entity, reason, confidence=1.0, **kw):
    mid, mname, tactic, mconf = mitre_for(category)
    base = dict(mitre_id=mid, mitre_name=mname, tactic=tactic, mitre_confidence=mconf)
    base.update({k: v for k, v in kw.items() if v is not None})   # explicit values win
    return Alert(source, category, severity, str(timestamp), str(entity), reason, confidence, **base)


# ------------------------------------------------------------------ detectors (plug-ins)
class Detector:
    name = "base"
    def run(self, data):          # data type depends on the detector
        raise NotImplementedError


class HostRulesDetector(Detector):
    """data = list of parsed Sysmon events (host_rules.parse_events)."""
    name = "host_rules"
    def run(self, events):
        from host_rules import run_rules
        out = []
        for h in run_rules(events):
            out.append(Alert(source="host_rules", category=h.category, severity=h.severity,
                             timestamp=h.timestamp, entity=h.host, reason=h.reason,
                             confidence=1.0, mitre_id=h.mitre_id, mitre_name=h.mitre_name,
                             tactic=h.tactic, mitre_confidence=h.mitre_confidence,
                             rule_id=h.rule_id, evidence=h.evidence))
        return out


class SigmaDetector(Detector):
    """Runs Sigma rules (community detection rules) on Sysmon events.
    data = same parsed Sysmon events as HostRulesDetector. Rules: sigma_rules.py.
    Sigma rules are under the Detection Rule License 1.1: keep the author credit."""
    name = "sigma"
    LEVEL_TO_SEV = {"informational": "low", "low": "low", "medium": "medium",
                    "high": "high", "critical": "high"}
    KEEP = ("Image", "CommandLine", "ParentImage", "SourceImage", "TargetImage", "GrantedAccess",
            "TargetFilename", "TargetObject", "DestinationIp", "QueryName")

    def __init__(self, paths, min_level="medium"):
        from sigma_rules import load_rules, index_rules
        self.rules, self.skipped = load_rules(paths, min_level)
        self.index = index_rules(self.rules)

    def run(self, events):
        out = []
        for e in events:
            rec = dict(e["data"])
            rec["EventID"] = str(e["eid"])
            for r in self.index.get(e["eid"], []) + self.index.get(None, []):
                if not r.match(rec):
                    continue
                ev = {k: rec[k][:200] for k in self.KEEP if rec.get(k)}
                ev["sigma_author"] = r.author[:80]
                out.append(Alert(source="sigma", category=r.title,
                                 severity=self.LEVEL_TO_SEV.get(r.level, "medium"),
                                 timestamp=e["time"], entity=e["computer"],
                                 reason=f"Sigma rule: {r.title}", confidence=1.0,
                                 mitre_id=r.mitre[0] if r.mitre else "", mitre_name="",
                                 tactic=r.tactic,
                                 mitre_confidence="direct" if r.mitre else "none",
                                 rule_id="SIGMA-" + r.id[:8], evidence=ev))
        return out


class Ids2017Detector(Detector):
    """data = DataFrame of flows. Needs models/threat_model_ids2017_final.pkl
    (dict: model, encoder, features). Add columns 'src_ip' / 'timestamp' if you have them."""
    name = "ids2017"
    def __init__(self, path="models/threat_model_ids2017_final.pkl", min_conf=0.80):
        import joblib
        d = joblib.load(path)
        self.model, self.enc, self.features = d["model"], d["encoder"], d["features"]
        self.min_conf = min_conf
    def run(self, df):
        """The public IDS2017 CSVs have NO timestamps or IP addresses. Then we make up
        a time (row order = 1 second apart) and use the attack type as the 'source';
        alerts carry evidence['time_is_synthetic']=True. With a live capture, give real ones."""
        import numpy as np
        import pandas as pd
        df = df.rename(columns=lambda c: str(c).strip()).reset_index(drop=True)
        X = (df[self.features].apply(pd.to_numeric, errors="coerce")
             .replace([np.inf, -np.inf], np.nan).astype("float32"))
        proba = self.model.predict_proba(X)
        conf = proba.max(1)
        labels = self.enc.inverse_transform(proba.argmax(1)).astype(str)
        is_attack = ~np.char.startswith(np.char.lower(labels), "benign") & (conf >= self.min_conf)
        has_time, has_ip = "timestamp" in df.columns, "src_ip" in df.columns
        base = pd.Timestamp("2017-07-03")
        out = []
        for i in np.nonzero(is_attack)[0]:
            lab, p = str(labels[i]), float(conf[i])
            ts = df["timestamp"].iat[i] if has_time else (base + pd.Timedelta(seconds=int(i))).isoformat()
            ent = df["src_ip"].iat[i] if has_ip else f"unknown-source/{lab}"
            out.append(make_alert("ids2017", lab, "high" if p > 0.95 else "medium", ts, ent,
                                  f"flow classified as {lab} ({p:.0%} sure)", p,
                                  evidence={"row": int(i), "time_is_synthetic": not has_time}))
        return out


class AnomalyDetector(Detector):
    """'Looks unusual compared with normal traffic' - a weak hint, always LOW, no attack type,
    no MITRE id. data = DataFrame of IDS2017-style flows. Uses models/anomaly_ids2017.pkl.
    The two detectors (Isolation Forest, autoencoder) are separate signals - not OR-ed.
    Pass thresholds={'IsolationForest': x, 'Autoencoder': y} to use limits calibrated on
    your own lab's normal traffic instead of the saved ones."""
    name = "anomaly"
    RULE = {"IsolationForest": "ANOM-IF", "Autoencoder": "ANOM-AE"}

    def __init__(self, path="models/anomaly_ids2017.pkl", thresholds=None):
        import joblib
        d = joblib.load(path)
        self.iso, self.qt, self.ae = d["iforest"], d["quantile"], d["autoencoder"]
        self.features = list(d["features"])
        self.thr = dict(thresholds or d["thresholds"])

    def scores(self, df, chunk=50000):
        """Returns (cleaned df, {detector name: score array}). Higher = more unusual."""
        import numpy as np
        import pandas as pd
        df = df.rename(columns=lambda c: str(c).strip()).reset_index(drop=True)
        X = (df[self.features].apply(pd.to_numeric, errors="coerce")
             .replace([np.inf, -np.inf], np.nan).fillna(0.0))    # flows with duration 0 give NaN/inf
        iso, ae = np.empty(len(X)), np.empty(len(X))
        for s in range(0, len(X), chunk):
            part = X.iloc[s:s + chunk]
            iso[s:s + len(part)] = -self.iso.score_samples(part)
            Z = self.qt.transform(part)
            ae[s:s + len(part)] = ((Z - self.ae.predict(Z)) ** 2).mean(axis=1)
        return df, {"IsolationForest": iso, "Autoencoder": ae}

    def run(self, df):
        import numpy as np
        import pandas as pd
        df, sc = self.scores(df)
        has_time, has_ip = "timestamp" in df.columns, "src_ip" in df.columns
        base = pd.Timestamp("2017-07-03")
        out = []
        for name, s in sc.items():
            for i in np.nonzero(s > self.thr[name])[0]:
                ts = df["timestamp"].iat[i] if has_time else (base + pd.Timedelta(seconds=int(i))).isoformat()
                ent = df["src_ip"].iat[i] if has_ip else "unknown-source/anomaly"
                out.append(make_alert(
                    "anomaly", "Unknown anomaly", "low", ts, ent,
                    f"{name} says this flow is unusual (no attack type known)", 0.3,
                    rule_id=self.RULE[name],
                    evidence={"row": int(i), "score": round(float(s[i]), 4),
                              "threshold": round(self.thr[name], 4), "time_is_synthetic": not has_time}))
        return out


class PromptInjectionDetector(Detector):
    """data = list of (timestamp, entity, text). `model` = path to a saved scikit-learn Pipeline
    (models/prompt_injection_v2.pkl), the Pipeline itself, or any function text->probability.
    >= flag: high alert; between suspicious and flag: low 'suspicious' alert."""
    name = "prompt_injection"
    def __init__(self, model="models/prompt_injection_v2.pkl", flag=0.5, suspicious=0.3):
        if isinstance(model, str):
            import joblib
            model = joblib.load(model)
        self.model, self.flag, self.susp = model, flag, suspicious
    def _probs(self, texts):
        if hasattr(self.model, "predict_proba"):
            return self.model.predict_proba(texts)[:, 1]
        return [float(self.model(t)) for t in texts]
    def run(self, items):
        items = list(items)
        if not items:
            return []
        out = []
        probs = self._probs([text for _, _, text in items])
        for (t, ent, text), p in zip(items, probs):
            p = float(p)
            if p >= self.susp:
                sev = "high" if p >= self.flag else "low"
                out.append(make_alert("prompt_injection", "Prompt injection", sev, t, ent,
                                      f"log text looks like an instruction to the AI ({p:.0%})", p,
                                      evidence={"text": text[:200]}))
        return out


class CertDetector(Detector):
    """Insider-threat detector. data = DataFrame of user-days (one row per user per day),
    e.g. the table cached by train_cert_v2.py (cache/cert42_userdays.pkl).
    Uses models/threat_model_cert42_v2.pkl (dict: model, features, threshold)."""
    name = "cert"
    def __init__(self, path="models/threat_model_cert42_v2.pkl", threshold=None, high_at=0.99):
        import joblib
        self.high_at = high_at   # score at/above which an alert is "high" (tune on out-of-fold scores)
        d = joblib.load(path)
        self.model, self.features = d["model"], list(d["features"])
        self.threshold = threshold if threshold is not None else d.get("threshold", 0.5)

    @staticmethod
    def _col(df, options):
        for c in options:
            if c in df.columns:
                return c
        raise ValueError(f"none of the columns {options} found; have {list(df.columns)[:15]}...")

    def run(self, df):
        missing = [f for f in self.features if f not in df.columns]
        if missing:   # the table may only hold raw counts: add the per-user baseline features
            from train_cert_v2 import add_baseline_features
            df = add_baseline_features(df)
            missing = [f for f in self.features if f not in df.columns]
            if missing:
                raise ValueError(f"missing feature columns: {missing[:8]}")
        user_c = self._col(df, ["user", "User"])
        day_c = self._col(df, ["day", "date", "Date"])
        p = self.model.predict_proba(df[self.features].astype("float32"))[:, 1]
        out = []
        for i in (p >= self.threshold).nonzero()[0]:
            row, s = df.iloc[i], float(p[i])
            out.append(make_alert(
                "cert", "Insider threat", "high" if s >= self.high_at else "medium", row[day_c], row[user_c],
                f"user acted very differently from their own normal on {str(row[day_c])[:10]} ({s:.0%} sure)",
                s))
        return out


# ------------------------------------------------------------------ incidents + priority
SEV_W = {"low": 1, "medium": 2, "high": 3}


@dataclass
class Incident:
    entity: str
    start: str
    end: str
    priority: str
    score: int
    category: str
    mitre_id: str
    mitre_confidence: str
    sources: list
    summary: str
    alerts: list
    techniques: dict = field(default_factory=dict)   # MITRE id -> number of alerts


def _ts(a):
    try:
        return datetime.fromisoformat(a.timestamp.replace("Z", "+00:00"))
    except ValueError:
        return None


def build_incidents(alerts, gap_seconds=600):
    """Group alerts for the same entity that are close in time (gap <= 10 min)."""
    incidents = []
    keyfn = lambda a: a.entity
    for entity, grp in itertools.groupby(sorted(alerts, key=lambda a: (a.entity, a.timestamp)), keyfn):
        grp = list(grp)
        cluster = [grp[0]]
        for a in grp[1:]:
            t0, t1 = _ts(cluster[-1]), _ts(a)
            # CERT alerts are one-per-day; <= 4 days apart (covers a weekend) belong together
            gap = 345600 if "cert" in (cluster[-1].source, a.source) else gap_seconds
            if t0 and t1 and (t1 - t0).total_seconds() <= gap:
                cluster.append(a)
            else:
                incidents.append(_make_incident(entity, cluster)); cluster = [a]
        incidents.append(_make_incident(entity, cluster))
    return sorted(incidents, key=lambda i: (-i.score, -max(a.confidence for a in i.alerts), -len(i.alerts)))


def _make_incident(entity, cl):
    score = max(SEV_W[a.severity] for a in cl)
    # corroboration: each extra independent signal (different source or rule) adds 1
    signals = {(a.source, a.rule_id or a.category) for a in cl}
    score += min(len(signals) - 1, 2)
    # a lone anomaly (no attack type) never gets above "low"
    if all(a.source == "anomaly" for a in cl):
        score = 1
    prio = "critical" if score >= 5 else "high" if score >= 3 else "medium" if score >= 2 else "low"
    votes = Counter(a.mitre_id for a in cl if a.mitre_id)    # technique most alerts agree on
    best = max(cl, key=lambda a: (a.mitre_confidence == "direct", SEV_W[a.severity],
                                  votes.get(a.mitre_id, 0), a.confidence))
    return Incident(entity, cl[0].timestamp, cl[-1].timestamp, prio, score, best.category,
                    best.mitre_id, best.mitre_confidence, sorted({a.source for a in cl}),
                    f"{len(cl)} alert(s), {len(signals)} independent signal(s): {best.reason}", cl,
                    dict(votes.most_common()))


# ------------------------------------------------------------------ the function teammates call
def detect(inputs, detectors):
    """
    inputs:    {detector_name: data for that detector}
    detectors: list of Detector objects
    returns:   list of Incident, most urgent first
    """
    alerts = []
    for d in detectors:
        if d.name in inputs:
            alerts.extend(d.run(inputs[d.name]))
    return build_incidents(alerts)


# ------------------------------------------------------------------ replay (test) mode
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sysmon-dir")
    ap.add_argument("--pattern", default="*sysmon*.log")
    ap.add_argument("--cert-cache", help="e.g. cache/cert42_userdays.pkl (replay the CERT detector)")
    ap.add_argument("--sigma", nargs="+", help="Sigma rule folders, e.g. dataset/sigma/rules/windows/process_access")
    ap.add_argument("--min-level", default="medium", help="lowest Sigma level to load (informational/low/medium/high/critical)")
    args = ap.parse_args()
    if args.cert_cache:
        import pandas as pd
        df = pd.read_pickle(args.cert_cache)
        incidents = detect({"cert": df}, [CertDetector()])
        n = sum(len(i.alerts) for i in incidents)
        print(f"CERT replay: {len(df):,} user-days -> {n} alerts -> {len(incidents)} incidents")
        print("Incidents by priority:", dict(Counter(i.priority for i in incidents)))
        print("Alerts by severity:", dict(Counter(a.severity for i in incidents for a in i.alerts)))
        import numpy as np
        sc = np.array([a.confidence for i in incidents for a in i.alerts])
        if len(sc):
            q = np.percentile(sc, [0, 10, 25, 50, 75, 90, 100])
            print("Alert score spread (min,10%,25%,50%,75%,90%,max):", " ".join(f"{x:.3f}" for x in q))
        print("NOTE: the model was trained on most of this data, so this replay is optimistic.")
        for inc in incidents[:10]:
            print(f"  [{inc.priority.upper():8s}] {inc.start[:10]} to {inc.end[:10]}  user={inc.entity}  "
                  f"{inc.category} ({inc.mitre_id}, {inc.mitre_confidence})  alerts={len(inc.alerts)}")
    if not args.sysmon_dir:
        return
    from host_rules import parse_events
    detectors = [HostRulesDetector()]
    if args.sigma:
        sg = SigmaDetector(args.sigma, args.min_level)
        detectors.append(sg)
        print(f"Sigma: loaded {len(sg.rules)} rules; skipped {sum(sg.skipped.values())}: "
              f"{dict(sg.skipped.most_common(4))}")
    for f in sorted(glob.glob(os.path.join(args.sysmon_dir, args.pattern))):
        ev = list(parse_events(f))
        incidents = detect({"host_rules": ev, "sigma": ev}, detectors)
        if args.sigma:
            c = Counter((a.source, a.rule_id, a.category) for i in incidents for a in i.alerts)
            print(f"\n{os.path.basename(f)}: which rules fired (source, count, rule):")
            for (src, rid, title), n in sorted(c.items(), key=lambda x: -x[1])[:12]:
                print(f"    {src:10s} {n:4d}  {title[:80]}")
        print("=" * 90)
        print(f"{os.path.basename(f)}: {sum(len(i.alerts) for i in incidents)} alerts -> {len(incidents)} incidents")
        for inc in incidents[:8]:
            print(f"  [{inc.priority.upper():8s}] {inc.start[:19]}  {inc.entity}  {inc.category} "
                  f"({inc.mitre_id}, {inc.mitre_confidence})  alerts={len(inc.alerts)}")
            print(f"             {inc.summary}")
            if inc.techniques:
                print("             techniques: " + ", ".join(f"{k} x{v}" for k, v in list(inc.techniques.items())[:8]))


if __name__ == "__main__":
    main()