"""Tests the CIC-IDS2017 model on CSE-CIC-IDS2018 traffic (a different network).
Put this in ml_engine and run:  python test_2018.py
"""
from collections import Counter
import pandas as pd
import detect as D

CSV = "test_network/wednesday_2018.csv"

# model column name -> 2018 column name, in the same order
model = D.Ids2017Detector()
NAMES_2018 = """Flow Duration|Tot Fwd Pkts|Tot Bwd Pkts|TotLen Fwd Pkts|TotLen Bwd Pkts|Fwd Pkt Len Max|Fwd Pkt Len Min|Fwd Pkt Len Mean|Fwd Pkt Len Std|Bwd Pkt Len Max|Bwd Pkt Len Min|Bwd Pkt Len Mean|Bwd Pkt Len Std|Flow Byts/s|Flow Pkts/s|Flow IAT Mean|Flow IAT Std|Flow IAT Max|Flow IAT Min|Fwd IAT Tot|Fwd IAT Mean|Fwd IAT Std|Fwd IAT Max|Fwd IAT Min|Bwd IAT Tot|Bwd IAT Mean|Bwd IAT Std|Bwd IAT Max|Bwd IAT Min|Fwd PSH Flags|Bwd PSH Flags|Fwd URG Flags|Bwd URG Flags|Fwd Header Len|Bwd Header Len|Fwd Pkts/s|Bwd Pkts/s|Pkt Len Min|Pkt Len Max|Pkt Len Mean|Pkt Len Std|Pkt Len Var|FIN Flag Cnt|SYN Flag Cnt|RST Flag Cnt|PSH Flag Cnt|ACK Flag Cnt|URG Flag Cnt|CWE Flag Count|ECE Flag Cnt|Down/Up Ratio|Pkt Size Avg|Fwd Seg Size Avg|Bwd Seg Size Avg|Fwd Header Len|Fwd Byts/b Avg|Fwd Pkts/b Avg|Fwd Blk Rate Avg|Bwd Byts/b Avg|Bwd Pkts/b Avg|Bwd Blk Rate Avg|Subflow Fwd Pkts|Subflow Fwd Byts|Subflow Bwd Pkts|Subflow Bwd Byts|Init Fwd Win Byts|Init Bwd Win Byts|Fwd Act Data Pkts|Fwd Seg Size Min|Active Mean|Active Std|Active Max|Active Min|Idle Mean|Idle Std|Idle Max|Idle Min""".split("|")
assert len(NAMES_2018) == len(model.features), "column list does not match the model"

total, flagged = Counter(), Counter()
for chunk in pd.read_csv(CSV, chunksize=100_000, low_memory=False):
    chunk.columns = chunk.columns.str.strip()
    chunk = chunk[chunk["Label"] != "Label"].reset_index(drop=True)  # repeated headers
    missing = sorted(set(NAMES_2018) - set(chunk.columns))
    if missing:
        raise SystemExit(f"Columns not found in the CSV: {missing}")
    df = pd.DataFrame({m: chunk[n] for m, n in zip(model.features, NAMES_2018)})
    total.update(chunk["Label"])
    flagged.update(chunk["Label"].iat[a.evidence["row"]] for a in model.run(df))
    print(f"checked {sum(total.values()):,} flows...")

print("\nRESULT (alert = attack with at least 80% confidence)")
for label, n in total.items():
    kind = "false alarms" if label.lower() == "benign" else "attacks caught"
    print(f"{label:20s} {flagged[label]:>9,} of {n:>9,}  = {flagged[label] / n:6.2%} {kind}")