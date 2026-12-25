"""
Profile Sysmon logs from Splunk attack_data: what's in them?

Usage (from the CYBERTWINGUARD folder):
    python profile_sysmon.py --dir dataset/attack_data/datasets/attack_techniques/T1003.001/atomic_red_team
"""
import argparse
import glob
import os
import re
import xml.etree.ElementTree as ET
from collections import Counter

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
KEYWORDS = ("lsass", "procdump", "comsvcs", "minidump", "mimikatz", "sekurlsa",
            "createdump", "dump")


def parse_events(path):
    text = open(path, encoding="utf-8", errors="ignore").read()
    for raw in re.findall(r"<Event .*?</Event>", text, flags=re.S):
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            continue
        system = root.find(f"{NS}System")
        if system is None:
            continue
        yield {
            "eid": int(system.findtext(f"{NS}EventID") or 0),
            "computer": system.findtext(f"{NS}Computer"),
            "time": system.find(f"{NS}TimeCreated").get("SystemTime"),
            "data": {d.get("Name"): (d.text or "") for d in root.iter(f"{NS}Data")},
        }


def short(s, n=160):
    s = s.replace("\n", " ")
    return s if len(s) <= n else s[:n] + "..."


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--pattern", default="*sysmon*.log")
    args = ap.parse_args()

    files = sorted(glob.glob(os.path.join(args.dir, args.pattern)))
    if not files:
        raise SystemExit("No matching Sysmon log files found.")

    for f in files:
        events = list(parse_events(f))
        print("=" * 100)
        print(f"{os.path.basename(f)}: {len(events):,} events")
        print("EventID counts:", dict(Counter(e["eid"] for e in events).most_common(8)))

        access = Counter()
        for e in events:
            d = e["data"]
            if e["eid"] == 10 and d.get("TargetImage", "").lower().endswith("lsass.exe"):
                access[(d.get("SourceImage", ""), d.get("GrantedAccess", ""))] += 1
        print(f"\nProcess access to lsass.exe (EventID 10): {sum(access.values())} events")
        for (src, mask), n in access.most_common(15):
            print(f"  {n:5d}  {mask:10s}  {src}")

        print("\nProcess creations (EventID 1) mentioning dump-related words:")
        shown = 0
        for e in events:
            d = e["data"]
            if e["eid"] == 1:
                text = (d.get("Image", "") + " " + d.get("CommandLine", "")).lower()
                if any(k in text for k in KEYWORDS):
                    print(f"  {e['time'][:19]}  {short(d.get('Image', ''), 60)}  |  "
                          f"{short(d.get('CommandLine', ''), 180)}")
                    shown += 1
                    if shown >= 10:
                        break
        if shown == 0:
            print("  (none)")

        dumps = Counter(e["data"].get("TargetFilename", "") for e in events
                        if e["eid"] == 11 and e["data"].get("TargetFilename", "").lower().endswith(".dmp"))
        print("\nDump files created (EventID 11, *.dmp):", dict(dumps.most_common(5)) or "(none)")


if __name__ == "__main__":
    main()