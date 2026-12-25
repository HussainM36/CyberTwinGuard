"""
Rule-based host detectors (Sysmon) for credential dumping, MITRE T1003.001.

Usage:
    python host_rules.py --dir dataset/attack_data/datasets/attack_techniques/T1003.001/atomic_red_team
"""
import argparse
import glob
import os
import re
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
PROCESS_VM_READ = 0x0010   # the permission bit that means "may read this process's memory"


@dataclass
class HostAlert:
    rule_id: str
    category: str
    mitre_id: str
    mitre_name: str
    tactic: str
    severity: str
    host: str
    timestamp: str
    reason: str
    evidence: dict = field(default_factory=dict)
    source: str = "host_rules"
    mitre_confidence: str = "direct"


# ---------------------------------------------------------------- parsing
def parse_events_from_text(text):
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
            "computer": system.findtext(f"{NS}Computer") or "",
            "time": system.find(f"{NS}TimeCreated").get("SystemTime"),
            "data": {d.get("Name"): (d.text or "") for d in root.iter(f"{NS}Data")},
        }


def parse_events(path):
    with open(path, encoding="utf-8", errors="ignore") as f:
        yield from parse_events_from_text(f.read())


def norm(path):
    return path.lower().replace("/", "\\")


# ---------------------------------------------------------------- allowlist
# Normal Windows programs that legitimately read lsass memory. TUNE THIS per network.
ALLOWED_EXACT = {
    r"c:\windows\system32\svchost.exe",
    r"c:\windows\system32\csrss.exe",
    r"c:\windows\system32\wininit.exe",
    r"c:\windows\system32\services.exe",
    r"c:\windows\system32\lsass.exe",
    r"c:\windows\system32\werfault.exe",
    r"c:\windows\system32\wbem\wmiprvse.exe",
}
ALLOWED_PREFIX = (
    r"c:\programdata\microsoft\windows defender\platform" + "\\",
    r"c:\program files\windows defender" + "\\",
)


def is_allowed_reader(src):
    s = norm(src)
    return s in ALLOWED_EXACT or s.startswith(ALLOWED_PREFIX)


# ---------------------------------------------------------------- rules
def _alert(rule_id, severity, e, reason, evidence):
    return HostAlert(rule_id=rule_id, category="Credential Dumping", mitre_id="T1003.001",
                     mitre_name="OS Credential Dumping: LSASS Memory",
                     tactic="Credential Access", severity=severity, host=e["computer"],
                     timestamp=e["time"], reason=reason, evidence=evidence)


def rule_lsass_memory_read(e):
    if e["eid"] != 10:
        return None
    d = e["data"]
    if not norm(d.get("TargetImage", "")).endswith("\\lsass.exe"):
        return None
    try:
        mask = int(d.get("GrantedAccess", "0"), 16)
    except ValueError:
        return None
    if not mask & PROCESS_VM_READ:
        return None
    src = d.get("SourceImage", "")
    if is_allowed_reader(src):
        return None
    return _alert("HOST-T1003.001-ACCESS", "high", e,
                  f"{os.path.basename(src)} opened lsass.exe with permission to read its "
                  f"memory ({d.get('GrantedAccess')})",
                  {"source_image": src, "granted_access": d.get("GrantedAccess")})


def rule_dump_command(e):
    if e["eid"] != 1:
        return None
    d = e["data"]
    cmd, img = d.get("CommandLine", "").lower(), norm(d.get("Image", ""))
    hit = (("comsvcs" in cmd and "minidump" in cmd)
           or ("procdump" in cmd and "lsass" in cmd)
           or "sekurlsa" in cmd
           or (img.endswith("createdump.exe") and ("lsass" in cmd or ".dmp" in cmd))
           or ("lsass" in cmd and ".dmp" in cmd))
    if not hit:
        return None
    return _alert("HOST-T1003.001-CMDLINE", "high", e,
                  "command line looks like an LSASS memory dump",
                  {"image": d.get("Image"), "command_line": d.get("CommandLine", "")[:300]})


def rule_dump_file(e):
    if e["eid"] != 11:
        return None
    d = e["data"]
    f = norm(d.get("TargetFilename", ""))
    if f.endswith(".dmp") and "\\temp\\" in f:
        return _alert("HOST-T1003.001-DUMPFILE", "medium", e,
                      "a memory-dump file was written to a Temp folder",
                      {"file": d.get("TargetFilename"), "created_by": d.get("Image")})
    return None


RULES = [rule_lsass_memory_read, rule_dump_command, rule_dump_file]


def run_rules(events):
    for e in events:
        for rule in RULES:
            a = rule(e)
            if a:
                yield a


# ---------------------------------------------------------------- test on the dataset
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--pattern", default="*sysmon*.log")
    args = ap.parse_args()

    for f in sorted(glob.glob(os.path.join(args.dir, args.pattern))):
        events = list(parse_events(f))
        alerts = list(run_rules(events))
        print("=" * 100)
        print(f"{os.path.basename(f)}: {len(events):,} events -> {len(alerts)} alerts")
        print("Alerts per rule:", dict(Counter(a.rule_id for a in alerts)))

        print("\nFlagged by Rule 1 (who + permission):")
        c = Counter((a.evidence["source_image"], a.evidence["granted_access"])
                    for a in alerts if a.rule_id == "HOST-T1003.001-ACCESS")
        for (src, mask), n in c.most_common(12):
            print(f"  {n:4d}  {mask:10s}  {src}")

        print("\nlsass.exe memory-readers we deliberately did NOT flag (allowlisted):")
        quiet = Counter()
        for e in events:
            d = e["data"]
            if e["eid"] == 10 and norm(d.get("TargetImage", "")).endswith("\\lsass.exe"):
                try:
                    mask = int(d.get("GrantedAccess", "0"), 16)
                except ValueError:
                    continue
                if mask & PROCESS_VM_READ and is_allowed_reader(d.get("SourceImage", "")):
                    quiet[(d.get("SourceImage"), d.get("GrantedAccess"))] += 1
        for (src, mask), n in quiet.most_common(8):
            print(f"  {n:4d}  {mask:10s}  {src}")
        if not quiet:
            print("  (none)")

        for rid in ("HOST-T1003.001-CMDLINE", "HOST-T1003.001-DUMPFILE"):
            ex = [a for a in alerts if a.rule_id == rid][:4]
            if ex:
                print(f"\nExamples from {rid}:")
                for a in ex:
                    print(f"  {a.timestamp[:19]}  {a.reason}  {a.evidence}")


if __name__ == "__main__":
    main()