"""
inspect_models.py - prints what is inside every saved model in the models/ folder.
Run:  python inspect_models.py
Then paste the output into the chat. (Your own files only; nothing is changed.)
"""
import glob
import os

import joblib


def describe(obj, depth=0):
    pad = "    " * depth
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (list, tuple)) and len(v) > 6:
                print(f"{pad}[{k!r}] list of {len(v)} (first: {list(v)[:3]})")
            else:
                print(f"{pad}[{k!r}] {type(v).__name__}"
                      + (f" = {v}" if isinstance(v, (int, float, str)) else ""))
    else:
        print(f"{pad}{type(obj).__name__}")


for f in sorted(glob.glob(os.path.join("models", "*.pkl"))):
    print("=" * 70)
    print(f"{f}   ({os.path.getsize(f) / 1e6:.1f} MB)")
    try:
        describe(joblib.load(f))
    except Exception as e:
        print("  could not load:", repr(e)[:200])