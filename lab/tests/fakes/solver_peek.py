import argparse
import json
import os

ap = argparse.ArgumentParser()
ap.add_argument("--input")
ap.add_argument("--out")
a = ap.parse_args()
with open(a.out, "w") as f:
    json.dump({"d": None, "env": sorted(os.environ), "cwd": os.getcwd()}, f)
