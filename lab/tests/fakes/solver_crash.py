import sys

print("about to crash", file=sys.stderr)
raise SystemExit(3)
