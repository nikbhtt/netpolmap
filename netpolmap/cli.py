"""netpolmap command line."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

from . import report
from .analyze import analyse, who_can_reach
from .model import load_paths


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="netpolmap", description="Kubernetes NetworkPolicy reachability and gap analysis from manifests.")
    ap.add_argument("paths", nargs="+", help="YAML/JSON manifests or folders (kubectl get -o yaml output works too)")
    ap.add_argument("--who-can-reach", metavar="NS/NAME", help="list every source allowed to reach this workload")
    ap.add_argument("--md"); ap.add_argument("--json"); ap.add_argument("--mermaid")
    ap.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="never")
    a = ap.parse_args(argv)
    try:
        c = load_paths(a.paths)
    except (OSError, yaml.YAMLError) as e:
        print(f"netpolmap: {e}", file=sys.stderr)
        return 2
    if not c.workloads:
        print("netpolmap: no workloads found in the manifests", file=sys.stderr)
        return 2
    r = analyse(c)
    print(report.text(r))
    if a.who_can_reach:
        print(report.who(r, a.who_can_reach, who_can_reach(r, a.who_can_reach)))
    for path, fn in ((a.md, report.markdown), (a.json, report.to_json), (a.mermaid, report.mermaid)):
        if path:
            Path(path).write_text(fn(r), encoding="utf-8")
    if a.fail_on != "never" and any(report.SEV[f["severity"]] >= report.SEV[a.fail_on] for f in r.findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
