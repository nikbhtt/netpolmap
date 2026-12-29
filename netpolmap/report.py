"""Text, Markdown, JSON and Mermaid output."""
from __future__ import annotations

import json
from collections import defaultdict

from .analyze import ALL, INTERNET, Result, _fmt_ports

SEV = {"high": 3, "medium": 2, "low": 1, "info": 0}


def ns_table(r: Result):
    rows = defaultdict(lambda: {"workloads": 0, "isolated_in": 0, "isolated_out": 0, "inbound_cross_ns": 0, "from_internet": 0})
    for w in r.cluster.workloads:
        x = rows[w.namespace]
        x["workloads"] += 1
        x["isolated_in"] += w.key in r.isolated_in
        x["isolated_out"] += w.key in r.isolated_out
    for (s, d), _ in r.edges.items():
        if d == INTERNET:
            continue
        dns = d.split("/")[0]
        if s == INTERNET:
            rows[dns]["from_internet"] += 1
        elif s.split("/")[0] != dns:
            rows[dns]["inbound_cross_ns"] += 1
    return dict(sorted(rows.items()))


def text(r: Result) -> str:
    c = r.cluster
    out = [f"netpolmap: {len(c.namespaces)} namespaces, {len(c.workloads)} workloads, {len(c.policies)} policies, "
           f"{sum(1 for (s, d) in r.edges if s != INTERNET and d != INTERNET)} allowed workload-to-workload paths", "",
           f"  {'namespace':<16} {'workloads':>9} {'ingress-isolated':>17} {'egress-isolated':>16} {'cross-ns paths in':>18} {'internet in':>12}"]
    for ns, x in ns_table(r).items():
        out.append(f"  {ns:<16} {x['workloads']:>9} {x['isolated_in']:>17} {x['isolated_out']:>16} {x['inbound_cross_ns']:>18} "
                   f"{x['from_internet']:>12}")
    if r.findings:
        out += ["", "Findings:"]
        for f in sorted(r.findings, key=lambda f: -SEV[f["severity"]]):
            out.append(f"  [{f['severity']:<6}] {f['code']} {f['message']}")
    return "\n".join(out) + "\n"


def mermaid(r: Result, cross_ns_only: bool = True) -> str:
    ids = {}
    nid = lambda k: ids.setdefault(k, f"n{len(ids)}")
    lines = ["flowchart LR"]
    by_ns = defaultdict(list)
    for w in r.cluster.workloads:
        by_ns[w.namespace].append(w)
    for ns, ws in sorted(by_ns.items()):
        lines.append(f"  subgraph {ns}")
        for w in ws:
            lines.append(f'    {nid(w.key)}["{w.name}"]')
        lines.append("  end")
    lines.append(f'  {nid(INTERNET)}(("internet"))')
    for (s, d), p in sorted(r.edges.items()):
        if cross_ns_only and s != INTERNET and d != INTERNET and s.split("/")[0] == d.split("/")[0]:
            continue
        label = "all" if p == ALL else ", ".join(sorted(p))
        lines.append(f"  {nid(s)} -->|{label}| {nid(d)}")
    return "\n".join(lines) + "\n"


def as_dict(r: Result) -> dict:
    return {"namespaces": ns_table(r),
            "edges": [{"from": s, "to": d, "ports": "all" if p == ALL else sorted(p)} for (s, d), p in sorted(r.edges.items())],
            "unisolated_ingress": sorted(w.key for w in r.cluster.workloads if w.key not in r.isolated_in),
            "findings": r.findings}


def to_json(r):
    return json.dumps(as_dict(r), indent=2)


def markdown(r: Result) -> str:
    out = ["# NetworkPolicy reachability", "", "| Namespace | Workloads | Ingress-isolated | Egress-isolated | Cross-ns paths in | From internet |",
           "|---|---:|---:|---:|---:|---:|"]
    for ns, x in ns_table(r).items():
        out.append(f"| {ns} | {x['workloads']} | {x['isolated_in']} | {x['isolated_out']} | {x['inbound_cross_ns']} | {x['from_internet']} |")
    out += ["", "## Findings", ""] + [f"- **{f['code']}** ({f['severity']}): {f['message']}"
                                      for f in sorted(r.findings, key=lambda f: -SEV[f["severity"]])]
    out += ["", "## Cross-namespace and internet paths", "", "```mermaid", mermaid(r).rstrip(), "```"]
    return "\n".join(out) + "\n"


def who(r: Result, target: str, rows) -> str:
    if not rows:
        return f"nothing can reach {target}\n"
    return f"can reach {target}:\n" + "\n".join(f"  {s:<32} {_fmt_ports(p)}" for s, p in rows) + "\n"
