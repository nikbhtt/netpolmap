"""Reachability between workloads and the internet, and policy gap findings."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .model import Cluster, Peer, Policy, Rule, Workload, is_public, matches

INTERNET = "internet"
ALL = "*"
SENSITIVE = {5432: "PostgreSQL", 3306: "MySQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch",
             11211: "Memcached", 2379: "etcd", 5672: "RabbitMQ", 9092: "Kafka", 1433: "SQL Server"}


def selects(p: Policy, w: Workload) -> bool:
    return p.namespace == w.namespace and matches(p.pod_selector, w.labels)


def _peer_allows(peer: Peer, pol_ns: str, other, c: Cluster) -> bool:
    if other == INTERNET:
        return peer.kind == "ipblock" and is_public(peer.cidr)
    if peer.kind != "pods":
        return False  # ipBlocks are meant for traffic outside the cluster
    if peer.ns_selector is None:
        if other.namespace != pol_ns:
            return False
    elif not matches(peer.ns_selector, c.namespaces.get(other.namespace, {})):
        return False
    return matches(peer.pod_selector, other.labels)


def _rule_ports(rule: Rule, target: Workload | str):
    if rule.ports is None:
        return ALL
    out = set()
    for port, proto, end in rule.ports:
        if port is None:
            return ALL
        if isinstance(port, str) and not port.isdigit() and isinstance(target, Workload):
            num = [n for n, name, _ in target.ports if name == port]
            out |= {f"{n}/{proto}" for n in num} or {f"{port}/{proto}"}
        elif end:
            out.add(f"{port}-{end}/{proto}")
        else:
            out.add(f"{int(port)}/{proto}")
    return out


def _union(a, b):
    if a == ALL or b == ALL:
        return ALL
    return (a or set()) | (b or set())


def _intersect(a, b):
    if a is None or b is None:
        return None
    if a == ALL:
        return b
    if b == ALL:
        return a
    out = a & b
    return out or None


def allowed(c: Cluster, w: Workload, other, direction: str):
    """Ports on which traffic between w and other is allowed by w's own policies.

    direction 'ingress': other -> w; 'egress': w -> other. Returns ALL, a set of ports, or None (blocked)."""
    pols = [p for p in c.policies if selects(p, w) and getattr(p, direction) is not None]
    if not pols:
        return ALL  # not isolated in this direction
    res = None
    port_target = w if direction == "ingress" else other
    for p in pols:
        for rule in getattr(p, direction):
            if not rule.peers or any(_peer_allows(peer, p.namespace, other, c) for peer in rule.peers):
                res = _union(res, _rule_ports(rule, port_target))
    return res


def _declared(dst: Workload, ports):
    """Keep only ports the destination actually listens on, when it declares any."""
    if ports in (None, ALL) or not dst.ports:
        return ports
    keep = set()
    for spec in ports:
        num, proto = spec.split("/")
        for n, _, pr in dst.ports:
            if pr != proto:
                continue
            if "-" in num:
                lo, hi = map(int, num.split("-"))
                if lo <= n <= hi:
                    keep.add(f"{n}/{pr}")
            elif num.isdigit() and int(num) == n:
                keep.add(spec)
    return keep or None


def edge(c: Cluster, src, dst):
    out_ok = allowed(c, src, dst, "egress") if src != INTERNET else ALL
    in_ok = allowed(c, dst, src, "ingress") if dst != INTERNET else ALL
    res = _intersect(out_ok, in_ok)
    return _declared(dst, res) if dst != INTERNET else res


@dataclass
class Result:
    cluster: Cluster
    edges: dict = field(default_factory=dict)  # (src_key, dst_key) -> ports
    isolated_in: set = field(default_factory=set)
    isolated_out: set = field(default_factory=set)
    findings: list = field(default_factory=list)


def analyse(c: Cluster) -> Result:
    r = Result(c)
    for w in c.workloads:
        if any(selects(p, w) and p.ingress is not None for p in c.policies):
            r.isolated_in.add(w.key)
        if any(selects(p, w) and p.egress is not None for p in c.policies):
            r.isolated_out.add(w.key)
    nodes = c.workloads + [INTERNET]
    key = lambda x: x if x == INTERNET else x.key
    for s in nodes:
        for d in nodes:
            if s is d or (s == INTERNET and d == INTERNET):
                continue
            ports = edge(c, s, d)
            if ports is not None:
                r.edges[(key(s), key(d))] = ports
    r.findings = findings(r)
    return r


def _fmt_ports(p):
    return "all ports" if p == ALL else ", ".join(sorted(p))


def _sensitive(w: Workload, ports):
    hits = []
    for n, name, proto in w.ports:
        if n in SENSITIVE and (ports == ALL or f"{n}/{proto}" in ports):
            hits.append(f"{SENSITIVE[n]} {n}")
    return hits


def findings(r: Result) -> list[dict]:
    c = r.cluster
    f = []
    add = lambda code, sev, msg: f.append({"code": code, "severity": sev, "message": msg})
    by_ns = defaultdict(list)
    for w in c.workloads:
        by_ns[w.namespace].append(w)
    for ns, ws in sorted(by_ns.items()):
        pols = [p for p in c.policies if p.namespace == ns]
        deny_in = any(p.pod_selector in ({}, None) and p.ingress == [] for p in pols)
        deny_out = any(p.pod_selector in ({}, None) and p.egress == [] for p in pols)
        if not deny_in:
            add("NP01", "high" if not pols else "medium", f"namespace {ns}: no default-deny ingress policy"
                + (" and no policies at all" if not pols else "") + f" ({len(ws)} workload{'s' if len(ws) != 1 else ''})")
        if not deny_out:
            add("NP02", "low", f"namespace {ns}: no default-deny egress policy")
    for p in c.policies:
        if not any(selects(p, w) for w in c.workloads):
            add("NP03", "medium", f"policy {p.key} selects no workload in the manifests (check its podSelector labels)")
        for direction, word in (("ingress", "from"), ("egress", "to")):
            for rule in getattr(p, direction) or []:
                for peer in rule.peers:
                    if peer.kind == "pods" and peer.ns_selector == {} and not (peer.pod_selector or {}):
                        add("NP07", "medium", f"policy {p.key} allows {direction} {word} every pod in every namespace")
                if direction == "egress" and (not rule.peers or any(pe.kind == "ipblock" and is_public(pe.cidr) for pe in rule.peers)) \
                        and rule.ports is None:
                    add("NP06", "medium", f"policy {p.key} allows egress to the internet on all ports")
    unprotected = [w.key for w in c.workloads if w.key not in r.isolated_in]
    if unprotected:
        add("NP08", "high", f"{len(unprotected)} workloads accept traffic from anywhere (no policy selects them for ingress): "
            + ", ".join(unprotected[:8]) + (" ..." if len(unprotected) > 8 else ""))
    for w in c.workloads:
        if w.key not in r.isolated_in:
            continue
        p = r.edges.get((INTERNET, w.key))
        if p is not None:
            add("NP05", "high" if _sensitive(w, p) else "low",
                f"{w.key} accepts ingress from public IP ranges on {_fmt_ports(p)}")
    for w in c.workloads:
        if not w.ports:
            continue
        srcs = [(s, p) for (s, d), p in r.edges.items() if d == w.key]
        foreign = [s for s, p in srcs if s == INTERNET or s.split("/")[0] != w.namespace if _sensitive(w, p)]
        if foreign:
            hits = sorted({h for s, p in srcs for h in _sensitive(w, p)})
            add("NP09", "high", f"{w.key} ({', '.join(hits)}) is reachable from {len(foreign)} sources outside its namespace: "
                + ", ".join(sorted(foreign)[:6]) + (" ..." if len(foreign) > 6 else ""))
    return f


def who_can_reach(r: Result, target: str) -> list[tuple[str, object]]:
    return sorted(((s, p) for (s, d), p in r.edges.items() if d == target), key=lambda x: x[0])
