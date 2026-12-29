"""Load manifests into namespaces, workloads and policies, and implement selector matching."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import yaml

WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "ReplicationController"}


@dataclass
class Workload:
    namespace: str
    name: str
    kind: str
    labels: dict
    ports: list = field(default_factory=list)  # (number, name, protocol)

    @property
    def key(self) -> str:
        return f"{self.namespace}/{self.name}"


@dataclass
class Peer:
    kind: str                      # pods | ipblock | any
    pod_selector: dict | None = None
    ns_selector: dict | None = None  # None means "same namespace as the policy"
    cidr: str = ""
    except_: list = field(default_factory=list)


@dataclass
class Rule:
    peers: list            # empty list means all sources/destinations
    ports: list | None     # None means all ports; list of (port, protocol, end_port)


@dataclass
class Policy:
    namespace: str
    name: str
    pod_selector: dict
    ingress: list | None   # None: policy does not affect ingress; []: deny all
    egress: list | None
    source: str = ""

    @property
    def key(self) -> str:
        return f"{self.namespace}/{self.name}"


@dataclass
class Cluster:
    namespaces: dict = field(default_factory=dict)  # name -> labels
    workloads: list = field(default_factory=list)
    policies: list = field(default_factory=list)


def matches(selector: dict | None, labels: dict) -> bool:
    """Kubernetes LabelSelector semantics. An empty selector matches everything."""
    if selector is None:
        return True
    for k, v in (selector.get("matchLabels") or {}).items():
        if labels.get(k) != str(v):
            return False
    for e in selector.get("matchExpressions") or []:
        k, op, vals = e.get("key"), e.get("operator"), [str(x) for x in e.get("values") or []]
        if op == "In" and labels.get(k) not in vals:
            return False
        if op == "NotIn" and k in labels and labels[k] in vals:
            return False
        if op == "Exists" and k not in labels:
            return False
        if op == "DoesNotExist" and k in labels:
            return False
    return True


def _labels(d):
    return {str(k): str(v) for k, v in (d or {}).items()}


def _template(doc):
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return doc.get("metadata") or {}, spec
    if kind == "CronJob":
        spec = ((spec.get("jobTemplate") or {}).get("spec") or {})
    t = spec.get("template") or {}
    return t.get("metadata") or {}, t.get("spec") or {}


def _peers(items) -> list[Peer]:
    out = []
    for p in items or []:
        if "ipBlock" in p:
            b = p["ipBlock"] or {}
            out.append(Peer("ipblock", cidr=b.get("cidr", ""), except_=list(b.get("except") or [])))
        else:
            out.append(Peer("pods", pod_selector=p.get("podSelector") if "podSelector" in p else ({} if "namespaceSelector" in p else None),
                            ns_selector=p.get("namespaceSelector") if "namespaceSelector" in p else None))
    return out


def _rules(items, peer_key) -> list[Rule]:
    rules = []
    for r in items or []:
        r = r or {}
        ports = None
        if r.get("ports"):
            ports = [(p.get("port"), (p.get("protocol") or "TCP").upper(), p.get("endPort")) for p in r["ports"]]
        rules.append(Rule(_peers(r.get(peer_key)), ports))
    return rules


def parse_policy(doc, source="") -> Policy:
    md, spec = doc.get("metadata") or {}, doc.get("spec") or {}
    types = spec.get("policyTypes")
    if not types:
        types = ["Ingress"] + (["Egress"] if "egress" in spec else [])
    return Policy(md.get("namespace") or "default", md.get("name", "?"), spec.get("podSelector") or {},
                  _rules(spec.get("ingress"), "from") if "Ingress" in types else None,
                  _rules(spec.get("egress"), "to") if "Egress" in types else None, source)


def add_doc(c: Cluster, doc, source=""):
    if not isinstance(doc, dict):
        return
    kind = doc.get("kind")
    if kind == "List" or (kind or "").endswith("List"):
        for item in doc.get("items") or []:
            add_doc(c, item, source)
        return
    md = doc.get("metadata") or {}
    if kind == "Namespace":
        name = md.get("name")
        labels = _labels(md.get("labels"))
        labels.setdefault("kubernetes.io/metadata.name", name)
        c.namespaces[name] = labels
    elif kind == "NetworkPolicy":
        c.policies.append(parse_policy(doc, source))
    elif kind in WORKLOAD_KINDS:
        # skip Pods/ReplicaSets owned by a controller we already describe
        if kind in ("Pod", "ReplicaSet") and md.get("ownerReferences"):
            return
        tmd, tspec = _template(doc)
        ports = [(p.get("containerPort"), p.get("name", ""), (p.get("protocol") or "TCP").upper())
                 for ct in (tspec.get("containers") or []) for p in (ct.get("ports") or [])]
        c.workloads.append(Workload(md.get("namespace") or "default", md.get("name", "?"), kind, _labels(tmd.get("labels")), ports))


def load_paths(paths) -> Cluster:
    c = Cluster()
    files = []
    for p in map(Path, paths):
        files += sorted(f for f in p.rglob("*") if f.suffix in (".yaml", ".yml", ".json")) if p.is_dir() else [p]
    for f in files:
        for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
            add_doc(c, doc, f.name)
    for w in c.workloads:
        c.namespaces.setdefault(w.namespace, {"kubernetes.io/metadata.name": w.namespace})
    for p in c.policies:
        c.namespaces.setdefault(p.namespace, {"kubernetes.io/metadata.name": p.namespace})
    return c


PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                             "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")]


def is_public(cidr: str) -> bool:
    """True if the block (minus nothing) contains any public address."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    for priv in PRIVATE:
        if net.version == priv.version and net.subnet_of(priv):
            return False
    return True
