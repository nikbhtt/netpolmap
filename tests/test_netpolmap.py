import json
from pathlib import Path

import pytest
import yaml

from netpolmap.analyze import ALL, INTERNET, analyse, edge
from netpolmap.cli import main
from netpolmap.model import Cluster, add_doc, is_public, matches

ROOT = Path(__file__).resolve().parents[1]


def cluster(text):
    c = Cluster()
    for d in yaml.safe_load_all(text):
        add_doc(c, d)
    for w in c.workloads:
        c.namespaces.setdefault(w.namespace, {"kubernetes.io/metadata.name": w.namespace})
    return c


def W(ns, name, labels="", port=None):
    lab = labels or f"app: {name}"
    ports = f"\n          ports: [{{containerPort: {port}}}]" if port else ""
    return f"""---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: {name}, namespace: {ns}}}
spec:
  template:
    metadata: {{labels: {{{lab}}}}}
    spec:
      containers:
        - name: c{ports}
"""


def NP(ns, name, spec):
    return f"---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {{name: {name}, namespace: {ns}}}\nspec: {spec}\n"


def wl(c, key):
    return next(w for w in c.workloads if w.key == key)


def codes(r):
    return {f["code"] for f in r.findings}


def test_selector_semantics():
    assert matches({}, {"a": "1"}) and matches(None, {})
    sel = {"matchLabels": {"app": "x"}, "matchExpressions": [{"key": "tier", "operator": "In", "values": ["a", "b"]},
                                                              {"key": "legacy", "operator": "DoesNotExist"}]}
    assert matches(sel, {"app": "x", "tier": "a"})
    assert not matches(sel, {"app": "x", "tier": "c"}) and not matches(sel, {"app": "x", "tier": "a", "legacy": "y"})
    assert matches({"matchExpressions": [{"key": "env", "operator": "NotIn", "values": ["prod"]}]}, {})


def test_public_cidr():
    assert is_public("0.0.0.0/0") and is_public("8.8.8.0/24")
    assert not is_public("10.1.0.0/16") and not is_public("192.168.1.0/24")


def test_no_policy_means_open_and_default_deny_closes():
    c = cluster(W("a", "x") + W("a", "y"))
    assert edge(c, wl(c, "a/x"), wl(c, "a/y")) == ALL
    c = cluster(W("a", "x") + W("a", "y") + NP("a", "deny", "{podSelector: {}, policyTypes: [Ingress]}"))
    r = analyse(c)
    assert edge(c, wl(c, "a/x"), wl(c, "a/y")) is None
    assert "NP01" not in codes(r) and "NP02" in codes(r)


def test_same_namespace_peer_and_cross_namespace_selector():
    pol = NP("db", "allow", "{podSelector: {matchLabels: {app: pg}}, ingress: [{from: [{podSelector: {matchLabels: {app: api}}}]}]}")
    c = cluster(W("db", "pg", port=5432) + W("db", "api") + W("web", "api") + pol)
    assert edge(c, wl(c, "db/api"), wl(c, "db/pg")) == ALL
    assert edge(c, wl(c, "web/api"), wl(c, "db/pg")) is None  # podSelector alone means same namespace
    pol2 = NP("db", "allow", "{podSelector: {matchLabels: {app: pg}}, ingress: [{from: [{namespaceSelector: "
              "{matchLabels: {kubernetes.io/metadata.name: web}}, podSelector: {matchLabels: {app: api}}}]}]}")
    c = cluster(W("db", "pg", port=5432) + W("web", "api") + W("web", "other") + pol2)
    assert edge(c, wl(c, "web/api"), wl(c, "db/pg")) == ALL
    assert edge(c, wl(c, "web/other"), wl(c, "db/pg")) is None


def test_ports_named_and_egress_intersection():
    c = cluster(W("a", "client") + """---
apiVersion: v1
kind: Pod
metadata: {name: srv, namespace: a, labels: {app: srv}}
spec:
  containers: [{name: c, ports: [{containerPort: 8443, name: https}, {containerPort: 9090, name: metrics}]}]
""" + NP("a", "srv-in", "{podSelector: {matchLabels: {app: srv}}, ingress: [{ports: [{port: https}]}]}")
        + NP("a", "client-out", "{podSelector: {matchLabels: {app: client}}, policyTypes: [Egress], egress: [{ports: [{port: 8443}, {port: 9090}]}]}"))
    assert edge(c, wl(c, "a/client"), wl(c, "a/srv")) == {"8443/TCP"}


def test_internet_ingress_and_egress():
    c = cluster(W("a", "web", port=8080) + NP("a", "pub", "{podSelector: {}, ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0}}], ports: [{port: 8080}]}], "
                                             "egress: [{to: [{ipBlock: {cidr: 10.0.0.0/8}}]}], policyTypes: [Ingress, Egress]}"))
    w = wl(c, "a/web")
    assert edge(c, INTERNET, w) == {"8080/TCP"}
    assert edge(c, w, INTERNET) is None
    assert "NP05" in codes(analyse(c))


def test_dead_policy_wildcard_namespaces_and_open_egress():
    c = cluster(W("data", "pg", port=5432) + W("other", "app")
                + NP("data", "typo", "{podSelector: {matchLabels: {app: postgress}}, ingress: []}")
                + NP("data", "all-ns", "{podSelector: {matchLabels: {app: pg}}, ingress: [{from: [{namespaceSelector: {}}], ports: [{port: 5432}]}]}")
                + NP("other", "out", "{podSelector: {}, policyTypes: [Egress], egress: [{}]}"))
    r = analyse(c)
    assert {"NP03", "NP07", "NP06", "NP09"} <= codes(r)


def test_list_documents_and_owned_pods_skipped():
    c = Cluster()
    add_doc(c, {"kind": "List", "items": [
        {"kind": "Pod", "metadata": {"name": "p1", "namespace": "a", "ownerReferences": [{"kind": "ReplicaSet"}], "labels": {"app": "x"}}},
        {"kind": "Deployment", "metadata": {"name": "x", "namespace": "a"}, "spec": {"template": {"metadata": {"labels": {"app": "x"}}}}},
        {"kind": "CronJob", "metadata": {"name": "nightly", "namespace": "a"},
         "spec": {"jobTemplate": {"spec": {"template": {"metadata": {"labels": {"job": "n"}}}}}}}]})
    assert [w.name for w in c.workloads] == ["x", "nightly"] and c.workloads[1].labels == {"job": "n"}


def test_example_and_cli(tmp_path):
    ex = str(ROOT / "examples" / "shop")
    out = tmp_path / "r"
    assert main([ex, "--json", f"{out}.json", "--md", f"{out}.md", "--mermaid", f"{out}.mmd"]) == 0
    d = json.loads(Path(f"{out}.json").read_text())
    assert set(d["unisolated_ingress"]) == {"data/redis", "monitoring/prometheus", "legacy/reports"}
    to_api = {e["from"] for e in d["edges"] if e["to"] == "backend/api"}
    assert to_api == {"frontend/web", "monitoring/prometheus"}
    assert {f["code"] for f in d["findings"]} >= {"NP01", "NP03", "NP06", "NP07", "NP08", "NP09"}
    assert Path(f"{out}.mmd").read_text().startswith("flowchart LR")
    assert main([ex, "--fail-on", "high"]) == 1
    assert main([str(tmp_path / "empty")]) == 2
