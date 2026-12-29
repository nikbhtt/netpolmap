# netpolmap

[![CI](https://github.com/nikbhtt/netpolmap/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/netpolmap/actions/workflows/ci.yml)

Answer "what can actually talk to my database?" for a Kubernetes cluster, straight from the manifests and without cluster access.

NetworkPolicies are allow-lists that only take effect once a pod is selected by at least one policy. A typo in a label selector, a missing default-deny, or a `namespaceSelector: {}` quietly leaves a database reachable from every namespace, and nothing in `kubectl` shows it. netpolmap evaluates the policies the way the Kubernetes API defines them and lists every allowed path between workloads and to or from the internet, along with the gaps.

## What it does

- Reads YAML or JSON manifests, Helm-rendered output (`helm template ... > out.yaml`) or `kubectl get ns,deploy,sts,ds,cronjob,pod,netpol -A -o yaml`. Pods owned by a controller are folded into their Deployment or StatefulSet.
- Implements the NetworkPolicy semantics:
  - a pod is isolated for a direction only when some policy selects it for that direction, and isolated pods allow the union of all matching rules;
  - `policyTypes` defaults follow the spec;
  - a `podSelector` without a `namespaceSelector` means the policy's own namespace;
  - `matchLabels` and `matchExpressions` are both supported (`In`, `NotIn`, `Exists`, `DoesNotExist`);
  - named ports and `endPort` ranges are handled;
  - a path needs both the sender's egress and the receiver's ingress to allow it, and ports are narrowed to the ones the destination actually declares.
- Treats `ipBlock` ranges that contain public addresses as "internet". Whether the internet really reaches a pod also depends on Services, Ingresses and load balancers, which this tool does not model. Read "internet" as "the policy would allow it".

| Code | Finding |
|---|---|
| NP01 | namespace has no default-deny ingress policy (high when it has no policies at all) |
| NP02 | namespace has no default-deny egress policy |
| NP03 | policy selects no workload, usually a label typo |
| NP05 | workload accepts ingress from public IP ranges |
| NP06 | egress to the internet on all ports (exfiltration path) |
| NP07 | rule allows every pod in every namespace (`namespaceSelector: {}`) |
| NP08 | workloads not selected by any ingress policy, so open to everything |
| NP09 | a database or broker port (PostgreSQL, MySQL, Redis, MongoDB, Elasticsearch, Kafka, etcd...) reachable from outside its namespace |

## Usage

```bash
pip install "git+https://github.com/nikbhtt/netpolmap"
netpolmap k8s/ --who-can-reach data/postgres --md netpol.md --json netpol.json --mermaid paths.mmd --fail-on high
```

`--who-can-reach ns/name` lists every allowed source and the ports. `--mermaid` writes a diagram of cross-namespace and internet paths that GitHub renders directly. `--fail-on high` exits 1 in CI when a high finding exists. Exit code 2 means no workloads were found.

## Sample run

`examples/shop` is a small shop with five namespaces:
- `frontend` and `backend` are locked down properly;
- the worker in `backend` has egress open to everything;
- `data` has no default-deny, and its Postgres policy allows every namespace;
- the Redis policy in `data` selects `app: redis-cache` while the pod is labelled `app: redis`;
- `monitoring` and `legacy` have no policies at all.

```text
$ netpolmap examples/shop --who-can-reach data/postgres
netpolmap: 5 namespaces, 7 workloads, 8 policies, 16 allowed workload-to-workload paths

  namespace        workloads  ingress-isolated  egress-isolated  cross-ns paths in  internet in
  backend                  2                 2                2                  2            0
  data                     2                 1                0                  6            1
  frontend                 1                 1                1                  0            1
  legacy                   1                 0                0                  3            1
  monitoring               1                 0                0                  3            1

Findings:
  [high  ] NP01 namespace legacy: no default-deny ingress policy and no policies at all (1 workload)
  [high  ] NP01 namespace monitoring: no default-deny ingress policy and no policies at all (1 workload)
  [high  ] NP08 3 workloads accept traffic from anywhere (no policy selects them for ingress): data/redis, monitoring/prometheus, legacy/reports
  [high  ] NP09 data/postgres (PostgreSQL 5432) is reachable from 3 sources outside its namespace: backend/api, legacy/reports, monitoring/prometheus
  [high  ] NP09 data/redis (Redis 6379) is reachable from 4 sources outside its namespace: backend/api, internet, legacy/reports, monitoring/prometheus
  [medium] NP01 namespace data: no default-deny ingress policy (2 workloads)
  [medium] NP06 policy backend/worker-egress allows egress to the internet on all ports
  [medium] NP07 policy data/postgres-clients allows ingress from every pod in every namespace
  [medium] NP03 policy data/redis-clients selects no workload in the manifests (check its podSelector labels)
  [low   ] NP02 namespace data: no default-deny egress policy
  [low   ] NP02 namespace legacy: no default-deny egress policy
  [low   ] NP02 namespace monitoring: no default-deny egress policy
  [low   ] NP05 frontend/web accepts ingress from public IP ranges on 8080/TCP

can reach data/postgres:
  backend/api                      5432/TCP
  data/redis                       5432/TCP
  legacy/reports                   5432/TCP
  monitoring/prometheus            5432/TCP
```

The Redis typo is the classic one. The policy looks right in review, but because it selects nothing, Redis stays open to the whole cluster (and to the internet, if a Service ever exposes it). To fix this cluster:
- add a default-deny ingress policy in `data`, `monitoring` and `legacy`;
- fix the Redis label;
- replace `namespaceSelector: {}` on Postgres with the `backend` namespace;
- narrow the worker's egress to the API hosts it needs.

## Limits

- Pod-level only. It doesn't know which nodes pods land on, and CNI-specific policies (Calico `GlobalNetworkPolicy`, Cilium `CiliumNetworkPolicy`) and host networking are out of scope.
- `ipBlock` peers are treated as outside the cluster, the way the spec recommends. Pod IPs inside an `ipBlock` aren't resolved.
- Workloads that declare no container ports are treated as listening on any port, so port-specific rules apply to them as written.

## Development

```bash
pip install -e ".[dev]"
pytest -q   # 9 tests
```

MIT licence.
