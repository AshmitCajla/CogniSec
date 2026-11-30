# Engineering audit

Audited: commit `43fd786` (API version 1.1.0), 2026-11-30.
Baseline: `pytest` **67 passed, 1 skipped** (CIC-IDS2017 data absent). macOS arm64, Python 3.13.7.

That green baseline hid every critical issue below: the suite never ran `nft`, never called the API
with authentication on for read/ingest endpoints, and never ran expiry with a state store.

**How found** - `R` reproduced by executing the code; kernel items ran against real nftables in a
container with its own network namespace (Linux 6.12). `I` found by inspection only, not executed.
Fix status is tracked in [ENGINEERING_PROGRESS.md](ENGINEERING_PROGRESS.md), not here.

## Inventory

| Area | Location |
|---|---|
| Decision pipeline, rules, hosts, deterministic protections | `ngfw/firewall/` |
| NFQUEUE data plane, flow tracker, XDP loader | `ngfw/dataplane/` |
| PCAP ingestion | `ngfw/capture/` |
| Models, preprocessing, training, XAI | `ngfw/models/`, `ngfw/data/`, `ngfw/xai/` |
| ONNX serving and bus workers | `ngfw/serving/`, `ngfw/state/bus.py` |
| Zero Trust PDP, UEBA | `ngfw/zerotrust/`, `config/policy.yaml` |
| SOAR, guardrails, approvals | `ngfw/soar/` |
| API, auth, rate limit, load shedding | `ngfw/api/`, `ngfw/security/` |
| Audit log, retention | `ngfw/audit.py`, `ngfw/compliance/` |
| RL policy, federated learning, drift, metrics | `ngfw/rl/`, `ngfw/federated/`, `ngfw/mlops/` |
| SIEM, threat intel, Envoy ext_authz | `ngfw/integrations/` |
| UI: React SOC plus two standalone HTML pages | `dashboard/` |
| Compose, Helm, raw k8s, Caddy, Envoy, Prometheus | root, `deploy/` |
| Live labs: container, host, gateway, inline, Wi-Fi AP | `lab/` |

## Critical

| ID | Finding | Evidence |
|---|---|---|
| C1 | **nft command injection.** `src_ip` is any string up to 256 chars and is interpolated into an nft command. | R: a crafted `src_ip` deleted an unrelated admin-owned table |
| C2 | **Ingest, all reads, PDP, JIT and `/metrics` need no login** even with auth on. With C1 this is a path to unauthenticated firewall takeover. | R: all returned 200 (C1 and C2 reproduced separately, not chained over HTTP) |
| C3 | **Forgeable admin tokens.** `NGFW_ENV` defaults to dev, which signs with a secret published in source. | R: forged admin token blocked a host |
| C4 | **JIT self-escalation.** The caller states its own user and role. | R: anonymous caller auto-approved for `admin` on `customer-db` |
| C5 | **Expired rules stay in the kernel** when a store is configured, which the API always does. | R: API 0 rules, kernel still dropping |
| C6 | **Failed enforcement reported as success.** nft errors are only logged. A missing `nft` binary silently disables execution. | R: IPv6 block listed by API, absent from kernel. Missing binary: I |
| C7 | **Rule with no selectors becomes a bare `drop`**, cutting all traffic on the hook. No management lockout protection. | R |
| C8 | **Restart orphans kernel rules**: still enforced, no longer visible or removable in the product. | R: 0 known, 3 in kernel |
| C9 | **Shadow mode still enforces.** Only SOAR steps consult the safety controller; protections, policy, segmentation and intel bypass it and the guardrails. | R for protections; I for the others |
| C10 | **A rejected approval can still be executed**, and an executed one replayed. | R for rejected; I for replay |
| C11 | **Housekeeping runs only in the demo simulator** (and the bus worker). On an API-only deployment rules and sessions are never swept. | R: call-site search |
| C12 | **Real-network compose files combine** auth disabled, host networking, live enforcement and autonomous mode. | I: host, gateway and inline files |
| C13 | **Envoy PEP trusts client-supplied** `x-user`, `x-role`, `x-mfa`. The Envoy config forwards them with no authentication filter. | R for the API endpoint; I for Envoy |

## High

| ID | Finding | Evidence |
|---|---|---|
| H1 | Event WebSocket accepts unauthenticated clients. | R |
| H2 | Login limiter is keyed on a client header, so rotating `X-API-Key` bypasses it. No lockout. | R: 12 of 12 attempts reached the password check |
| H3 | No logout or revocation, no role validation when creating users, bootstrap admin password reset on every start. | I |
| H4 | Manual rule creation and safety-mode changes are not audited. Nor are untrust, unblock, forget, approvals, logins, rule matches or uninspected flows. | R for the first two; I for the rest |
| H5 | Audit chain is unkeyed, so anyone who can write the file can recompute it. Tail truncation is undetectable, a torn last line prevents startup, and multiple writers fork the chain. | I |
| H6 | `purge_expired` drops early records, which breaks chain verification despite its docstring. | I |
| H7 | Default state is in memory: rules, users and trust are lost on restart. Grants, sessions, posture and UEBA are never stored, even with Redis. | I |
| H8 | No IPv6 rules, and the inline parser treats IPv6 packets as IPv4. PCAP ingestion skips IPv6. | R for rules; I for parsers |
| H9 | Kernel uses first-match order; the engine uses severity. Conflicting rules can resolve differently. Port rules match TCP only. | I |
| H10 | **Scaled workers do nothing**: no code publishes to the bus. Messages are acknowledged even if the handler fails. | R: call-site search. Ack: I |
| H11 | `artifacts/model/onnx/` is empty although the README says ONNX exports are bundled. `serving_meta.joblib` is older than the model. | R: directory listing |
| H12 | The ONNX engine lacks the method XAI calls, so worker explanations fail. It also skips the encrypted-traffic model. | I |
| H13 | Training-serving skew: `init_win_fwd` is set to packet length in the inline tracker; inline flows carry no packet sequence; PCAP sizes include link headers; PCAP certificate validity is a made-up 365. | I |
| H14 | Model files are loaded with `joblib` (pickle) with no integrity check, so a tampered file can run code. | I |
| H15 | `process()` mutates shared model context without a lock while requests and the simulator run on separate threads. | I |
| H16 | Unbounded growth: `timeline` (keyed by caller-supplied time), `src_alerts`, UEBA profiles. | I |
| H17 | Guardrails treat only `10.*` as internal while SOAR also includes `192.168.*` and `172.16.*`, so the wrong host can be checked. Most of `172.16.0.0/12` is missed by both. | I |
| H18 | Inline authenticated scoring is impossible: the poster and PCAP shipper send no credentials. API and NFQUEUE processes also keep separate rule tables. | I |
| H19 | The inline data plane enables IP forwarding by itself. | I |
| H20 | The admin console keeps its token in `localStorage`, takes its API origin from the URL, and builds rows with `innerHTML`. The React UI sends no credentials, so its role-protected actions fail with auth on. | I: XSS not attempted |
| H21 | Helm ships placeholder secrets; Redis is unauthenticated and evicts keys, so it can discard rules. The API has no audit volume. The raw k8s manifest sets no JWT secret. | I |
| H22 | Compose publishes Redis unauthenticated, and Grafana with `admin` and anonymous access. With `read_only`, other writable paths need checking. | I |

## Medium

| ID | Finding | Evidence |
|---|---|---|
| M1 | CI triggers only on `main`; the repo uses `master`. Lint and image scan cannot fail the build. | I |
| M2 | The release image is built without a model, so it returns 503 until one is mounted. | I |
| M3 | Python dependencies are unpinned, images use `latest`, and there is no `.dockerignore`. | I |
| M4 | "Blocked" counters rise even when a step was queued, skipped or failed. | I |
| M5 | `/healthz` is `ok` without a model, and there is no readiness endpoint. Probes and alerts inherit this. | I |
| M6 | The drift and benign-rate gauges have alerts, but no import of the drift monitor exists in the runtime. `connectors` and `retention` also have no importers. | R: import search |
| M7 | `PSEUDONYM_KEY` falls back to a published value. | I |
| M8 | Prometheus scrapes workers on a port they do not serve. | I |
| M9 | Protocol coverage: no ICMP, QUIC is guessed from UDP/443, and there is no DNS parser in capture. | I |
| M10 | Three dashboards overlap, with gaps against the required sections. | I |
| M11 | No guided install, config validator, backup/restore or emergency-disable command. | I |

## Low

| ID | Finding |
|---|---|
| L1 | API, chart and UI versions disagree (1.1.0, 1.0.0, 1.0.0). |
| L2 | `datetime.utcnow()` is deprecated; FastAPI `on_event` is deprecated. |
| L3 | Documentation calls the project production-ready in places the findings above contradict. |

## Not assessed here

Real hardware, physical NICs, Wi-Fi AP, XDP, GPU inference and real public datasets are unavailable
in this environment. Published dataset accuracy figures were **not** re-measured. The RL, federated
and drift modules were covered by the existing tests only, not reviewed line by line.

## Fix order

1. Rule validation, atomic kernel reconciliation, honest enforcement status (C1, C5-C8, H8, H9).
2. One safety gate for every automated action; management lockout protection (C7, C9, C10, H17).
3. Authentication on every route, sessions, lockout (C2-C4, C13, H1-H3).
4. Persistent state, housekeeping loop, keyed audit (C11, H4-H7).
5. Detection correctness and scale-out (H10-H16, H18).
6. Deployment defaults (C12, H19, H21, H22), UI (H20, M10), installer (M11), CI and docs.
