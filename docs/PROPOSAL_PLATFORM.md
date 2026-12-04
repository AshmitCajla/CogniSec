# Proposal platform objectives: status

Branch `work/proposal-platform`. This page states what was built, how it was checked, and what is still open.

## 1. SOC dashboard: heatmaps, topology, risk timelines (done, verified)

- New console page **Threat analytics** (`dashboard/src/pages/analytics.jsx`, D3) and API `GET /api/v1/analytics`
  (`ngfw/api/analytics.py`), built from the audit log, live connections, host inventory and firewall rules.
  - Threat heatmap: attack type by time, or busiest sources by time (1 h, 6 h, 24 h or 7 days).
  - Gateway topology: outside devices, the gateway, protected networks. Blocked connections stop at the
    gateway; pending approvals and allowed threats are shown differently. Vertical layout on phones.
  - Device risk timeline: highest threat score per time slot (0-100), fading 20% per slot.
- Verified: browser test `test_threat_analytics_heatmap_topology_and_risk_match_the_api` (checks the page
  against the API) and the every-page, role and layout tests, run locally with Playwright.
- A **Full screen** button opens the same analytics view in browser full-screen mode. The view keeps the
  selected time window and heatmap grouping, and labels simulated blocks when live packet enforcement is
  unavailable. A Playwright test verified full-screen entry, preserved filters and exit in Chromium.
- Screenshots: `Submission_Drafts/screenshots/analytics-*.png`, made with `python -m scripts.analytics_demo`
  (synthetic traffic from the product's own generator, pushed through the real pipeline; blocks approved
  through the real approval flow).

## 1b. Live Attack Theatre presenter view (done, verified)

Full-screen view at `#/theatre` (the **Presenter view** link in the console's top bar), for showing an
attack to a room. `GET /api/v1/theatre` (`ngfw/api/theatre.py`) builds each recent attack (last 30 minutes)
from flow events, approval requests, firewall rules, kernel packet counters and the host inventory:

- the attacker and target, the attack type, and a one-line reason (the detector's or XAI's own text);
- the stages **Packet seen → Detected (rule or AI, with score) → Awaiting approval → Approved by <name> →
  Kernel rule enforced (rule id, packets dropped) → Undone → Recovered**, each with its time. A stage that did
  not happen stays dim; one that was not needed (no approval) is marked skipped. After an undo the rule
  is gone, so the kernel stage is taken from the rule lifecycle history: it still shows the rule id, when
  it took effect, and when it was removed or expired;
- packets dropped per second, from the change in the kernel's nftables counters between polls;
- the gateway topology from the analytics API, with the blocked connection in red;
- an **AI acted alone (scoped)** badge only when the AI detected it and a rule was installed with no approval;
- a **DEMO MODE** banner with the gateway mode (enforcing in the kernel, or simulation), automation level and
  whether the AI may act alone (and for which networks).

It never claims more than happened: without a kernel (simulation), the stage reads *Rule simulated (no
kernel)* and the packet meter says there is no kernel counter. It polls every 2 seconds, keeps the last data
on a slow or broken link, and shows *Reconnecting…* when the data is more than 8 seconds old. Large type, high
contrast whatever the console theme, CSS transitions, no sound, and no motion when the system asks for less.

- Verified: browser test `test_live_attack_theatre_follows_an_incident_from_packet_to_recovery` (a real port
  scan in supervised mode, approved by an analyst, undone, then traffic from the source seen again; it checks
  each stage, the red edge and the honest simulation wording), `test_the_theatre_says_when_nothing_is_happening_and_when_the_link_is_slow`,
  and `tests/unit/test_theatre.py` (AI-alone badge with a kernel counter, rule detection approved by a
  person, simulation, old events, and an undone rule that still shows when it was enforced and removed).
- Screenshots: `Submission_Drafts/screenshots/theatre-*.png`, taken mid-incident by the browser test. They
  come from the test environment, which has no kernel (simulation); on the live lab gateway the same view
  shows the kernel rule and the rising packet counter.

## 2. SIEM connectors (Splunk and Elasticsearch verified live; Sentinel mock only)

`ngfw/integrations/siem.py`, settings in [CONFIGURATION.md](CONFIGURATION.md#integrations-off-unless-set):
batched Splunk HEC, Elasticsearch `_bulk` with ECS fields, and Microsoft Sentinel through the Azure Monitor
Logs Ingestion API (Entra client credentials). All requests go through `ngfw/outbound.py` (no redirects,
certificates checked; `SIEM_CA_FILE` can only add a CA).

- Verified against local servers that answer like each API: `tests/integration/test_siem_connectors.py`
  (formats, auth headers, batching, partial failures, redirect refusal for every connector).
- **Sentinel: not yet tested against Azure.** No Azure resources were created. To test it for real:
  `deploy/sentinel/azure-setup.sh` (run in Azure Cloud Shell, with the owner's permission) creates a Log
  Analytics workspace with Sentinel, the `CogniSecure_CL` table, a data collection endpoint and rule, and an
  Entra application allowed only to publish to that rule. It writes the settings and secret to a private
  file and never prints the secret. `python -m scripts.sentinel_live_check <file>` then sends a marked alert
  and audit event through the product's connector and prints the KQL that should find them.
  `deploy/sentinel/azure-teardown.sh` removes everything. The check script was run against a local mock.
- **Elasticsearch: PASSED against a real Elasticsearch 8.17.0** (Docker, security on, TLS, an API key that may
  only write and read `cognisecure-*`): `scripts/siem_lab.sh elastic` starts the product, sends a port scan and
  a rule change, then finds 25 alerts and the audit event in the index. The real server found three bugs that
  the mock tests had missed, all fixed:
  1. Events of different types used the same field name with different shapes (`playbook` as a name, then
     as an object), so Elasticsearch refused some events. Documents now keep the whole event in ECS
     `event.original` and copy only fixed-type fields under `cognisecure.*`.
  2. When some events of a batch were refused, the whole batch was retried and counted as failed. Now
     accepted events count as sent, refused ones are not resent, and only events the server was too busy for
     (429 or 5xx) are retried.
  3. The forwarder's `queued` count missed the batch being sent, and the API did not wait for the queue on
     shutdown, so the last events could be lost. Both fixed.
  The CA that Elasticsearch generates has no key-usage extension, which Python 3.13 rejects. The product
  keeps strict certificate checks; the lab gives Elasticsearch a proper CA instead.
- **Splunk: PASSED against a real Splunk Enterprise 9.4** (Docker, free trial licence, amd64 image under
  emulation): `scripts/siem_lab.sh splunk` sends through the HTTP Event Collector, then finds 25 alerts and
  the audit event with Splunk's search API. HEC listens on plain HTTP in the lab only, because Splunk's
  default certificate names no host; use HTTPS with a proper certificate in production.

## 3. Kubernetes local smoke test

- Chart now has optional Redis (`redis.enabled`): password from the Secret, append-only, no eviction,
  NetworkPolicy so only CogniSecure can reach it. `helm lint` passes.
- **PASSED on kind, re-checked with the current code** (`IMAGE=cognisecure/ngfw:k8s-<commit>
  REDIS_IMAGE=redis:7-alpine scripts/k8s_smoke.sh`; the image is the current source layered on the
  `platform-dev` build, whose dependencies are the same). Helm installed the API, console and Redis;
  the in-pod smoke test passed 9/9 against the cluster's Redis; an administrator was created with the CLI;
  `/readyz` and the console answered through the Service; the API refused requests without credentials; a
  collector's flows produced a port-scan detection seen by threat analytics; the rule was stored in Redis;
  Redis refused clients without the password and never evicts keys; the rule and the verified audit log
  survived a pod restart; and NetworkPolicy let only the listed collector namespace reach the API, kept
  everything but CogniSecure away from Redis, and stopped the pod from reaching the internet.
  `kind load` can fail with Docker Desktop's containerd image store, so the script then imports the image
  into the node directly.
- **Not possible here:** inline NFQUEUE enforcement and DPDK on Kubernetes. A pod on kind (Kubernetes in
  Docker on a Mac) has no access to the host's packet path, and DPDK needs dedicated NICs and hugepages.
  The chart runs passive/API mode only (`NGFW_BACKEND=dryrun`).

## Known issue found

`tests/security/test_outbound.py::test_a_redirect_never_receives_the_token` fails randomly (1-2 of 26 runs)
with a connection reset, also on the unmodified code. The test server does not read the request body.
