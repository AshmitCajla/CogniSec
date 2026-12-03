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
- Screenshots: `Submission_Drafts/screenshots/analytics-*.png`, made with `python -m scripts.analytics_demo`
  (synthetic traffic from the product's own generator, pushed through the real pipeline; blocks approved
  through the real approval flow).

## 2. SIEM connectors (code done; Splunk and Elasticsearch live runs NOT yet done)

`ngfw/integrations/siem.py`, settings in [CONFIGURATION.md](CONFIGURATION.md#integrations-off-unless-set):
batched Splunk HEC, Elasticsearch `_bulk` with ECS fields, and Microsoft Sentinel through the Azure Monitor
Logs Ingestion API (Entra client credentials). All requests go through `ngfw/outbound.py` (no redirects,
certificates checked; `SIEM_CA_FILE` can only add a CA).

- Verified against local servers that answer like each API: `tests/integration/test_siem_connectors.py`
  (formats, auth headers, batching, partial failures, redirect refusal for every connector).
- **Sentinel: not tested against Azure.** No Azure resources were created. Table and rule templates are in
  `deploy/sentinel/`.
- **Still to run:** `scripts/siem_lab.sh` (real `splunk/splunk` and `elasticsearch` with security on, then
  `tests/integration/test_siem_live.py`). It was written but not run: the image downloads timed out on this
  network.

## 3. Kubernetes (chart updated; cluster run NOT yet done)

- Chart now has optional Redis (`redis.enabled`): password from the Secret, append-only, no eviction,
  NetworkPolicy so only CogniSecure can reach it. `helm lint` passes.
- **Still to run:** `scripts/k8s_smoke.sh` (kind cluster, Helm install of API + console + Redis, the
  repository smoke test inside the pod, persistence across restart, NetworkPolicy checks). `kind` and
  `helm` are installed; the kind node image download had not finished.
- **Not possible here:** inline NFQUEUE enforcement and DPDK on Kubernetes. A pod on kind (Kubernetes in
  Docker on a Mac) has no access to the host's packet path, and DPDK needs dedicated NICs and hugepages.
  The chart runs passive/API mode only (`NGFW_BACKEND=dryrun`).

## Known issue found

`tests/security/test_outbound.py::test_a_redirect_never_receives_the_token` fails randomly (1-2 of 26 runs)
with a connection reset, also on the unmodified code. The test server does not read the request body.
