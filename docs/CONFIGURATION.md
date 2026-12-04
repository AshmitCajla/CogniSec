# Configuration

Use `python -m ngfw.cli setup` rather than writing these by hand. Settings come from environment
variables or the file passed with `--env`, **which wins**. Use one `KEY=value` per line, without quotes.
Check them with `python -m ngfw.cli validate --env .env`, then restart the service. Keep the file private
(`chmod 600`).

Only external SIEM and threat-intelligence settings send data elsewhere. Use `https://` addresses for
them: plain `http://` is not refused, and would send security events unencrypted.

Network segments, roles, resources and risk limits are in `config/policy.yaml`. The sample describes a
fictional company, so **change it to match your network**. Docker copies it into the image, so rebuild
after editing it.

## Basics

| Setting | Default | What it does |
|---|---|---|
| `NGFW_ENV` | dev | `prod` refuses to start with insecure settings |
| `NGFW_PORT` | 8000 | Port |
| `NGFW_BIND` | 127.0.0.1 (image: 0.0.0.0) | Address to listen on |
| `NGFW_POLICY` | config/policy.yaml | Zero Trust policy |
| `LOG_LEVEL` | INFO | Log detail |
| `JSON_LOGS` | 0 | `1` writes logs as JSON |
| `SIM_AUTOSTART` | 0 | `1` starts synthetic traffic. Ignored in `prod` and when enforcing |
| `SIM_RATE` | 25 | Synthetic flows per second |

## Storage

| Setting | Default | What it does |
|---|---|---|
| `NGFW_STATE` | memory (image: sqlite) | `sqlite` (recommended), `redis`, or `memory` (lost on restart) |
| `NGFW_STATE_PATH` | artifacts/state/cognisecure.db | SQLite file |
| `REDIS_URL` | redis://localhost:6379/0 | Use a password and TLS (`rediss://`). Turn off key eviction, which could delete rules |
| `NGFW_AUDIT` | artifacts/audit.jsonl | Audit log |
| `NGFW_AUDIT_MAX_MB` | 100 | Starts a new audit file at this size. `0` turns this off. Old files are never deleted |
| `NGFW_BACKUP_DIR` | `backups`, beside the audit log | Backup folder |

## Firewall

| Setting | Default | What it does |
|---|---|---|
| `NGFW_BACKEND` | dryrun | `nftables` renders rules |
| `NGFW_EXECUTE` | 0 | `1`, with `nftables`, **changes the real firewall** |
| `NGFW_FW_MODE` | forward | `forward` (gateway) or `host` |
| `NGFW_MGMT_CIDRS` | none | **Required to enforce.** Never filtered by CogniSecure, so keep it small |
| `NGFW_PROTECTED_CIDRS` | 10.30.0.0/24 | Networks that automation must never block. **Set this to your own** |
| `NGFW_ALLOWLIST_IPS` | none | Addresses that automation must never block. Administrators still can |
| `NGFW_LOCK_FILE` | none | Lets processes on one machine update rules safely. Setup adds it |
| `NGFW_ANTISPOOF` | off | `monitor` counts packets whose source has no route back through the interface they came from. `drop` also drops them. **Use `monitor` first: networks where traffic leaves and returns by different routes look the same as spoofing** |
| `NGFW_INLINE_MAX_PPS` | 8000 | Inline only: how many packets a second are inspected (100 to 1000000). **The rest pass without inspection**, but are counted, and blocks still apply to them. Set it from tests on your own hardware |
| `NGFW_SEGMENTATION` | monitor | `enforce` blocks traffic that the segment policy does not allow. **Match the policy to your network first** |

## Detection and response

| Setting | Default | What it does |
|---|---|---|
| `NGFW_MODE` | assisted (setup: shadow) | Automation level at first start: shadow, supervised, assisted or autonomous. The console's choice is saved and wins after that |
| `NGFW_ML_ENFORCE` | 0 | `1` lets AI verdicts act without approval. **Only after measuring false positives on your own traffic** |
| `NGFW_ML_ENFORCE_SCOPE` | (empty) | With `NGFW_ML_ENFORCE=1`: comma-separated networks. AI verdicts act alone only on traffic *to* these (for example a protected lab or server segment); elsewhere they stay recommendations. Empty means everywhere |
| `NGFW_PROTECTIONS` | 1 | `0` turns off scan, flood and brute-force rules |
| `NGFW_PROT_SCAN_DISTINCT_PORTS` | 15 | Ports that failed or got no data, in one window, that count as a scan |
| `NGFW_PROT_SCAN_DISTINCT_HOSTS` | 15 | The same, for hosts |
| `NGFW_PROT_SCAN_PROBE_MAX_PKTS` | 4 | Packets in a probe. Only used for collectors that do not report outcomes |
| `NGFW_PROT_SCAN_PROBE_MAX_BYTES` | 600 | Bytes in a probe. Used in the same way |
| `NGFW_PROT_WINDOW_S` | 10 | The window for scan and flood rules, in seconds |
| `NGFW_PROT_SLOW_SCAN_FAILURES` | 12 | How many more new targets must fail than succeed to count as a slow scan. `0` turns it off |
| `NGFW_PROT_SLOW_SCAN_MEMORY_S` | 86400 | Seconds without a new target before a source's slow-scan score is forgotten |
| `NGFW_PROT_SLOW_SCAN_ACTION` | MONITOR | `MONITOR` alerts. `BLOCK` also blocks, which can affect faulty devices and peer-to-peer apps |
| `NGFW_PROT_SYN_FLOOD_COUNT` | 100 | Uncompleted handshakes in one window |
| `NGFW_PROT_CONN_FLOOD_COUNT` | 400 | New TCP connections in one window. **A busy proxy or NAT can exceed this, so raise it or trust the device** |
| `NGFW_PROT_UDP_FLOOD_COUNT` | 200 | Unanswered UDP flows in one window |
| `NGFW_PROT_ICMP_FLOOD_PPS` | 200 | ICMP requests a second from one source, averaged over about 5 seconds, that get it rate-limited. Floods of replies or errors do not count, because their victims send those too |
| `NGFW_PROT_ODD_FLAGS_COUNT` | 20 | Packets with impossible TCP flags (FIN, NULL and Xmas scans) from one source in about 5 seconds. Alerts only, because their source is easy to fake |
| `NGFW_PROT_SLOWLORIS_COUNT` | 40 | Idle open connections from one source to one port, with no reply for 10 seconds |
| `NGFW_PROT_SLOWLORIS_ACTION` | MONITOR | `MONITOR` alerts. `BLOCK` also blocks, which can affect services that wait for the client, such as some push services |
| `NGFW_PROT_BRUTE_FORCE_COUNT` | 12 | Short sessions to SSH, RDP, FTP, Telnet or VNC. **Frequent automated SSH jobs can exceed this, so trust that device** |
| `NGFW_PROT_BRUTE_FORCE_WINDOW_S` | 30 | The window for sign-in rules, in seconds |
| `NGFW_PROT_BRUTE_FORCE_MAX_BYTES` | 8000 | The most bytes a session can have and still count as a failed sign-in |
| `NGFW_PROT_SERVICE_AUTH_COUNT` | 120 | Short sessions to mail, directory, file or database services. Alerts only |
| `NGFW_PROT_DNS_UNIQUE_NAMES` | 30 | Long random-looking names under one domain, in one window. A flow reports only its first name, so this counts flows. Alerts only |
| `NGFW_PROT_UDP_FLOW_FLOOD_PKTS` | 500 | Packets in one unanswered UDP flow that, at the rate below, count as a flood. Rate-limited |
| `NGFW_PROT_UDP_FLOW_FLOOD_PPS` | 100 | The packets a second that flow must average |
| `NGFW_PROT_TARGET_FLOOD_COUNT` | 100 | New TCP connections from one source to one server and port, in one window. Rate-limited. **A client that does not reuse connections to one API can reach this, so raise it or trust the device** |
| `NGFW_PROT_SLOW_REQUEST_COUNT` | 30 | Long connections from one source to one service, each sending and receiving almost nothing (Slow POST, Slowloris) |
| `NGFW_PROT_SLOW_REQUEST_WINDOW_S` | 60 | The window for that rule, in seconds |
| `NGFW_PROT_SLOW_REQUEST_MIN_S` | 10 | How long each such connection must last |
| `NGFW_PROT_SLOW_REQUEST_MAX_BPS` | 64 | The most bytes a second the client may send on it |
| `NGFW_PROT_SLOW_REQUEST_ACTION` | MONITOR | `MONITOR` alerts. `BLOCK` also blocks, which can affect long polling by many people behind one address |
| `NGFW_PROT_BRUTE_SUSPECT_COUNT` | 6 | Short sessions to SSH, RDP, FTP, Telnet or VNC that raise an alert (not a block) |
| `NGFW_PROT_BRUTE_SUSPECT_WINDOW_S` | 60 | The window for that alert, in seconds |
| `NGFW_PROT_REQUEST_FLOOD_TURNS` | 25 | Requests one kept-alive connection must carry to count as busy (a request is the client sending data after the server has) |
| `NGFW_PROT_REQUEST_FLOOD_RATE` | 6 | Requests a second a busy connection must carry |
| `NGFW_PROT_REQUEST_FLOOD_CONNS` | 3 | Busy connections from one source to one service that raise the request-flood alert |
| `NGFW_PROT_REQUEST_FLOOD_SINGLE` | 300 | Requests on one busy connection that raise it alone |
| `NGFW_PROT_REQUEST_FLOOD_WINDOW_S` | 60 | The window for that rule, in seconds |
| `NGFW_PROT_REQUEST_FLOOD_ACTION` | MONITOR | `MONITOR` alerts. `RATE_LIMIT` also limits the source, which can affect an API client with a busy connection pool |
| `NGFW_PROT_ACK_SCAN_TARGETS` | 15 | Targets that answer a source's mid-connection packets (no handshake) with a reset, in one sensor report, that raise an ACK-scan alert (never a block) |
| `NGFW_PROT_DNS_WINDOW_S` | 60 | The window for the DNS rule, in seconds |
| `NGFW_PROT_BLOCK_TTL_S` | 1800 | How long an automatic block lasts, in seconds |
| `NGFW_PROT_RATE_LIMIT_TTL_S` | 600 | How long an automatic rate limit lasts, in seconds |
| `NGFW_PROT_MAX_SOURCES` | 50000 | Sources remembered by each rule engine. This limits memory use |
| `NGFW_PROT_MAX_WINDOW` | 5000 | Events remembered for each source and rule |
| `NGFW_PROT_MAX_TARGETS` | 1024 | Slow-scan targets remembered for each source |
| `NGFW_MODEL_DIR` | artifacts/model | Model folder |
| `NGFW_MODEL_DIGEST` | none | Expected manifest digest. Detects a replaced model. Show it with `python -m ngfw.models.integrity` |
| `NGFW_ANOMALY_RATIO` | from the model | Lower values flag more unusual traffic, with more false positives |
| `AUDIT_BENIGN_RATE` | 0.03 | Share of allowed flows that are also audited |

## Traffic sources

| Setting | Default | What it does |
|---|---|---|
| `NGFW_DATAPLANE` | none | `none`, `capture` (passive) or `nfqueue` (inline) |
| `CAP_IFACE` | none | Interface for `capture` |
| `CAP_FILTER` | none | tcpdump filter, for example `not port 8000` |
| `NGFW_FLOW_IDLE` | 15 | Seconds before an unfinished flow is analysed |
| `NGFW_ENCRYPTED_META` | 0 | `1` attaches TLS/QUIC handshake metadata to each captured flow ([ENCRYPTED_TRAFFIC.md](ENCRYPTED_TRAFFIC.md)); captures 1,600 bytes per packet instead of 256 |
| `NGFW_POSTURE_MAX_AGE` | 86400 | Seconds before a device's posture check expires. An expired pass counts as non-compliant |
| `NGFW_DETECTOR` | auto | `flow`: the model for real traffic. `ensemble`: the demo model, for simulated traffic only. `auto` uses `flow` unless `SIM_AUTOSTART=1` |
| `NGFW_BACKUP_EVERY_H` | 0 | Hours between scheduled backups. `0` turns them off. The setup tool sets `24`, except for the demo |
| `NGFW_BACKUP_KEEP` | 7 | How many scheduled backups to keep. Manual backups are never deleted |
| `NGFW_MIN_FREE_MB` | 200 | Free disk space below which readiness fails |
| `NGFW_TLS_CERT_FILE` | | A PEM certificate to watch, if Caddy does not manage it. Warns 21 days before it expires. Readiness fails if it has expired, is not valid yet or cannot be read |
| `NGFW_NFQUEUE` | 0 | NFQUEUE number |
| `NGFW_API_KEY` | created for the built-in sensor | Key for separate sensors and tools |
| `NGFW_INLINE_ML_POST` | set automatically | Where a sensor sends flows |

## Sign-in and security

| Setting | Default | What it does |
|---|---|---|
| `JWT_SECRET` | random at each start | Signs sessions. **Required in `prod`** (32+ characters) unless you use OIDC |
| `JWT_SECRET_PREVIOUS` | none | The old secret, during a change |
| `NGFW_AUDIT_KEY` | none | Protects the audit log. **Required in `prod`.** Back it up separately. Changing it makes older records unverifiable |
| `BOOTSTRAP_ADMIN` | none | `user:password`, used only if that user does not exist. Prefer `create-user`, which keeps passwords out of the environment |
| `NGFW_SESSION_TTL` | 28800 | Longest session, in seconds |
| `NGFW_SESSION_IDLE` | 1800 | Sign out after this many idle seconds |
| `NGFW_MAX_SESSIONS` | 10 | Sessions for each user. Signing in again ends the oldest |
| `NGFW_REQUIRE_MFA` | off (setup: `admin`, except for the demo) | Who must use two-step sign-in: `off`, `admin` or `all`. Until they set it up, they can do nothing else. Any other value is refused at startup. API keys and OIDC do not use it |
| `NGFW_MFA_KEY` | none | Encrypts two-step secrets (32+ characters, different from the other secrets). Setup creates it. **Back it up separately.** If it is lost or changed, app codes stop working, but recovery codes and `reset-mfa` still work |
| `NGFW_COOKIE_SECURE` | 1 in `prod` | `1` sends the cookie only over HTTPS |
| `AUTH_DISABLED` | 0 | Turns sign-in **off**. Refused in `prod` and when enforcing |
| `CORS_ORIGINS` | none | Other websites allowed to call the API. `*` is ignored |
| `FORWARDED_ALLOW_IPS` | 127.0.0.1 | Your HTTPS proxy's address. Never use `*` unless only the proxy can connect |
| `NGFW_METRICS_TOKEN` | none | Lets Prometheus read `/metrics` (16+ characters) |
| `NGFW_PEP_TOKEN` | none | Shared secret with Envoy (16+ characters) |
| `NGFW_MAX_BODY` | 8388608 | Largest request, in bytes |
| `NGFW_MAX_INFLIGHT` | 64 | Flow requests handled at once; more get a 503 |
| `OIDC_JWKS_URL` | none | HTTPS address of your sign-in provider's keys. OIDC tokens work with the API, but **the console has no OIDC sign-in page** |
| `OIDC_ISSUER` | none | Required with OIDC |
| `OIDC_AUDIENCE` | none | Required with OIDC |
| `OIDC_ROLE_CLAIM` | role | Claim that holds the role |
| `PSEUDONYM_KEY` | none | Secret for pseudonymised exports (16+ characters) |

## Integrations (off unless set)

| Setting | Default | What it does |
|---|---|---|
| `SPLUNK_HEC_URL` | none | Splunk HTTP Event Collector, for example `https://splunk:8088`. Alerts and audit events are sent in batches |
| `SPLUNK_HEC_TOKEN` | none | HEC token. Keep it in the secrets file, not in a compose file |
| `SPLUNK_HEC_INDEX` | the token's default | Splunk index |
| `SPLUNK_SOURCETYPE` | cognisecure:ngfw | Splunk source type |
| `ELASTIC_URL` | none | Elasticsearch address, for example `https://elk:9200`. Uses the `_bulk` API. An older `.../<index>/_doc` address still works. The full event is in `event.original`; selected fields are under `cognisecure.*` |
| `ELASTIC_API_KEY` | none | Encoded API key. Give it only `create_doc`, `create_index` and `auto_configure` on `cognisecure-*` |
| `ELASTIC_INDEX` | cognisecure-events | Index or data stream. Fields follow the Elastic Common Schema where one exists |
| `SENTINEL_DCE_URL` | none | Microsoft Sentinel through the Azure Monitor Logs Ingestion API: the data collection endpoint, for example `https://<name>.<region>.ingest.monitor.azure.com`. Not tested against Azure; see [PROPOSAL_PLATFORM.md](PROPOSAL_PLATFORM.md) |
| `SENTINEL_DCR_ID` | none | Immutable ID of the data collection rule (`dcr-...`). [deploy/sentinel](../deploy/sentinel/README.md) has the table and rule |
| `SENTINEL_STREAM` | Custom-CogniSecure_CL | Stream declared in the data collection rule |
| `AZURE_TENANT_ID` | none | Microsoft Entra tenant of the application that sends logs |
| `AZURE_CLIENT_ID` | none | Application (client) ID. Give it only the *Monitoring Metrics Publisher* role on the rule |
| `AZURE_CLIENT_SECRET` | none | Application secret. Keep it in the secrets file |
| `AZURE_AUTHORITY_HOST` | https://login.microsoftonline.com | Sign-in authority. Change it only for a national cloud |
| `SENTINEL_WORKSPACE_ID` | none | Legacy: Log Analytics HTTP Data Collector API, which Microsoft retired. Used only when `SENTINEL_DCE_URL` is not set |
| `SENTINEL_SHARED_KEY` | none | Legacy workspace key, with `SENTINEL_WORKSPACE_ID` |
| `SIEM_CA_FILE` | none | Extra certificate authority (PEM) for SIEM connections, for a private CA. Certificates are still checked, and redirects are refused. Checks are strict (RFC 5280): the CA needs a key-usage extension and the server certificate key identifiers. The CA that Elasticsearch 8 generates for itself fails this; use a proper CA (see `scripts/siem_lab.sh`) |
| `ALERT_WEBHOOK_URL` | none | Receives high and critical events |
| `INTEL_STATIC` | none | JSON file of known-bad addresses |
| `TAXII_URL` | none | TAXII server (also install `taxii2-client`, which the image does not include) |
| `TAXII_COLLECTION` | none | Collection |
| `TAXII_USER` | none | User |
| `TAXII_PASS` | none | Password |
| `MISP_URL` | none | MISP server |
| `MISP_KEY` | none | MISP key |

## Not working: do not rely on these

| Setting | Default | What it does |
|---|---|---|
| `NGFW_BUS` | none | Flow queue. Nothing publishes to it |
| `WORKER_ONNX` | none | Experimental worker |
| `WORKER_GNN` | none | Experimental worker |
| `JIRA_URL` | none | `ngfw/integrations/connectors.py` is not connected to the product |
| `JIRA_PROJECT` | none | `ngfw/integrations/connectors.py` is not connected to the product |
| `JIRA_TOKEN` | none | `ngfw/integrations/connectors.py` is not connected to the product |
| `SERVICENOW_URL` | none | `ngfw/integrations/connectors.py` is not connected to the product |
| `SERVICENOW_TOKEN` | none | `ngfw/integrations/connectors.py` is not connected to the product |
| `THEHIVE_URL` | none | `ngfw/integrations/connectors.py` is not connected to the product |
| `THEHIVE_KEY` | none | `ngfw/integrations/connectors.py` is not connected to the product |
| `SLACK_WEBHOOK_URL` | none | `ngfw/integrations/connectors.py` is not connected to the product |
| `PUBLIC_API_URL` | none | `ngfw/integrations/connectors.py` is not connected to the product |
