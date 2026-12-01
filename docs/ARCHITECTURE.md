# Architecture

```
packets ─► sensor (tcpdump or NFQUEUE) ─► flow tracker ─┐
collectors and PCAP files ──────────────────────────────┴─► API ─► decision pipeline
                                                                        │
  console ◄─► API                             safety gate ◄─────────────┤
                                                   │                    ▼
                                            rules (desired state)   audit log, SIEM
                                                   ▼
                                   nftables transaction ─► read back ─► "enforced"
```

| Part | Where | Job |
|---|---|---|
| Supervisor | `ngfw/dataplane/supervisor.py` | Runs the API and sensor. If one stops, both stop |
| Sensors | `ngfw/capture/live.py`, `ngfw/dataplane/nfqueue.py` | Passive or inline traffic source |
| Packet parser | `ngfw/dataplane/packet.py` | Reads packets and capture files. Standard library only. Checks every length |
| Sender | `ngfw/dataplane/sender.py` | Sends flows and decisions to the API in the background, so packets never wait. Retries, and counts anything it loses |
| Flow tracker | `ngfw/dataplane/flowtracker.py` | The only flow extractor, used for live traffic, captures and training. Decides which side started each connection and how it ended |
| Features | `ngfw/data/features.py` | The flow model's inputs, calculated the same way everywhere |
| Pipeline | `ngfw/firewall/pipeline.py` | Makes decisions and records the real outcome |
| Protection rules | `ngfw/firewall/protections.py` | Finds scans, floods, brute force and DNS tunnels from how connections turned out |
| States | `ngfw/firewall/states.py` | Defines every state and valid change, and records what changed |
| Maintenance | `ngfw/maintenance.py` | Scheduled backups, and checks of disk space and certificates |
| Enforcer | `ngfw/firewall/enforcer.py`, `nft.py` | Validates rules and reconciles them with the kernel |
| Responses | `ngfw/soar/playbooks.py` | Runs playbooks, and records what each step really did and how to undo it |
| Two-step sign-in | `ngfw/security/mfa.py` | Codes, recovery codes and encrypted secrets |
| Outgoing requests | `ngfw/outbound.py` | The only way to send credentials to other services. Refuses redirects |
| Safety controller | `ngfw/soar/safety.py` | Modes, guardrails and approvals for all automation |
| State | `ngfw/state/store.py` | SQLite, Redis or memory |
| Audit log | `ngfw/audit.py` | Hash-chained, keyed log |
| API and security | `ngfw/api/`, `ngfw/security/` | Deny-by-default access, sessions and limits |

## How a flow is judged

1. **Trusted source:** allowed without checks.
2. **Block or isolate rule:** recorded as a match.
3. **Protections:** these run even if the AI fails. Inline mode also follows live handshakes, so it can stop a
   scan or flood before the flows finish. The API applies the slower rules to finished flows.
4. **AI:** real deployments use one small **flow model** (`ngfw/models/flow_engine.py`), chosen by
   [experiment](AI_MODEL_VALIDATION.md). A fixed policy based on its score suggests an action. The older
   five-part ensemble and its learned response policy are used only with the demo's simulated traffic.
5. **Segmentation, behaviour risk and threat intelligence.**
6. **Safety gate,** then the kernel, then the audit log.

Flows are processed in order, one batch at a time, because detectors and the graph model share recent
context. This limits throughput.

## Key decisions

**Reconcile the whole rule set, not single rules.** Each change rebuilds CogniSecure's chains in **one
nftables transaction**, then reads them back. Adding, removing, expiry, restart and drift repair all use
this path, so there are no orphaned or duplicate rules. CogniSecure changes only its own
`inet cognisecure` table. The cost grows with the number of rules: about 67 ms per change with 1,000
rules on the test machine.

**Never build commands from text.** Addresses are parsed into network objects before anything is rendered.
Rules that match everything are refused. Management networks and, in host mode, loopback are accepted
first.

**Desired state and real state are separate.** A rule is *enforced* only after the kernel confirms it. If
an operator's change fails, it is undone and reported. If an automated rule fails, it is kept, marked
*failed* and retried every 2 seconds.

**If the database fails, keep the last known rules.** They stay enforced, new ones apply on that node,
and both are saved when the database returns. Zero Trust decisions instead **fail**, because deciding
with outdated trust is unsafe.

**Judge outcomes, not first packets.** Version 1.2 counted every new connection as a possible scan probe in
inline mode, so it blocked ordinary browsing. A handshake now counts against its source only if it is
refused, unanswered or never finished. One exception: if one source has 15 or more ports on *one host*
failed or unresolved at once, that is treated as a scan immediately.

**Rule maintenance does not wait for the AI.** Expiry, the emergency stop and kernel repair do not use the
lock held during traffic analysis. A stuck model makes readiness fail but cannot keep an expired block.

**Keep audit records when the disk is full.** Records wait in memory, in order, and readiness fails. If any
are lost, the log records how many.

**AI recommends and people decide.** AI verdicts need approval, and cannot end sessions, unless an operator
turns on `NGFW_ML_ENFORCE`.

**Fail open for unknown traffic.** NFQUEUE uses `bypass`, so a crash does not cut the network. Existing
blocks stay in the kernel. See [what happens when something fails](NETWORK_DEPLOYMENT.md#what-happens-when-something-fails).

**Do not guess who started a connection.** A server's SYN-ACK, late packets after a close, and
connections joined partway through are never treated as the server starting an attack. The cost is that
some attacks without a SYN, such as ACK scans of high ports, are not checked. (FIN, NULL and Xmas scans are.) UDP has no equivalent, so
the first packet seen is treated as the start.

**Limit inspection, not traffic.** If NFQUEUE fills up, the kernel drops packets, even with `bypass`. So the
kernel sends only a limited number of packets for inspection. The rest pass, are counted and raise an
alert. Blocks come first, so they still apply to every packet. While overloaded, missing packets are never
counted against anyone. Unfinished flows are marked as partial, and the rules and AI do not judge them.

**Sensors also report unfinished activity.** Idle connections (Slowloris), ICMP requests and impossible TCP flags do
not show up in finished flows. Sensors report them every few seconds, and the API decides what they mean. Replies never
count, because a victim sends those.

**A response is only as complete as its least complete step.** Each step has a clear result. If a step fails partway, its own new
rules are undone. Undo never removes rules that already existed, and waits for the kernel to confirm.

## Data

SQLite format 2 has two tables: `kv` (with namespace and expiry) and `ctr` (counters). Format 2 adds an index on
expiry times. Upgrades copy the database first, then run in one transaction. Newer formats are refused. Files can be read
only by their owner. Responses that change something, tickets and undo information are kept for 30 days. The
device inventory, live events and charts are kept in memory and lost on restart.

The audit log is one keyed chain across several files. Each new file starts with a chained record that gives its number and
how many records came before it. The `.head` file holds the last record's hash and the total count.

## Scaling

**CogniSecure runs on one node.** The worker in `ngfw/serving/worker.py` reads flows from Redis, but
**nothing publishes flows to it**, so adding workers adds no capacity. A working version needs each
source's flows sent to one worker, results returned to the console, and an audit log that supports many
hosts. Two nodes sharing Redis did share rules, expiry and approvals in a manual test, but this is not a
high-availability design.

## Other components

Federated learning, offline reinforcement learning, the model registry and XDP are research code. They
are not part of the running product. Existing tests cover some of them, but they were not reviewed line
by line.
