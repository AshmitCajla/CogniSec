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
| Flow tracker | `ngfw/dataplane/flowtracker.py` | Builds flows and decides which side started each connection |
| Pipeline | `ngfw/firewall/pipeline.py` | Makes decisions and records the real outcome |
| Enforcer | `ngfw/firewall/enforcer.py`, `nft.py` | Validates rules and reconciles them with the kernel |
| Safety controller | `ngfw/soar/safety.py` | Modes, guardrails and approvals for all automation |
| State | `ngfw/state/store.py` | SQLite, Redis or memory |
| Audit log | `ngfw/audit.py` | Hash-chained, keyed log |
| API and security | `ngfw/api/`, `ngfw/security/` | Deny-by-default access, sessions and limits |

## How a flow is judged

1. **Trusted source:** allowed without checks.
2. **Block or isolate rule:** recorded as a match.
3. **Protections:** scans, floods and brute force, based on rates. These run even if the AI fails.
4. **AI:** CNN, LSTM, Transformer, graph network and autoencoder results are combined by a meta-learner,
   and a response policy suggests an action. Encrypted flows get an extra metadata-only verdict.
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

**AI recommends and people decide.** The model is trained on synthetic traffic, so its verdicts need
approval unless an operator turns on `NGFW_ML_ENFORCE`.

**Fail open for unknown traffic.** NFQUEUE uses `bypass`, so a crash does not cut the network. Existing
blocks stay in the kernel. See [what happens when something fails](NETWORK_DEPLOYMENT.md#what-happens-when-something-fails).

**Do not guess who started a connection.** A server's SYN-ACK, late packets after a close, and
connections joined partway through are never treated as the server starting an attack. The cost is that
some attacks without a SYN, such as ACK scans of high ports, are not checked. UDP has no equivalent, so
the first packet seen is treated as the start.

## Data

SQLite format 1 has two tables: `kv` (with namespace and expiry) and `ctr` (counters). Files can be read
only by their owner. The device inventory, live events, charts, response history and tickets are kept in
memory and lost on restart.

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
