# CogniSecure – System Architecture

## 1. Data flow

```mermaid
flowchart TD
    subgraph Sources
      A1[Network traffic<br/>pcap / NetFlow / Zeek] --> X[Flow extractor<br/>ngfw/capture/pcap_flows.py]
      A2[Traffic simulator<br/>ngfw/simulator.py]
      A3[Identity & access requests]
    end
    X --> P
    A2 --> P
    P[Pipeline<br/>ngfw/firewall/pipeline.py] --> R{Rule fast path<br/>Enforcer.check}
    R -- matched BLOCK/ISOLATE --> D1[Drop + log]
    R -- no match --> SEG[Micro-segmentation<br/>PDP.path_allowed]
    SEG --> AI
    subgraph AI[AI detection engine – ngfw/models]
      CNN[1-D CNN] --> META
      LSTM[Bi-LSTM] --> META
      TR[Transformer] --> META
      GNN[E-GraphSAGE] --> META
      AE[Autoencoder] --> META
      META[Stacking meta-learner<br/>+ calibrated threshold]
      ENC[Encrypted-traffic CNN-LSTM<br/>TLS 1.3 / QUIC metadata]
    end
    AI --> UEBA[UEBA risk scoring<br/>ngfw/zerotrust/ueba.py]
    UEBA --> RL[DQN response policy<br/>ngfw/rl/agent.py]
    RL -- BLOCK --> SOAR[SOAR playbooks<br/>ngfw/soar/playbooks.py]
    RL -- RATE_LIMIT --> FW
    SOAR --> FW[Firewall rule table / nftables<br/>ngfw/firewall/enforcer.py]
    SOAR --> PDP[Zero Trust PDP<br/>revoke sessions & JIT]
    AI --> XAI[XAI occlusion attribution<br/>ngfw/xai/explain.py]
    XAI --> AUD[Hash-chained audit log<br/>ngfw/audit.py]
    XAI --> SIEM[Splunk / ELK / Sentinel / webhook]
    AUD --> API[FastAPI + WebSocket<br/>ngfw/api/server.py]
    API --> UI[React + D3 SOC dashboard]
    A3 --> PDP
```

## 2. Why each model is in the ensemble

| Member | Input view | What it catches that the others miss |
|---|---|---|
| 1-D CNN | first 32 packets (size, IAT) + flow stats | local packet-train motifs (SYN floods, scan probes) |
| Bi-LSTM | same sequence | temporal ordering, request/response rhythm (brute force) |
| Transformer | packet tokens + a [FLOW] token | long-range dependencies, context across the whole flow |
| E-GraphSAGE | host graph of the recent window; flows are edges | fan-in (DDoS), fan-out (scans), shared C2 infrastructure |
| Autoencoder | flow stats, trained on benign only | deviation from normal → zero-day `ANOMALY` override |
| Meta-learner | log-probs of every member + AE score | learns which member to trust per class; fitted on a split the members never saw |

## 3. Zero Trust decision order (PDP)

1. RBAC entitlement → 2. JEA action scope → 3. JIT grant (jit-only resources; also the only path above a role's clearance) → 4. device posture → 5. micro-segmentation path → 6. UEBA risk vs sensitivity thresholds → ALLOW (with TTL) / STEP_UP (MFA) / DENY. Sessions are re-evaluated continuously and revoked when risk crosses the deny threshold or when a SOAR playbook revokes the identity.

## 4. Response policy (DRL)

The DQN observes 16 features (9 class probabilities, threat score, anomaly score, user risk, asset criticality, encrypted flag, prior alerts from the source, rate-limited flag) and chooses ALLOW / MONITOR / RATE_LIMIT / BLOCK. Episodes are per-source flow streams; a BLOCK ends the episode and is credited or penalised for every *future* flow of that source, so the agent learns the cost of false-positive blocks on critical assets versus the value of early containment. A guard-rail never lets it hard-block a flow the detector calls benign.

## 5. Scaling notes (production path)

* State (rules, UEBA profiles, sessions) is in-process for the prototype. For >1 replica move it to Redis and run the detector as a stateless service behind the flow collector.
* The nftables backend renders real rules; for line-rate enforcement pair it with XDP/eBPF or DPDK and let the AI tier program the fast path asynchronously.
* The federated module (`ngfw/federated`) is a simulation of the aggregation protocol; a real deployment would run each node's `local_train` in its own site and exchange masked updates over mTLS.
