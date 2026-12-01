# Dataset methodology

How the flow model's data is made. The experiment design is in
[EXPERIMENTAL_METHODOLOGY.md](EXPERIMENTAL_METHODOLOGY.md).

## Why v1.2.0's data could not work

| Problem | Evidence |
|---|---|
| **The labels leaked into the features.** The generator set TCP flags and ports from the class name | No normal flow used port 80. A shallow decision tree given only TLS features found 97% of synthetic attacks, with 38% false alarms |
| **Live capture never fills in some features.** It does not record TLS details, but every synthetic port-443 flow has them | All 16 ordinary connections tested without TLS details were flagged |
| **Unrecognised dataset labels became `BENIGN`** | Reproduced with four unmapped labels |
| **The same feature meant different things in each source** | See the table below |

The scripts and output are in [research/evidence/v1.2.0-baseline](research/evidence/v1.2.0-baseline).

## Rules

1. **One extractor.** Training, live capture, inline mode and PCAP import all use `FlowTracker` and
   `FeatureBuilder`. Flows are processed in the order a live sensor reports them, with the same 15 s timeout.
2. **Labels come from who sent the traffic,** as recorded in the session manifest: the source address and
   time of each tool. They never come from how the traffic looks. Flows that match no entry are left out
   and counted. They are never assumed to be normal. If a tool has no matching flows, the build stops.
3. **Whole captures are split,** never single flows. This is checked when data is built and when it is loaded.
   The same file cannot be added twice, and held-out tools are refused outside `test`.
4. **Duplicates.** Identical rows are removed within `train`. Rows in later splits that match a training
   row are kept and marked, because repeated simple flows (such as failed connections) are normal. Results
   are given with and without them. Rows with the same features but different labels are counted: they show
   what no model can tell apart.
5. **Class imbalance** is handled with class weights and a limit of 600 flows for each tool in each session,
   in training only. No artificial samples are created, and test splits are never rebalanced.
6. **Missing or non-finite values** become 0 (or a large cap for positive infinity), the same way in
   training and live use. Public datasets with an unknown label, or with label columns that disagree, are refused.
7. **Versions.** The dataset's `MANIFEST.json` records the feature version, where each feature comes from, the
   SHA-256 of each input and output, the counts, and each session's network settings. Loading checks the hashes.

## Features

`ngfw/data/features.py` defines every feature and where it comes from (`PROVENANCE`). **Left out on purpose:**
addresses, ports, TCP window sizes, and every size that includes headers. Scanners' packets have unusual
headers, so a model could learn to recognise a tool instead of an attack.

**Remaining risk:** flow timing and the number of packets can still differ between the lab and real
networks. The domain-gap test measures how easily a model can tell them apart.

## Lab traffic (`lab/traffic`, `scripts/traffic_sessions.py`)

28 recorded sessions, in containers with no network. Users, attackers and servers have separate
network namespaces, with IPv4 and IPv6. Delay, jitter and loss are random in each session, and use the
same range for users and attackers, so they cannot give away the label.

| Kind | Tools |
|---|---|
| Normal | Parallel browsing over HTTP and HTTPS, single pages, rate-limited downloads, uploads, DNS (dnsmasq), ping, SSH with keys, connection pools, two-byte health checks, an NTP-like exchange, ordinary failures, steady two-way UDP streams like voice or video calls, and QUIC (aioquic) |
| Attacks in every split | nmap (SYN, connect, UDP and slow scans), hping3 (SYN and UDP floods), ApacheBench (HTTP flood), hydra (SSH), and a base32 DNS tunnel |
| Attacks **only in `test`** | A random-order connect scan, nping (SYN flood), Slowloris, a connection flood, an OpenSSH client loop (brute force), and a hex DNS tunnel |

**Round 3** added ten sessions (`r3test-*`), with seven attack tools that had never been recorded: netcat and nmap FIN
scans, an nping UDP flood, a curl HTTP flood, a Slow POST attack, Paramiko SSH guessing and a base64 DNS tunnel. They also
have idle connections that wait for an answer, and bursts of short SSH commands, as normal traffic. Every tool ran, no
two attacks from the same address overlapped, and no packets were dropped. The curl flood was stopped by its
20-second limit in two sessions. In the normal view, the nping UDP flood made only 6 flows. Earlier test sessions became
development data. The plan is in [EXPERIMENTAL_METHODOLOGY](EXPERIMENTAL_METHODOLOGY.md#round-3-planned-before-any-of-its-test-data-was-recorded).
The dataset ID is `e6555a99213b`, and its manifest has the hash of every capture.

Not covered: web attacks, malware, command and control, data theft and lateral movement. The model
cannot detect these, and must not be described as if it can.

## Public data

| Dataset | Status | Terms |
|---|---|---|
| CTU-Normal-20 (Windows, 282,415,864 bytes, SHA-256 `c78a0072…`) | Used in `train` | Stratosphere Laboratory: no permission needed if cited |
| CTU-Normal-27 (Kali Linux, 444,866,158 bytes, SHA-256 `41573eaf…`) | Used in `external_test` only, **in all three rounds, so it is no longer unseen** | Same |
| UNSW-NB15 | **BLOCKED.** The owner approved the download, but the environment's security review refused the automated method. The owner can download the files in a browser | Free for academic research. Commercial use needs the authors' agreement. (The UNSWorks page says commercial use is prohibited.) |
| CIC-IDS2017 | **BLOCKED.** Its form asks for personal details that only the owner should provide. It was not bypassed | Public for researchers; citation requested |
| CSE-CIC-IDS2018 | **NOT VERIFIED.** Its terms and download were not checked | Check them first |

None of this data is in the repository or the release ZIP. Cite the captures as: *Stratosphere. (2015).
Stratosphere Laboratory Datasets. https://www.stratosphereips.org/datasets-overview*. Sources:
[Stratosphere FAQ](https://www.stratosphereips.org/datasets-faq),
[UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset),
[CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html).

**Limit of the CTU labels:** the lab describes these as normal captures, and that label is accepted. The
traffic was not checked again, so a few flows could be something else. Any flagged flow counts as a
false alarm.

## Why CSV datasets are not combined with captures

Public CSV files hold flows calculated by other tools, whose fields mean different things:

| Feature | Here | CIC (CICFlowMeter) | UNSW-NB15 |
|---|---|---|---|
| Sizes | Whole IP packet, or payload | Payload, without headers | Depends on the tool (Argus and Bro) |
| Down/up ratio | Bytes | Packets | Not provided |
| Longest packet | Measured | Measured, different size basis | Not provided. The old loader used the *mean* |
| Time between packets | Both directions | Both directions | One value for each direction |
| How the connection ended, recent activity | Measured | Not provided | Some state and count fields, defined differently |

A model trained on these CSV files could not be tested fairly on live traffic. `ngfw/data/loaders.py` still
supports them for separate research, now with strict labels. A fair comparison needs the original PCAP
files, processed by our extractor. The CIC-IDS2017 PCAPs are 7.8–13 GB a day, so they also need more disk space.
