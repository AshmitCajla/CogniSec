# Comparison with an established IDS: Suricata + Emerging Threats Open

CogniSecure was compared with **Suricata 8.0.2** running the free **Emerging Threats (ET) Open** ruleset,
on the same recorded packets: the round-3 and round-4 test sessions and the two CTU-Normal captures.
Everything ran offline (`suricata -r capture.pcap`). No CogniSecure code was changed, and its numbers were
read from the results saved before this comparison existed.

**Headline (round 4, 8 never-recorded tools, 40 runs):**

| Configuration | Runs caught |
|---|---|
| Suricata + ET Open (best configuration) | 5 of 40 (12.5%) |
| CogniSecure rules | 25 of 40 (62.5%) |
| CogniSecure rules + AI | 35 of 40 (87.5%) |

Normal sources alerted, out of 400 normal-source slots:

- Suricata: 50 (40 when its informational signatures are left out).
- CogniSecure rules: 0.

Figure: `Submission_Drafts/figures/fig_baseline.png`. Data: `artifacts/experiments/baseline-suricata/`.
Script: `scripts/baseline_suricata.py`.

## Setup

| | |
|---|---|
| Engine | Docker image `jasonish/suricata:8.0.2`, digest `sha256:8265743d05e2…d3559` (arm64), Suricata 8.0.2 RELEASE |
| Rules | ET Open for Suricata 8.0.2, **version 11347**, tarball sha256 `d48bc836…e48e`, downloaded 2026-12-03. Built with `suricata-update` defaults: 69,609 rules, of which **53,634 are enabled** (ET Open plus Suricata's own protocol/decoder event rules) |
| Config | The image's default `suricata.yaml`, with the changes listed below |
| Captures | `r3test-01..10` and `r4test-01..10` (lab-v2); CTU-Normal-27 and CTU-Normal-20 |

The exact versions are in `artifacts/experiments/baseline-suricata/versions.json`.

Three configurations were run on every capture:

| Name | What changes from the default | Why |
|---|---|---|
| `as_shipped` | Nothing | The out-of-the-box result |
| `fixed_input` | (1) Packets padded with zero bytes back to their original length. (2) `-k none` (no checksum validation) | (1) The lab captures used a 256-byte snap length. Suricata's decoder throws away every truncated packet: 1,138,375 of 2,091,721 packets (54%) on r4test. (2) The capture host's veth offload left checksums unfilled. Both are artifacts of how we recorded, not of the attacks, so this gives Suricata the packets back. Padding keeps the first 256 bytes of each frame exactly. Content past that is zeros, so a signature that looks deeper into a payload cannot match. CogniSecure was evaluated on the same truncated captures |
| `internal` | `fixed_input` plus `EXTERNAL_NET: any` (the commented alternative in the default yaml) | The lab attackers (10.72.0.0/16) are inside the default `HOME_NET` (10.0.0.0/8). Most ET scan and brute-force rules are written `$EXTERNAL_NET -> $HOME_NET`, so they cannot match internal attackers until this is set. This is how Suricata is configured to watch east-west traffic, and it is **Suricata's best configuration here** |

**Matching** is the same as `scripts/replay_rules.py`:

- An attack run is one (session, attacker address) pair; addresses used by two tools in a session are skipped.
- Suricata catches a run if at least one alert has the attacker as its source or destination.
- A normal source counts if it appears in any alert in the same way.
- CogniSecure's model catches a run if at least 5 of the attacker's flows raise an alert
  (`artifacts/experiments/round-4/runs.json`; this is how the 35 of 40 figure was computed).

Each Suricata result is reported three ways:

- **all rules**: every enabled rule.
- **ET**: ET Open signatures only, leaving out Suricata's own `SURICATA …` decoder, stream and protocol event rules.
- **ET threat**: ET Open signatures other than the informational families `ET INFO`, `ET HUNTING`, `ET POLICY` and `GPL ICMP`.

## Results

### Round 4: eight tools never recorded before (r4test-01..10)

| | Never-seen tools (40 runs) | Known tools (30 runs) | Normal sources alerted (of 400) |
|---|---|---|---|
| Suricata, `as_shipped`, ET | 0 | 0 | 0 |
| Suricata, `fixed_input`, ET | 0 | 0 | 0 |
| **Suricata, `internal`, ET** | **5** | **3** | **50** |
| Suricata, `internal`, ET threat | 5 | 0 | 40 |
| **CogniSecure rules** (`ff8eb46`) | **25** | **30** | **0** |
| CogniSecure model alone (shipped `2fff253d71c0`) | 25 | 30 | not measured per source |
| **CogniSecure rules + AI** | **35** | **30** | 0 from the rules |

Per tool, round 4, Suricata `internal` (ET signatures):

| Tool | Runs | Suricata ET | CogniSecure rules | Rules + AI | Suricata signature |
|---|---|---|---|---|---|
| medusa SSH brute force (new) | 5 | **5** | 5 | 5 | `ET SCAN Potential SSH Scan` |
| ab HTTP flood | 4 | 3 | 4 | 4 | `ET INFO ApacheBenchmark Tool User-Agent Detected` |
| nmap ACK scan (new) | 5 | 0 | 0 | 5 | – |
| TXT DNS tunnel (new) | 5 | 0 | 0 | 5 | – |
| keep-alive HTTP flood (new) | 5 | 0 | 0 | 0 | – |
| nmap Xmas, UDP scan, UDP spray, slow read (new) | 20 | 0 | 20 | 20 | – |
| nmap SYN/UDP/slow, hping SYN/UDP, base32 DNS tunnel | 26 | 0 | 26 | 26 | – |

### Round 3: seven tools new at the time (r3test-01..10)

CogniSecure rules are v2.0.0-rc2 (`artifacts/experiments/rules/v2.0.0-rc2-r3.json`). Model results were
not saved per run for round 3, so only the rules are compared.

| | New tools (40 runs) | Known tools (30 runs) | Normal sources alerted (of 400) |
|---|---|---|---|
| Suricata, `as_shipped` / `fixed_input`, ET | 2 | 0 | 0 |
| **Suricata, `internal`, ET** | **6** | **9** | **43** |
| Suricata, `internal`, ET threat | 4 | 7 | 33 |
| **CogniSecure rules** | **26** | **26** | **0** |

Suricata caught some runs that the CogniSecure rules missed:

- **hydra SSH: Suricata 3 of 3**, CogniSecure rules 1 of 3. Suricata used `ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack` and `Potential SSH Scan`.
- **curl HTTP flood: Suricata 2 of 5**, through curl user-agent signatures. CogniSecure's rules caught 3 of 5, but not necessarily the same runs.
- **nmap UDP scan: Suricata 4 of 4**, because nmap's UDP probes carry a DNS version query and a TFTP read request that old signatures recognise. CogniSecure's rules also caught 4 of 4. In round 4, Suricata caught 0 of 5 nmap UDP runs.

Neither system caught the nping UDP flood or slow POST.

### Real normal traffic (CTU-Normal-27 and CTU-Normal-20)

| | CTU-Normal-27 | CTU-Normal-20 |
|---|---|---|
| Suricata, all rules | 1,179 alerts | 809 alerts |
| Suricata, ET | 23 alerts: 21 `ET INFO STUN Binding Request`, 2 `ET INFO PE EXE or DLL download` | 27 alerts: `ET INFO TLS Handshake Failure` |
| Suricata, ET threat | **0** | **0** |
| CogniSecure rules (v2.0.0-rc2) | **0** decisions | **0** decisions |
| CogniSecure model (shipped) | 3 of 38,303 flows (0.008%) | used in training, not a fair test |

The CTU captures have a full snap length and valid checksums. The three Suricata configurations gave identical
results on them. Most of the "all rules" alerts are Suricata's own stream and protocol event rules.

## Discussion

**Where CogniSecure wins.** The lab attacks are scans, floods, slow requests, brute force and DNS tunnels
from ordinary tools. CogniSecure's rules are built around how connections end: refused or unanswered
probes, many short connections, long-held requests, unusual DNS names. That catches whole classes of
behaviour regardless of the tool. ET Open is a library of signatures, mostly for known exploits, malware
and command-and-control traffic. It has little to say about a SYN flood or a UDP spray from a lab host:

- Even in its best configuration, Suricata caught 5 of 40 runs of the new round-4 tools, against 25 of 40 for CogniSecure's rules and 35 of 40 for rules + AI.
- It alerted on 50 of 400 normal sources, against 0 for CogniSecure's rules.

Those normal-source alerts were curl user agents, normal SSH bursts that trip `Potential SSH Scan`,
connections to PostgreSQL and pings. The round-3 and round-4 sessions deliberately include normal activity that
looks like attacks, and ET's threshold rules cannot tell the two apart.

**Where Suricata wins.**

- It caught every hydra run in round 3, where CogniSecure's rules caught 1 of 3.
- It matched the medusa runs with a long-standing generic rule.
- When it fires, it names the tool or the indicator (ApacheBench, libssh, long NULL DNS request). CogniSecure's alerts describe behaviour, not the tool.
- On real traffic it raised no threat-level alerts.
- The ET ruleset is updated daily by a community and covers thousands of real exploits, malware families and command-and-control protocols. None of those appear in our test data, and CogniSecure has no equivalent coverage. On real internet traffic carrying real exploits, Suricata would find things CogniSecure cannot, and the reverse would hold much less.

**This is not a like-for-like product comparison.** Suricata in this mode is an alert-only IDS. An analyst
reads its alerts, and an `ET INFO` alert is not meant to cause any action. CogniSecure is a gateway that
*acts*. Every block or rate limit, from a rule or the AI, goes to an approval queue in the supervised mode
and is enforced only after approval. That is why its rules are held to zero alerts on normal sources, a
standard an IDS is not designed for. A fair reading is that the two are complementary: Suricata's
signatures for known threats, and CogniSecure's behavioural rules and flow model for attack patterns
from tools no signature names. Suricata can run inline (IPS mode), but that was not tested here.

**ET Open is tuned for real exploits, not lab tools.** Most of the lab tools (nmap scan types, hping, a
Python UDP spray, a TXT-record DNS tunnel) are generic traffic generators with no fixed payload to sign.
A team running Suricata would write local rules or thresholds for them. We did not, because that would
mean tuning the baseline on the test data, which we also refused to do for CogniSecure (see
docs/AI_MODEL_VALIDATION.md). Suricata's commercial ET Pro ruleset was not tested.

**Caveats.**

- **Snap length.** The 256-byte snap length hurts a payload-signature engine more than a flow-based one. Padding restores the packet stream but not the payload past 256 bytes. Some HTTP and DNS signatures could have matched on full captures. Recording the attacks again with a full snap length would settle this, but it is not possible without new sessions.
- **Engine event rules.** With every enabled rule counted, Suricata "catches" 35 of 40 new-tool runs. Those alerts are its own checksum and protocol-anomaly events, caused by the capture artifacts: unfilled checksums, and zero padding that breaks HTTP and TLS parsing. They fired on 106 of the 400 normal-source slots in round 4 and are not detections. They are in `results.json` for completeness.
- **Same matching for both systems.** A run counts as caught if any alert involves the attacker. This is generous to both systems and ignores how many alerts were raised.

## Reproduce

```bash
python scripts/baseline_suricata.py prepare --work /tmp/suricata-work
```

```bash
python scripts/baseline_suricata.py run --work /tmp/suricata-work --lab ../CogniSecure-datasets/lab-v2 --ctu27 ../CogniSecure-datasets/ctu-normal-27/2017_04_30-normal.pcap --ctu20 ../CogniSecure-datasets/ctu-normal-20/2017-04-30_win-normal.pcap
```

```bash
python scripts/baseline_suricata.py compare --lab ../CogniSecure-datasets/lab-v2
```

```bash
python scripts/baseline_suricata.py chart --out ../Submission_Drafts/figures/fig_baseline.png
```

`prepare` downloads the current ET Open, so a later run may get a newer ruleset than version 11347.
`versions.json` records which version was used. The `run` step skips captures whose alert summary
already exists in `artifacts/experiments/baseline-suricata/alerts/`. Each run took 18–150 s on an M-series Mac.
