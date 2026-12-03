# Encrypted traffic analysis (TLS and QUIC, without decryption)

CogniSecure can judge encrypted connections from what they show in the clear: the TLS handshake, the
QUIC long header, and the sizes and timing of packets. It never decrypts anything and never sees the
content. This implements the proposal's encrypted-traffic objective. The evaluation was planned and
committed before any test data existed
([plan](EXPERIMENTAL_METHODOLOGY.md#encrypted-traffic-planned-before-any-of-its-test-data-was-recorded)),
and every result below is reported, including misses.

**Headline** (8 lab test sessions, 7 attack tools that no detector had seen, attackers on their own
addresses):

| Measure | Result |
|---|---|
| Attack flows flagged, mean over tools | **84.1%** (pooled over flows 93.9%) |
| Attack runs caught (at least one flow flagged) | **21 of 24**; all 3 misses are the curl beacon |
| False alarms, normal encrypted flows in the lab test sessions | **0.29%** (13 of 4,473; 95% interval 0.17-0.50%) |
| False alarms, CTU-Normal-27 (real 2017 web traffic) | **0.14%** (9 of 6,339; 0.075-0.27%); **0%** (0 of 4,665; at most 0.082%) after a 25% warm-up |
| Precision if 1 flow in 1,000 were an attack (lab test + CTU-27 false alarms) | **29%** |
| Mean recall **without** the fingerprint detector (post-hoc) | **36.6%** |

The last row matters most for judging this honestly: in the lab, most of the detection comes from the
fact that attack programs use TLS libraries that normal users there do not. On a real network with many
browsers and applications that advantage is much smaller.

![Encrypted-traffic results](../artifacts/experiments/encrypted/fig_encrypted.png)

## What is read, and what is not

`ngfw/dataplane/tls_meta.py` (standard library only) reads, from the first packets of each flow:

| Source | Fields |
|---|---|
| TLS ClientHello | offered versions, cipher-suite count, extension list, ALPN, **length** of the server name (never the name), supported and key-share groups, session-ID length, PSK and ECH present; a JA4-format and a JA3 fingerprint |
| TLS ServerHello | chosen version and cipher, extensions, HelloRetryRequest |
| QUIC long header | version (IETF, draft, Google), connection-ID lengths, token length, Initial packet sizes |
| Every flow | payload bytes, packets and gaps in each direction, first 8 packet sizes, handshake time |

**Not analysed:** any payload after the handshake, certificates (in TLS 1.3 they are encrypted), HTTP
content, and the server name itself (only its length is kept, for privacy). QUIC Initial packets are
protected with keys anyone could derive from the header; the module deliberately does not do that, so
nothing is decrypted, and so QUIC gives no ClientHello fingerprint.

**Limits that follow from the design**

- **ECH** (Encrypted Client Hello) hides the real server name and most extensions inside an encrypted
  inner hello. Only the outer hello is fingerprinted; ECH is detected and reported (`ech: true`).
  No capture used here contains ECH.
- **QUIC** shows only its header in the clear. The QUIC "fingerprint" is the version, ID lengths and
  Initial size: coarse, and the same for every client of one QUIC library.
- **Reordering.** A ClientHello larger than one packet (common with post-quantum key shares) is joined
  from the first client segments **in arrival order**. If its segments arrive out of order, the flow
  gets no metadata and is not analysed. In the lab, with added jitter, this happened to **28% of normal
  TLS connections** in the test sessions (1,712 of 6,089) and to **62% of the curl beacon's**
  (56 of 91), which is the main reason the curl beacon was missed (see below).
  Wireshark with its default settings does not reassemble these either. Reassembling by TCP
  sequence number would fix it, but it needs sequence numbers that the packet record does not keep.
  It is a known limitation, left unchanged after the test.
- Capture must keep 1,600 bytes per packet (`NGFW_ENCRYPTED_META=1` does this for live capture); the
  default 256 bytes cuts most ClientHellos.

## How it is used

- `FlowTracker(encrypted_meta=True)` and `observe(packet, payload)` attach an `encrypted` record to each
  TLS or QUIC flow. PCAP import: `ngfw.capture.pcap_flows.extract(..., encrypted_meta=True)`. Live:
  `NGFW_ENCRYPTED_META=1`. It is off by default and changes no existing flow feature.
- `ngfw/models/encrypted.py` judges flows with four detectors, each fitted or set on **normal
  traffic only**: a fingerprint not seen before (on the network, or from this client); regular
  "beacon" connections; much more data sent than received; and an Isolation Forest on sizes, timing and
  handshake fields. A flow is anomalous if any fires, with an advisory category (C2, EXFILTRATION,
  UNKNOWN_CLIENT, ANOMALOUS).
- It is separate from the shipped flow model, which is unchanged, and it **never blocks**. AI blocking
  stays off.

## Results

All numbers come from `artifacts/experiments/encrypted/results.json` (`scripts/encrypted_eval.py`).

### Attack tools (separate view: each attacker has its own address)

| Tool | Label | Flows | Flagged (95% interval) | What caught it | Runs caught |
|---|---|---:|---|---|---|
| `tls_scan_nmap` | tool | 189 | 100% (98.0-100) | fingerprint | 3/3 |
| `py_tls_legacy` | tool | 47 | 100% (92.4-100) | fingerprint | 3/3 |
| `tls_exfil_slow_py` | exfiltration | 144 | 100% (97.4-100) | fingerprint (volume rule: 0%) | 3/3 |
| `tls_beacon_py` | C2 | 62 | 100% (94.2-100) | fingerprint; beacon rule 40% | 4/4 |
| `quic_beacon` | C2 | 127 | 99.2% (95.7-99.9) | anomaly model 90%, beacon rule 78% | 4/4 |
| `https_exfil_curl` | exfiltration | 31 | 80.6% (63.7-90.8) | volume rule | 3/3 |
| `tls_beacon_curl` | C2 | 35 | **8.6%** (3.0-22.4) | beacon rule, once | **1/4** |

By label (mean over tools): C2 69.3%, exfiltration 90.3%, unusual tools 100%. Time to first alert was
under 4 s for every caught run except `https_exfil_curl` (8-37 s, after enough data) and the one caught
curl beacon run (119 s).

**The misses, explained.** `tls_beacon_curl` uses curl, the same program as the lab's normal users, so
by design only its timing can give it away (stated in the plan). But 62% of its connections lost their
handshake metadata to reordering (above). The analysed ones were too few and too irregular to form a
beacon series. `https_exfil_curl`'s first uploads are missed until 5 MB has gone to one server.
`tls_exfil_slow_py` stays under the volume rule on purpose and was caught only by its fingerprint.

**Categories** are advisory and often wrong: beacons from Python were labelled UNKNOWN_CLIENT more often
than C2 (60% of flagged flows), and slow exfiltration was never labelled EXFILTRATION.

**Without the fingerprint detector** (post-hoc diagnostic, `artifacts/experiments/encrypted/without-fingerprint.json`):
mean recall 36.6%; `tls_scan_nmap` and `py_tls_legacy` 0%, `tls_exfil_slow_py` 27%, `tls_beacon_py` 40%,
while `quic_beacon` (99%), `https_exfil_curl` (81%) and `tls_beacon_curl` (9%) do not change.

### Shared view (attacker on a normal user's address, as a compromised computer)

Mean recall 89.4% and runs caught 23 of 24 (the curl beacon is now also flagged as `new_client` in 37% of
its flows: a fingerprint not seen before from the normal user's address it was given). But normal flows of those users get swept into the attacker's
beacon and volume windows: **false alarms on lab normal flows rise to 0.60%** (27 of 4,473; 0.42-0.88%),
and precision at 1 in 1,000 (with CTU-27) falls to 21%.

### False alarms

| Normal encrypted flows | Flows | Flagged | Rate (95% interval) | Which detectors |
|---|---:|---:|---|---|
| Lab test sessions (separate view) | 4,473 | 13 | 0.29% (0.17-0.50%) | anomaly 12, beacon 1 |
| CTU-Normal-27, frozen baseline | 6,339 | 9 | 0.14% (0.075-0.27%) | fingerprint 8, beacon 1 |
| CTU-Normal-27, after 25% warm-up | 4,665 | 0 | 0% (0-0.082%) | none |
| *In-sample:* lab train | 4,122 | 19 | 0.46% | beacon 10, anomaly 9 |
| *In-sample:* lab calibrate | 1,312 | 8 | 0.61% | beacon 6, anomaly 2 |
| *In-sample:* CTU-Normal-20 | 2,428 | 0 | 0% | none |

The beacon rule's normal-traffic alarms are users who happened to reach one server at fairly regular
gaps. The CTU fingerprint alarms are a different 2017 Windows host's clients that the baseline had not
seen; after learning a quarter of that capture, none remain.

**Precision at 1 flow in 1,000:** 29% with lab test and CTU-27 false alarms pooled, 22% on the lab
alone, 37% on CTU-27 alone. On CTU-27 after warm-up, at the upper end of its interval (0.082%), it would
be about 50%. So most alerts would still be false at realistic attack rates; this module supports an
analyst and does not justify blocking.

### Parser checked against Wireshark

JA4 and JA3 were compared with Wireshark 4.4.19's own implementation on every ClientHello both parsers
read completely: **all agreed** on 14,102 hellos in the normal lab captures and both CTU captures
(`artifacts/experiments/encrypted/fingerprint-check-dev.json`). In the test captures 4,880 of 4,883
agreed (`artifacts/experiments/encrypted/fingerprint-check-test.json`). **The 3 that differ are a parser
bug:** one nmap scan hello per run offers 71 cipher suites, and the parser keeps at most 64 entries per
list (`MAX_LIST`), so its cipher count and hashes are wrong. It changes no result here (that hello is
an unknown fingerprint either way), and it was found on test data, so it is left as it is and listed as
a known issue: the cipher list should keep up to the TLS limit. Unit tests (`tests/unit/test_tls_meta.py`)
check real OpenSSL handshakes, segment and record splits, GREASE, QUIC v1/v2/Google headers, and 6,000
mutated inputs (truncated, flipped lengths, inserted and removed bytes) without an exception.

## What this does and does not show

- It works without decryption: client fingerprints and timing separate several kinds of malicious
  encrypted traffic from normal traffic in this lab, at false-alarm rates of 0.14-0.29% per flow.
- The lab has very few TLS programs. Fingerprint novelty is far easier there than on a real network;
  malware that uses the system's normal TLS library or a browser (like the curl attacks here) must be
  found by behaviour, and here that worked for QUIC beaconing and bulk upload but not for the curl beacon.
- The CTU captures are from 2017: TLS 1.2 only, no TLS 1.3, no QUIC at all (no UDP port 443), no ECH,
  no attacks. They measure false alarms on one real host, not detection.
- One lab network and one CTU host cannot stand for other networks. No result here meets the project's
  requirements for automatic blocking.

## Reproducing

```bash
python3 scripts/traffic_sessions.py ../CogniSecure-datasets/lab-enc --encrypted normal --parallel 1
```

```bash
python3 scripts/traffic_sessions.py ../CogniSecure-datasets/lab-enc --encrypted test --parallel 1
```

```bash
python3 scripts/encrypted_eval.py extract
```

```bash
python3 scripts/encrypted_eval.py evaluate
```

```bash
python3 scripts/encrypted_eval.py diagnose
```

```bash
python3 scripts/encrypted_figure.py artifacts/experiments/encrypted/fig_encrypted.png
```

Lab traffic depends on timing, so new recordings are similar but not identical. The Wireshark check
(`scripts/compare_tls_fingerprints.py`) needs a Docker image with tshark 4.2 or later named `cs-tshark`.
