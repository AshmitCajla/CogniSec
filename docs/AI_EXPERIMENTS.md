# AI experiments

The plan, with every change and its reason, is in [EXPERIMENTAL_METHODOLOGY](EXPERIMENTAL_METHODOLOGY.md).
All numbers come from `artifacts/experiments/`, and the figures are drawn from those files. **Ignore the
round 1 training times,** because the computer slept during that run.

## Why v1.2.0 failed

The synthetic data gave away its labels, and the model depended on TLS details that live capture never
provides. All 16 ordinary connections tested without those details were flagged. On real packets:

| Data | v1.2.0: attacks detected | v1.2.0: false alarms |
|---|---|---|
| Round 1 lab test (34,263 flows) | 78.5% | **64.7%** |
| CTU-Normal-27 | No attacks | **27.2%** |
| CTU-Normal-20 | No attacks | **24.2%** |

In the lab, it detected no Slowloris or DNS tunnel flows. Here the graph model saw up to 512 flows at a
time instead of 128 as in live use, so its results can differ slightly from a live system.

## Round 1: ten models

Dataset `c31542874909`: 185,304 flows from 30 captures. The planned rule chose **logistic regression**.
At 1% false alarms on `select`, every model except the graph network and autoencoder detected every
attack flow, so `select` **could not tell them apart**. Test results, as means over three seeds (one for
logistic regression):

| Model | Known tools | New tools | Lab false alarms | CTU-27 false alarms |
|---|---|---|---|---|
| Logistic regression | 100% | 99.9% | 0.60% | 0.17% |
| MLP | 100% | 99.9% | 0.85% | 0.21% |
| LSTM | 100% | 99.6% | 0.66% | 0.18% |
| Random forest | 100% | 99.0% | 2.25% | 0.22% |
| CNN | 100% | 99.0% | 1.24% | 0.22% |
| Gradient boosting | 100% | 98.8% | 0.88% | 0.19% |
| Five-part deep ensemble | 100% | 98.5% | 1.08% | 0.18% |
| Graph network | 96.3% | 93.4% | 1.49% | 0.09% |
| Transformer | 100% | 88.5% | 0.77% | 0.18% |
| Autoencoder | 90.5% | 87.4% | 0.91% | 0.73% |

**The deep ensemble was not better than logistic regression.** Removing any one part changed its average
recall on `calibrate` by 0.6 points at most. Gradient boosting alone scored the same there. This does not
show that deep learning cannot help, only that it did not help here.

**What mattered (`select`, gradient boosting).** Without recent activity (context), average recall fell from
100% to 79.5%. **Context alone reached 99.9%,** which was the first sign of a shortcut. Removing outcome or
timing features made no difference.

**Feature-level evasion** (more padding, slower traffic or more sources) never reduced average recall below
99.5%. This is **not** evidence of robustness: real attacks were not run, and the shortcut below was more
serious than anything these tests tried.

## The shortcut

In round 1, each attacker's address sent only attacks. These checks were designed **after** the results were
seen. They put each attacker on a normal user's address, changing only the context:

| Attack | Own address | Shared address |
|---|---|---|
| hydra SSH (known) | 100% | **0%** |
| Hex DNS tunnel (new) | 100% | **0%** |
| hping3 UDP flood (known) | 100% | **4.5%** |
| OpenSSH-client brute force (new) | 99.2% | **21.0%** |
| Slowloris (new) | 100% | **29.1%** |
| hping3 SYN flood (known) | 100% | 99.9% |

![Round 1 shortcut](research/figures/3-round-1-shortcut.svg)

It also flagged 32% of the 78 normal flows that had no recent activity. **The round 1 model was not
shipped.**

## Round 2: fixing it, with new test data

The plan was committed (`6dab8f8`) before eight new sessions were recorded. Training added views with
shared addresses and with no context (dataset `93173955a7e7`). On `select`, the average recall over all
views and tools was:

| Model | Average |
|---|---|
| **Gradient boosting (chosen)** | **0.956** |
| Logistic regression | 0.894 |
| Random forest (three seeds) | 0.877–0.892 |

[AI_MODEL_VALIDATION](AI_MODEL_VALIDATION.md) has the test results.

**Choosing on `select` did not choose the best model for new tools.** With a shared address, logistic
regression detected 79.7% of new tools on average, against 62.6% for gradient boosting, but only 94.4% of
known tools, against 98.7%. It also had more false alarms on CTU-Normal-27: 0.22% against 0.008%. **We did
not switch after seeing this,** because that would turn the test data into training data. In future,
`select` should also contain attack tools that are not in `train`.

Round 1 and round 2 use different test sessions, so compare them cautiously. Their false-alarm limits also
differ: overall in round 1, and in each view in round 2.

## Rules on the same traffic

The fixed rules were replayed on all 36 lab sessions and both CTU captures. Nothing was blocked during
the replay, and a run counts if any rule blocked, limited or alerted.

| | v1.2.0 | v2 |
|---|---|---|
| Normal lab users wrongly blocked or limited (counted once per session) | **300** | **0** |
| Attack runs that triggered a rule | 139 of 190 | **165 of 190** |
| Block or limit decisions on 1,156,659 real packets | **6,605** | **0** |

| Attack | v1.2.0 | v2 |
|---|---|---|
| Slow nmap scans | 9 of 17 | **17 of 17** |
| nmap UDP scans | 7 of 17 | **17 of 17** |
| DNS tunnels (base32, hex) | 0 of 23 | **13 of 23** |
| hydra SSH | 6 of 12 | 6 of 12 |
| OpenSSH-client brute force | 8 of 8 | **7 of 8 (worse)** |
| Slowloris | 4 of 8 | **0 of 8 (worse)** |
| Every other tool | All | All |

![Normal users blocked](research/figures/5-rules-wrongly-blocked.svg)

![Real traffic](research/figures/6-rules-real-traffic.svg)

![Attacks caught](research/figures/7-rules-attacks-caught.svg)

v1.2.0 caught some Slowloris attacks for the same wrong reason that it blocked normal users: it counted
every new connection as half-open. **Slow UDP scan alerts were added after seeing the first 28
sessions.** In those sessions, they went from 1 of 14 to 14 of 14. In the eight sessions recorded after the
change, they caught 3 of 3. Everything else in the rules was finished before either CTU capture was opened.
