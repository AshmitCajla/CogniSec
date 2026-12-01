# Results and discussion

Each result is in [AI_EXPERIMENTS](AI_EXPERIMENTS.md), [AI_MODEL_VALIDATION](AI_MODEL_VALIDATION.md) or
[TEST_REPORTS](TEST_REPORTS.md), or their saved data. **Synthetic, lab and real-traffic results are always
kept separate.**

## 1. Why did v1.2.0 flag normal traffic?

There were two separate causes.

**Data.** Its synthetic data gave away the labels, and the model used TLS details that live capture never
provides. It scored 99.5% on synthetic data. On real packets, it wrongly flagged **27.2%** of CTU-Normal-27
and **64.7%** of normal lab flows. A score on data made by the same generator says little about real use.

**Rules.** In inline mode, the first packet of every connection looked like a scan, so **normal browsing was
blocked**. On a live gateway, 17 of 240 ordinary connections succeeded. Now all 240 do. Unlike the AI, these
rules could act without approval, so this was the more dangerous of the two.

## 2. Does the deep ensemble help?

**Not in this experiment.** In round 1, logistic regression was as good as or better than the five-part
ensemble on known tools, new tools and false alarms, and was far simpler. Two caveats apply:

- The test was too easy to separate the models, so it cannot show that deep learning never helps.
- The sequence models could also see packet sizes with headers, which can reveal the attack tool. Even
  that advantage for known tools did not put them ahead.

Recent activity mattered most. This suggests that *what* a model is told about a source can matter more
than how complex the model is.

## 3. Does it work on attacks and networks it has not seen?

**Only partly.**

- **The near-perfect scores in round 1 came from a shortcut.** Attackers' addresses sent only attacks.
  When they shared normal users' addresses, recall fell to 0% for some attacks. **The plan was followed
  correctly and did not catch this.** Planning ahead prevents choosing a method to suit the results, but
  cannot fix test data that does not match real use.
- **Training on shared addresses helped known tools most.** In round 2, known tools reached 98.7%. New
  tools averaged 62.6%, with Slowloris and the OpenSSH-client attack at 0%. Because some new attacks
  resembled known ones, results for new tools varied widely.
- **Other networks may be very different.** A model can tell our lab's normal traffic from CTU traffic almost
  perfectly (AUC 0.9996). Without similar real traffic in training, complex round 1 models flagged 58–76%
  of CTU-Normal-27. The 0.008% result shows that *similar* traffic in training can help. It does
  **not** show what will happen on a new network.
- Choosing the model on `select` gave the best result on known tools, but logistic regression did better on
  new ones. So round 3's selection data included four tools that were not in training.
- **That did not fix it.** On seven completely new tools (shared address), the shipped model detected
  **49.1%** and the new one **52.0%**. Both detected none of the base64 DNS tunnel or the nping UDP flood. The
  new model did not meet a rule that was set in advance, so the shipped model stays. **An average of 62.6% in
  round 2 had made the model look better on new attacks than it was.**

## 4. Can the AI block by itself?

**No.** It meets one of five requirements, and only on one capture. At one attack in 1,000 flows, only 36–45%
of its alerts would be real attacks in round 2, even with false-alarm rates of 0.12–0.17%. In round 3, it was
7.5–55.1%. Because most traffic is
normal, **precision measured in a lab can be very misleading**.

## 5. Are the rules better?

Over 36 lab sessions, rules wrongly affected 300 normal users (counted once per session) in v1.2.0, and
**none** in v2. Attack runs that triggered a rule rose from 139 to 165 of 190. On 1.16 million real packets,
block and limit decisions fell from 6,605 to none. Judging outcomes removed the main cause of false blocks.

Those are the rc1 results. With rc2's new rules, 170 of 190 runs triggered a rule, still with no normal
users affected. On ten new sessions, which include normal activity that looks like attacks, it was **52 of 70**, and no
normal users were blocked, limited or alerted. Slow POST and the nping UDP flood were never caught.

There are costs. Attacks that get no answer take a few seconds longer to detect. rc1 caught no
Slowloris attacks, and rc2 raises an alert for 5 of 8. One OpenSSH-client attack was missed. Slow-scan detection is based on Threshold Random Walk,
but our changes mean that **the original paper's error guarantees do not apply**. Sources that succeed
with as many new targets as they fail can still evade it.

**A limit of these replays:** the rules were not developed using CTU data, but many of the lab's normal
programs were written by the same author as the rules. Two captures of one computer each are not
enough to show that there will be no false blocks elsewhere.

## Threats to validity

| Kind | Threat |
|---|---|
| Internal | Our lab made all attack traffic. Context was mixed in software, not on one real computer. The graph network and v1.2.0 model saw flows in different batches from live use |
| Construct | Flow-level results give long attacks more weight, so averages over tools are also given. Some tools have few flows (hydra has 26) |
| External | There is one lab, and real traffic from two computers in 2017. There are no phones, IoT devices, offices or modern web traffic |
| Statistical | Eight sessions in round 2 and ten in round 3 give rough intervals. Some tools have very few flows, such as nping's UDP flood (6). There is only one held-out real capture, and no interval covers differences between networks |
| Reuse | CTU-Normal-27 was scored in all three rounds. Round 1 and 2 test sessions became development data in round 3. The rc2 rules were written after studying 36 sessions, and the FIN-scan rule after a trial run of that tool. The slow UDP rule was added after seeing 28 sessions |
| Researcher | The same team built, attacked and tested the product. No outside group has repeated the work |

## What the capstone can claim

**It can claim that:**

- It found and fixed severe false blocking, and tested that with real packets.
- Simple models did as well as the deep ensemble on this data.
- It found a shortcut in its own near-perfect results, reported it, and tested the fix on new data.
- Enforcement results come from a real kernel, in an isolated lab.

**It must not claim:** a general accuracy figure; that 0.008% is the expected false-alarm rate; protection
against unknown attacks; robustness against evasion; readiness for production; or results on CIC-IDS2017 or
UNSW-NB15. The figures for these in the older documents used a label mapping that has since been found faulty.
