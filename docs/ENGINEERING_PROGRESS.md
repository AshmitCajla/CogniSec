# Engineering progress

**Status: 2.0.0-rc2 is complete within the limits in the [delivery report](FINAL_V2_DELIVERY_REPORT.md). It is
ISOLATED-LAB VALIDATED. 2.0.0 has not been released.** For every requirement, see the [acceptance matrix](ACCEPTANCE_MATRIX.md). Findings: [V2_ENGINEERING_AUDIT](V2_ENGINEERING_AUDIT.md). Results:
[TEST_REPORTS](TEST_REPORTS.md).

## Done

| Phase | Result |
|---|---|
| Backup and audit | Git history backed up, and a restore tested. 30 findings, with the main ones reproduced on 1.2.0 first |
| Enforcement | False blocks fixed and tested with real packets. Defined, audited states. Slow-scan and DNS alerts |
| AI | Packet lab, shared feature extractor and two experiment rounds. Round 1 found a shortcut, so round 2 was planned in advance and used new test data |
| Zero Trust, SOAR and operations | Safety gaps closed. Scheduled backups, and disk and certificate warnings |
| Console | 14 sections, with tests in a real browser |
| Reliability | Real tests for a full disk, Redis outage, low memory and CPU, a sudden kill and a restart. A 30-minute load test |
| Tests and release | Tests sorted by area. One strict runner. Releases need every suite to pass on the same commit |
| Research | Capstone report, methods, results, charts drawn from saved results, and a guide to repeat them |

| **rc2** | Two-step sign-in, our own packet parser, overload protection, anti-spoofing, new flood and scan rules, true SOAR results, database upgrades, audit rotation, safe restores, live alert tests, a third AI round and validation tools |

## Mistakes worth remembering

- Passing tests did not mean that the product worked. Version 1.2.0's "normal traffic" test was too light.
- A test of training and live inputs passed because its packets had no TCP options. Real packets do.
- A simulated full disk passed, but a real full disk found a bug.
- Near-perfect AI scores came from a shortcut in the lab data.
- A `.gitignore` rule hid two source files. The release check now looks for this.
- The computer slept during round 1, so its training times are not valid.

- Live tests of a ping flood found two bugs that unit tests had missed: the victim was rate-limited, and the sensor could be stopped.
- A script emptied the Grafana data source file. It was still valid YAML, and only a live test noticed.
- A 30-minute load test "succeeded" without measuring anything, because the task's exit code came from a final
  `echo`. Check the result itself, and return the real exit code.
- A lab script was edited while it was running, so that run did not count.
- An average hid failure: 62.6% for new tools became 49.1% with different tools, and three were missed completely.

## Blocked: needs the owner

| What | Why |
|---|---|
| Licence | An owner decision, after legal advice. Scapy is now used only in tests, but Debian packages and older versions also matter. **This blocks distribution and the 2.0.0 release** |
| Private contact for reporting security problems | An owner decision |
| UNSW-NB15 | You approved the download, but the security review refused the automated method. Download the two files in a browser. They could support a **separate** experiment, not a direct test of this model, because their features differ |
| CIC-IDS2017 | Its form needs your details. Only the PCAP files can fairly test this model |
| Gateway hardware, a real network, a cluster, an identity provider and a penetration tester | Not available here |

## Next steps, in order

1. Record **labelled normal traffic from at least two more networks**, with permission. This is the most
   important step for the AI.
2. Run in shadow mode for at least 14 days on the network to be protected.
3. Train on much more varied attacks, from outside this lab. Round 3 showed that a few more lab tools are not enough.
4. Detect Slow POST and floods inside one flow, then test for false alarms on new recordings.
5. Test on real gateway hardware: speed, delay, packet loss, reboots, and at least a week of use.
6. Arrange a penetration test, and add phishing-resistant sign-in (passkeys).
7. Build and test on x86-64, and install the Helm chart on a test cluster.
8. Design scaling that keeps each source on one worker, or remove the worker code.

To continue: read this file, then run `make image && make release-check`.
