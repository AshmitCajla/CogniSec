# Engineering progress

**Status: 2.0.0-rc1 is complete within the limits in the [delivery report](FINAL_V2_DELIVERY_REPORT.md).
2.0.0 has not been released.** Findings: [V2_ENGINEERING_AUDIT](V2_ENGINEERING_AUDIT.md). Results:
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

## Mistakes worth remembering

- Passing tests did not mean that the product worked. Version 1.2.0's "normal traffic" test was too light.
- A test of training and live inputs passed because its packets had no TCP options. Real packets do.
- A simulated full disk passed, but a real full disk found a bug.
- Near-perfect AI scores came from a shortcut in the lab data.
- A `.gitignore` rule hid two source files. The release check now looks for this.
- The computer slept during round 1, so its training times are not valid.

## Blocked: needs the owner

| What | Why |
|---|---|
| Licence | An owner decision, after legal advice about Scapy's GPL-2.0-only licence. **This blocks the 2.0.0 release** |
| Private contact for reporting security problems | An owner decision |
| UNSW-NB15 | You approved the download, but the security review refused the automated method. Download the two files in a browser. They could support a **separate** experiment, not a direct test of this model, because their features differ |
| CIC-IDS2017 | Its form needs your details. Only the PCAP files can fairly test this model |
| Gateway hardware, a real network, a cluster, an identity provider and a penetration tester | Not available here |

## Next steps, in order

1. Record **labelled normal traffic from at least two more networks**, with permission. This is the most
   important step for the AI.
2. Run in shadow mode for at least 14 days on the network to be protected.
3. Add slow attacks and password guessing to training, and put attack tools that are not in `train` into `select`.
4. Detect Slowloris (many quiet connections from one source to one server), then test for false alarms.
5. Test on real gateway hardware: speed, delay, packet loss, reboots, and at least a week of use.
6. Arrange a penetration test, and add MFA for local accounts.
7. Rotate the audit log automatically, and install the Helm chart on a test cluster.
8. Design scaling that keeps each source on one worker, or remove the worker code.

To continue: read this file, then run `make image && make release-check`.
