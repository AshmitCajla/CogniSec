# Production readiness scorecard

**2.0.0-rc2: ISOLATED-LAB VALIDATED. Production validation is incomplete.**

| Use | Readiness |
|---|---|
| Demo, teaching and research | ✅ Ready |
| Isolated enforcement lab | ✅ **Validated** |
| Supervised passive monitoring | ⚠️ For evaluation only, with enforcement off |
| Staging or production enforcement | ❌ **Not ready** |
| AI blocking by itself | ❌ **Not ready** |
| Scaling and failover | ❌ Not implemented |

## What each level means

| Level | It means | Reached? |
|---|---|---|
| RESEARCH/DEMO READY | It works with test data, and its limits are stated | Yes |
| **ISOLATED-LAB VALIDATED** | Real blocking was tested with a real kernel and real packets, on an isolated network. Failures and recovery were tested too | **Yes** |
| STAGING CANDIDATE | Also tested on the intended hardware and a real test network, including reboots, real throughput, recovery on another machine and alerts to the right people | **No** |
| PRODUCTION CANDIDATE | Also a 14-day trial, an independent penetration test with serious findings fixed, a licence, a security contact, and legal and privacy approval | **No** |
| PRODUCTION VALIDATED | Also used successfully on real production traffic, under supervision, and formally accepted | **No** |

These are the team's own definitions. They are **not a certification.**

## rc1's checklist

Each item's current status is in the [acceptance report](PRODUCTION_ACCEPTANCE_REPORT.md). The
[acceptance matrix](ACCEPTANCE_MATRIX.md) is the full list for rc2.

| Definition of done (17 items) | Count |
|---|---|
| Met. Some only in the lab, or only for known problems | 8 |
| Mostly met | 2 |
| Partial | 4 |
| Not met (AI tested on representative data) | 1 |
| Checked when the release is built | 1 |
| Blocked (your hardware and network) | 1 |

Nothing was rated met just by reading the code. See the
[acceptance report](PRODUCTION_ACCEPTANCE_REPORT.md) for the evidence and next steps.
