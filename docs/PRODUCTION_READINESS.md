# Production readiness scorecard

**2.0.0-rc1: RESEARCH/DEMO READY. Production validation is incomplete.**

| Use | Readiness |
|---|---|
| Demo, teaching and research | ✅ Ready |
| Isolated enforcement lab | ✅ Ready |
| Supervised passive monitoring | ⚠️ For evaluation only, with enforcement off |
| Staging or production enforcement | ❌ **Not ready** |
| AI blocking by itself | ❌ **Not ready** |
| Scaling and failover | ❌ Not implemented |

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
