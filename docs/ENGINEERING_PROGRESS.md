# Engineering progress

**Status: version 1.2.0 is complete within the limits in the
[acceptance report](PRODUCTION_ACCEPTANCE_REPORT.md).** Findings: [ENGINEERING_AUDIT](ENGINEERING_AUDIT.md).
Results: [TEST_REPORTS](TEST_REPORTS.md).

| Findings | Status |
|---|---|
| C1–C13 | Fixed. C13's Envoy example was validated only, not run with a real application |
| H1–H9, H11–H22 | Addressed |
| H10 | **Open:** no component publishes flows to the workers. Failed batches are no longer lost |
| M1–M8, M10, M11 | Addressed. M1 (CI) has not been run. M6's `connectors.py` remains unused |
| M9 | **Partly open:** no DNS parser, ICMP analysis or live TLS and QUIC metadata |
| L1–L3 | L1 and L3 fixed. L2: FastAPI startup updated; `utcnow()` remains in the SIEM and federated certificate code |

## Next steps, in order

1. Collect labelled traffic from a real network, retrain, and compare with the live lab. Do not turn on
   `NGFW_ML_ENFORCE` before this is done.
2. Add browser tests for the console, including the controls listed in section 6 of the test reports.
3. Test on real gateway hardware: throughput, delay, packet loss, reboots and long runs.
4. Arrange a penetration test. Add MFA for local accounts.
5. Install the Helm chart on a test cluster, and run the CI and release workflows.
6. Design scaling that keeps each source on one worker, or remove the worker code.
7. Add log rotation and scheduled backups.

To continue: read this file and the acceptance report, run `make image && make security-test`, then
start with step 1.
