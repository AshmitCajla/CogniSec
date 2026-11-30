# Release notes

## 1.2.0 (30 November 2026)

Rebuilds the firewall, security and operations. **Upgrade from 1.1 if you use it on a real network.**

### Security fixes in 1.1

- A network address in a request could run extra nftables commands.
- Flow submission, the live event feed, most of the API, and temporary-access requests needed no sign-in.
- Admin tokens could be forged with a secret published in the source code.
- The Compose files for real networks turned sign-in off while enforcing.
- `python-jose` and `ecdsa` had known vulnerabilities with no fix listed, so they were removed.

### Firewall fixes

- Expired and orphaned rules stayed in the kernel, and failures were reported as success.
- IPv6 rules were never applied, and a rule with no address blocked everything.
- Shadow mode could still block, rejected responses could still run, and rules expired only while the
  demo simulator was running.

### Detection fixes

- The inline sensor gave the AI wrong inputs (missed attacks rose from 14 to 120 of 2,658 in a synthetic
  test). Servers could be blamed for connections they did not start, and reusing a port could hide an
  earlier connection in capture files.
- AI verdicts are now recommendations, after a live test misclassified 50 of 50 normal connections.

### New

- One console replaces three dashboards. Adds guided setup, readiness reports, backup and restore, and a
  saved emergency stop.
- Adds SQLite storage, a keyed audit log, model integrity checks, continuous live capture, IPv6 support,
  metrics and alerts.
- Adds tests on a real kernel, a live gateway and the deployed production stack.

### Changes that may affect you

- Sign-in is required for almost everything. Give each sensor a collector key.
- Enforcement needs `NGFW_MGMT_CIDRS`, and production needs `NGFW_AUDIT_KEY` and saved state.
- The old lab Compose files, `deploy/k8s` and the Helm worker and Redis templates were removed. `/attack`
  and `/admin` now open the new console.
- `POST /api/v1/auth/apikey` is now `POST /api/v1/auth/apikeys`, with a JSON body. Deciding an approval a
  second time returns 409. Each recent AI model folder needs a `MANIFEST.json`.
- See [upgrading from 1.1](MAINTENANCE.md#upgrade). The database format is 1.

### Known limitations

See the [acceptance report](PRODUCTION_ACCEPTANCE_REPORT.md).

## 1.1.0

The original capstone version, kept only as an external archive. **Do not use it on a real network.**
