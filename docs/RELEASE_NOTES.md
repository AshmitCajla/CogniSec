# Release notes

## 2.0.0-rc1 (1 December 2026)

A release candidate. **If you use inline enforcement in 1.2.0, upgrade, because it could block normal
users.** See how to [upgrade](MAINTENANCE.md#upgrade). It is for research and demos, not production
([why](FINAL_V2_DELIVERY_REPORT.md)).

### Critical fixes

- Inline mode treated every new connection as a possible attack, so it **blocked normal browsing**. Rules
  now judge how connections turned out.
- Database and similar connection pools were blocked as brute force. Passive mode was affected too.
- Inline mode and playbooks could act on trusted devices.
- Unvalidated AI scores could end access sessions.
- Restoring a backup could cancel an emergency stop and bring back ended sessions.

### Other fixes

- Packets never wait for the API. Flows are retried, and any that are lost are counted and reported.
- Inline decisions, expired rules and traffic that cannot be inspected are now recorded.
- People cannot approve their own access requests. Device health checks expire after 24 hours.
- Missing values no longer break the live event feed, behaviour baselines or the *encrypted* label.
- If the disk is full, audit records wait in memory. A stuck model no longer stops rules from expiring.
- Scoring is faster with several clients, and packet checks are faster with many rules.

### AI

- A new model for real traffic, trained on real packets and tested on new recordings. With the attacker on
  a normal user's address, it detects 98.7% of attack flows from known tools and **62.6% from new ones**
  (averaged over tools), and **none from Slowloris or the OpenSSH-client attack**.
- On one real capture, it flagged 0.008% of normal flows, against 27.2% before. **Other networks may have
  many more false alarms.** It still cannot block by itself by default.
- Unknown dataset labels are refused instead of being treated as normal. The older ensemble is now used
  only in the demo.

### New

- Alerts for slow TCP and UDP scans, unusual logins to services and possible DNS tunnels (alert only).
- Defined, audited firewall states, plus a 14-section console with an investigation timeline.
- Scheduled backups, and warnings about disk space and certificates.
- Browser, real-failure, evasion, performance and deployment tests, with one strict test runner.

### Known problems

Slowloris is not detected. The rules caught 7 of 8 OpenSSH-client attacks in replays (1.2.0: 8 of 8).
Other limits are in the [acceptance report](PRODUCTION_ACCEPTANCE_REPORT.md).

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
