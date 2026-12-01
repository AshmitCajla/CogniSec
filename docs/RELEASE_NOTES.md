# Release notes

## 2.0.0-rc2 (2 December 2026)

A release candidate, **validated in an isolated lab only**. It is not for staging or production, and it cannot be
distributed until the project has a licence. Read [how to upgrade](MAINTENANCE.md#upgrade) and
[KNOWN_ISSUES](KNOWN_ISSUES.md) first. **The database format is now 2.**

### Security and safety fixes

- **If a passive sensor's first 1,000 packets had no TCP or UDP, the whole service stopped.** Anyone able
  to send pings to a quiet network could do this. rc1 is affected. Found by a live test.
- **Undoing a response could delete an administrator's own block**, if the response had renewed it. If an
  approval and a detection ran together, undo could also affect the wrong incident.
- **Playbooks could report steps as done when nothing had happened**, such as when nobody was notified, or during
  an emergency stop. Responses now have nine clear results, and an incomplete one is never *completed*.
- Outgoing requests followed redirects, so a token could be sent to another server. Redirects are now refused.
- Opening a newer database could mark it as an older version. Newer databases are now refused.
- An interrupted restore could start with an empty database. CogniSecure now will not start until the
  restore is finished, and it remembers an emergency stop pressed in between.

Found and fixed before release: replies from a ping flood's victim could get the *victim* rate-limited; a
code could be used twice across processes; and an unknown playbook result could be shown as completed.

### New

- **Two-step sign-in** with authenticator and recovery codes. Setup requires it for administrators,
  except in the demo. API keys can expire, and each user's sessions are limited.
- **Our own packet parser replaces Scapy (GPL-2.0-only)** in the product and image. It gave the same results as the old code on
  8.7 million recorded packets. Scapy is still used in tests. **This does not settle the licence question.**
- **Overload protection:** inline inspection has a limit. Extra packets pass without inspection, and are counted
  and alerted. Blocks still apply to them.
- Alerts for possible Slowloris attacks, and for FIN, NULL and Xmas scans. A rate limit for ICMP floods.
  Optional anti-spoofing.
- Audit log rotation in one chain, database upgrades, and responses, tickets and undo that survive restarts.
- Response stages in the console. A working Grafana dashboard, new alerts, and **tests that alerts are
  really delivered** to a local webhook. Alertmanager is included.
- Type checks, an inventory of components and licences, and [tools for outside validation](../validation/README.md).

### AI

**The model has not changed.** In a new, pre-planned test with seven attack tools it had never seen, it detected
**49.1%** of their flows on average (shared address), and none from three of them. A new candidate (52.0%) did not
meet the rule for replacing it. **AI blocking stays off.** See [AI_MODEL_VALIDATION](AI_MODEL_VALIDATION.md).

### Changes that may affect you

- Sign-in with two steps needs a `code`. Administrators of new real deployments must set it up first. Existing
  deployments keep it off until you set `NGFW_MFA_KEY` and `NGFW_REQUIRE_MFA`.
- Services that redirect must be set to their final address.
- The results of playbook steps and undo have changed in the API. See the new `status` fields.
- The `metrics` profile now needs `./alert-webhook-url`.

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
