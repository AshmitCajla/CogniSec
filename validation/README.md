# Validation that needs real time, hardware, machines or people

**Every item here is BLOCKED.** These tools and templates are not evidence. Each check prints `BLOCKED`,
`FAILED` or `REQUIREMENT MET` (exit codes 3, 1 and 0). A person must also review every result, because
no script can prove that evidence is honest.

**Only test networks and systems that you are authorised to test.** Start in shadow mode, with management
addresses set and the emergency stop tested. Keep the evidence outside this repository. It can include addresses.

| # | What is needed | Who must act | Status |
|---|---|---|---|
| 1 | 14 days of monitoring | Operator | **BLOCKED** |
| 2 | Tests on a physical gateway | Operator, with hardware and permission | **BLOCKED** |
| 3 | Real throughput and packet loss | Operator | **BLOCKED** |
| 4 | Real reboots and hardware failure | Operator | **BLOCKED** |
| 5 | Independent penetration test | An outside tester, arranged by the owner | **BLOCKED** |
| 6 | A real identity provider | Identity administrator | **BLOCKED** |
| 7 | Recovery on another machine | Operator | **BLOCKED** |
| 8 | Real production traffic | Network owner, privacy lead and reviewers | **BLOCKED** |
| 9 | Licence decision | Project owner and a lawyer | **BLOCKED** |

## 1. Monitoring for 14 days

*Needs:* a real deployment in shadow mode, [set up for monitoring](../docs/MAINTENANCE.md), and another
computer that stays on.

```bash
python3 validation/evidence.py soak-run --url https://YOUR_HOST --log /evidence/soak.jsonl
```
```bash
python3 validation/evidence.py soak-check --log /evidence/soak.jsonl
```

It needs at least 14 days, 99% of the one-minute samples, no gap over 10 minutes, and readiness in 99.5%
of samples. Each record is chained to the one before, so edits show. **Someone could still rebuild the whole
chain,** so also keep Prometheus data and send the last hash to another person each day. Record memory, disk use,
overloads and every incident too.

## 2 and 3. Physical gateway, throughput and packet loss

*Needs:* a Linux gateway with at least two network cards, a computer on each side, `iperf3`, an isolated or
approved network, a console or out-of-band connection, and a planned rollback.

1. Write down the model, CPU, memory, network cards, drivers, kernel, commit and settings.
2. Start the server side with `iperf3 -s`. Then, from the client, save a UDP result **without** CogniSecure
   in the path, and another **with** it in the mode that you plan to use:
   `iperf3 -u -b RATE -t 300 -J -c SERVER > result.json`
3. Repeat at several rates and packet sizes, including 64 bytes. Also record latency, CPU, memory,
   `cs_overload_packets` and kernel drops, and run the detection tests during the load.
4. **On the gateway itself:**

```bash
python3 validation/evidence.py throughput --without /evidence/before.json --with /evidence/after.json --need-mbps 500 --max-loss 0.1
```

Choose the two limits **before** testing. Containers, virtual machines, TCP-only tests and tests shorter than 300 seconds
are refused. This judges one rate, so check the others yourself. Inspection has its own limit (`NGFW_INLINE_MAX_PPS`). A
fast result can simply mean that most packets were **not inspected**, so report that count too.

## 4. Reboots and hardware failure

*Needs:* that same gateway, at least one permanent rule, and root access.

```bash
sudo -E python3 validation/evidence.py snapshot --out /evidence/before.json
```

Restart the gateway. Do not just restart the service. Then run the same command with `after.json`, and:

```bash
python3 validation/evidence.py compare reboot /evidence/before.json /evidence/after.json
```

Set the variables in `.env` first (`set -a; . ./.env; set +a`). Test that the rules really block before and after. Repeat with a
power cut, an unplugged network cable, a full disk and a failed disk on spare hardware. Record how long
traffic was unprotected or stopped each time. `compare` only checks the data and that a restart happened.

## 5. Independent penetration test

*Needs:* a qualified tester who did not build this, written permission, and a staging deployment.

Include sign-in and two-step sign-in, roles, the API and console, collector keys and forged reports, the parser, the
firewall (including IPv6 and forged addresses), containers, backups, updates and denial of service. Use
[THREAT_MODEL](../docs/THREAT_MODEL.md) as a starting point. Fill in a **copy** of `pentest-template.json` with real details:

```bash
python3 validation/evidence.py decision pentest /evidence/pentest.json --report /evidence/report.pdf
```

Every field is needed, and the report must match its recorded hash. Critical and high findings must be
fixed **and retested by the tester**.

## 6. A real identity provider

*Needs:* a test tenant, a test client with the right audience, test users for each role, and the `OIDC_*` settings.

```bash
python3 validation/evidence.py oidc < /dev/stdin
```

Paste a short-lived **test** token, then press Ctrl-D. It is never saved or shown. Do not put tokens in
commands, because they stay in your history. By hand, also test expired tokens, disabled users,
changed roles, key rotation and an outage at the provider. **The console has no OIDC sign-in page,** so this covers the API only.

## 7. Recovery on another machine

*Needs:* two separate Linux computers, a backup with at least one permanent rule, and the saved `NGFW_AUDIT_KEY` and
`NGFW_MFA_KEY`. Keep the second one off your real network.

1. On the first, run `snapshot --out source.json`, then make a backup straight away.
2. Set up the second, copy in the two keys, stop the service, restore the backup and start it.
3. Sign in with two steps. Check that the rules block real test traffic. Run `snapshot --out restored.json`. Then:

```bash
python3 validation/evidence.py compare recovery /evidence/source.json /evidence/restored.json
```

Containers and a single computer are refused. Record how long it took, and how much data was lost.

## 8. Production traffic

*Needs:* the network owner's written permission, a privacy review, shadow mode, and at least 14 days and
100,000 flows. Do not publish raw traffic. **Keep `NGFW_ML_ENFORCE=0`.**

```bash
python3 validation/evidence.py alerts-sample --audit /path/audit.jsonl --out /evidence/alerts.json
```

People who know the network label each alert, with a reason, and fill in the number of flows and days. A second person
should check the labels. Then:

```bash
python3 validation/evidence.py alerts-check /evidence/alerts.json
```

The audit log must be verifiable, so set `NGFW_AUDIT_KEY` first. The result is an upper estimate for AI false
alarms on **this network only**, and does not measure missed attacks. Review the rules' blocks separately.
**Passing this does not allow AI blocking.** Every requirement in
[EXPERIMENTAL_METHODOLOGY](../docs/EXPERIMENTAL_METHODOLOGY.md#requirements-before-the-ai-may-block-by-itself) must be met.

## 9. Licence decision

*Needs:* the project owner and a lawyer. Give them [THIRD_PARTY_NOTICES](../THIRD_PARTY_NOTICES.md) and the SBOM.
Ask about the project's licence and its contributors, Scapy in the tests, Scapy in rc1 and earlier, Debian's
GPL and LGPL packages, and the datasets and models. They fill in a copy of `licence-template.json`:

```bash
python3 validation/evidence.py decision licence /evidence/licence.json
```

This only checks that the record is complete. **It is not legal advice or clearance.**
