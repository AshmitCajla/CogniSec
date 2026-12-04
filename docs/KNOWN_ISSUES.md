# Known issues

Version 2.0.0-rc2. For things that were never built, see the [acceptance report](PRODUCTION_ACCEPTANCE_REPORT.md#not-implemented).
For detection results, see [AI_MODEL_VALIDATION](AI_MODEL_VALIDATION.md) and [AI_EXPERIMENTS](AI_EXPERIMENTS.md).

## Affects versions that you may already have

| Version | Problem | What to do |
|---|---|---|
| 2.0.0-rc1, passive monitoring | **If the first 1,000 packets are pings, ARP or other packets that are not TCP or UDP, the sensor stops, and so does the whole service.** Anyone who can send packets to a quiet network could do this | Upgrade |
| 2.0.0-rc1 and earlier | Undoing a response could delete an administrator's own block, if the response had renewed it | Upgrade, then check important blocks |
| 2.0.0-rc1 and earlier | Playbooks could show steps as done when nothing happened, for example when nobody was notified | Upgrade |
| 2.0.0-rc1 and earlier | A SIEM, webhook or other service could redirect requests, and receive the token meant for it | Upgrade. If you find an unexpected redirect, change the token |
| 2.0.0-rc1 and earlier | Opening a newer database can mark it as an older version | Never open newer data with these versions |
| 1.2.0, inline | **Blocks normal users** | Upgrade |

The first one is fixed and tested on a live gateway. The others are fixed and tested in the product tests.

## Open in this version

| Problem | Effect | What you can do |
|---|---|---|
| The AI misses many new attacks | In round 4, with a shared address, it found 60.1% of the flows of eight new tools, and none from two of them (round 3: 49.1%, three at 0%) | Keep people in control. Use other security tools too |
| The rules miss floods inside a few kept-alive TCP connections, ACK scans, DNS tunnels that keep one source port, and scans from many sources. A UDP flood inside one flow is seen only when the flow ends | These attacks may not raise an alert. In round 4 the rules caught 25 of 40 runs of eight new tools | Set timeouts and limits on your servers, and use flood protection before the gateway |
| Inline overload | Packets above `NGFW_INLINE_MAX_PPS` pass without inspection, so a flood can hide other attacks | Watch for `SensorOverloaded`. Test your hardware |
| Forged addresses | With anti-spoofing off, or on the same network as the gateway, others can still be blocked | Set `NGFW_ANTISPOOF=monitor`, then `drop` if there are no false matches. Protect important addresses |
| ICMP flood rule | It averages over about 5 seconds and counts only requests. Floods of replies are not detected, because their victims send those too | Use other flood protection |
| FIN, NULL and Xmas scans | Alert only, and slow scans stay below the limit | Review these alerts |
| Two-step codes can be phished. API keys and OIDC do not use them | A fake sign-in page can capture a code | Use a VPN. Check the address before signing in |
| Anyone who can reach the sign-in page can lock an account | An administrator may have to unlock it | Limit access, and keep two administrators |
| A stolen collector key can send false flows and reports | Some addresses may be blocked or rate-limited, within the guardrails | Use one key for each sensor, with an expiry date |
| Restoring a backup brings back recovery codes used since it was made | A used recovery code could work again | Replace recovery codes after a restore |
| Suggested responses (shadow mode, or steps waiting for approval in other modes) are kept in memory | Runs that changed nothing are lost on restart. **Approvals and audit records are kept** | Check the audit log |
| A response waiting for approval at a restart may show as waiting until someone opens the Response page | The page shows it late | Open the Response page |
| Tickets and notifications are not confirmed by an external system | A notification can be queued, but never arrive | Test delivery. Check the other system |
| Audit searches with few matches read every file | They are slower with a large log | Archive old files. Send records to a SIEM |
| Moving old audit files away makes the normal check fail | Their absence cannot be told apart from tampering | Keep the archive and its key. Use `--partial` only for the rest |
| Records waiting in memory are lost if the service stops | Some events are missing | Free disk space before restarting. Watch for `AuditLogFailing` |
| One server, without failover. It fails open for traffic that is not blocked | Protection stops if the server does, although kernel rules stay until a reboot | Use your own default-deny rules |
| There is no time limit on one AI scoring call | If it gets stuck, finished flows wait. Rules still expire | Watch `/readyz`, and restart the service |
| Base images use tags, and Python packages are not hash-checked | A rebuilt image can differ from this one | Keep and scan the exact image that you tested |
| The image was built and tested on arm64 only | x86-64 may behave differently | Run every suite on your platform |

## Round 5 rules (request floods, ACK scans, DNS tunnels on one port)

- `REQUEST_FLOOD` alerted on 15 of 400 normal sources in round 5: heavy page loads (up to 150 resources over
  4-6 kept-alive HTTP/1.1 connections) look like a small kept-alive flood. Alert-only by default; do not set
  `NGFW_PROT_REQUEST_FLOOD_ACTION=RATE_LIMIT` without new limits measured in a further round.
- A kept-alive flood over 2 connections with under 300 requests each, or under 6 requests a second per
  connection (slow paths), is missed. It is judged only when a connection closes or reaches 10,000 packets.
- `ACK_SCAN` and `REQUEST_FLOOD` alert only; the ACK-scan source is easy to fake.
- DNS tunnels over TCP are not parsed. The ICMP flood rule missed 3 of 4 slower hping3 ICMP floods.
- Six tests failed before round 5 and still fail (`test_v2_regressions` x4, a slow-guessing evasion test,
  a flaky outbound redirect test); they were not touched.
