# User manual

For anyone who uses the console. What you can do depends on your role. The server checks this too, so
hidden buttons are not the only protection.

| Role | Can |
|---|---|
| Viewer | See everything except audit records, pending approvals, network interfaces and administration |
| Analyst | Also investigate alerts, approve responses, manage access grants and read audit records |
| Admin | Also change rules, devices, automation, identities, users, keys and backups |

## What the words mean

| Word | Meaning |
|---|---|
| **Enforced** | The rule was read back from the kernel. Matching traffic is really affected |
| **Simulated** | Recorded only. **Traffic is not affected** |
| **Failed** | It should be enforced but is not. **You are not protected by it.** It is retried automatically |
| **Suppressed** | Held back, for example by shadow mode, a guardrail, or because it was only an AI recommendation |
| **Awaiting approval** | Nothing happens until someone approves it |
| **Uninspected** | The AI could not check this traffic, so it was allowed and recorded |

The bar at the top always shows whether CogniSecure is enforcing. Repeated identical events may be
summarised as one audit record a minute.

## The pages

**Overview:** current status and recent activity. *Action needed* means a health check is failing, the
emergency stop is active, or there are new critical alerts. *Protected* means enforcement is working and
there are no new critical alerts. **It does not guarantee that there are no attacks.** Counts restart
with the service.

**Network:** a map of devices by segment. `!` marks a device with suspicious traffic. Select one to
highlight its connections. The tables below show the same information.

**Threats:** alerts, which are kept after a restart. Filter them, then select one to see why it was
raised, what happened and what to do. Record your findings in its status and note. Blue bars support
the AI's decision, and red bars count against it. An explanation shows what influenced the model. **It
does not prove the verdict is right.**

**Devices:** every address seen in analysed traffic. This is not a network scan, so silent devices do not
appear. Each address is listed separately, so a device using IPv4 and IPv6 appears twice. **Block or
isolate both.**

- **Block** drops traffic *from* the device. **Isolate** drops traffic both ways. In gateway mode, both
  affect only traffic that crosses the gateway.
- **Trust** skips detection and automatic blocking. A trusted device that is compromised can attack
  unnoticed.
- **Remove** deletes its history, trust and blocks. It comes back if it is seen again.

**Firewall:** add, edit and remove rules. If several match, the most severe wins: isolate, block, rate
limit, monitor, allow. An *allow* rule therefore never overrides a block. A rate limit allows about 50
packets a second, with short bursts, **shared by everything the rule matches**. *Operator changes* can
be rolled back for 90 days. **Emergency stop** removes every CogniSecure rule until someone resumes.

**Zero Trust:** who can use which resource. A person's role comes from *Identities*, never from their
request. Unknown people are denied, and so is access to sensitive resources from devices with no
posture record. This page makes decisions. They are enforced only where you connect something that
asks, such as Envoy.

**AI model:** version, health, speed, confidence and input drift. Its test results come from **synthetic
data, not your network**. Models cannot be trained or replaced here.

**Response:** the automation level, approvals and response history. Before approving, check the source,
destination and alert, because a false positive can interrupt real work. *Undo rules* removes the
firewall rules a response created, but not other changes, such as ended sessions. History and tickets
restart with the service; approvals and audit records are kept.

**Audit:** search, export and verify the record of decisions and changes. A failed check means the log
may have been changed. Keep the files and tell your security team.

**System:** health, network interfaces and your password. Administrators also manage users, keys,
backups, threat intelligence, configuration and logs.

## Common tasks

**Investigate an alert:** open it in Threats, read the explanation, and check the device's history. Ask
whether the activity was expected. Set the status to *Investigating*, *Resolved* or *False positive*,
and say why in the note.

**Stop a harmful device:** find it in Devices, choose Block or Isolate, and confirm. **Check that the
result is *enforced*.** Then check that the device really cannot connect.

**Something stopped working:** search for the device in Firewall and Audit. If CogniSecure blocked it,
unblock it and mark the alert as a false positive. For a widespread problem, an administrator can use
the emergency stop.

## Questions

**Does it decrypt traffic?** No. For encrypted traffic it uses only metadata, such as sizes, timing and
TLS handshake details. Live capture uses basic flow data, so it does not add TLS details. Only imported
capture files and external collectors provide them.

**Which protocols does it analyse?** TCP and UDP, on IPv4 and IPv6. It can block ICMP but does not analyse
it. DNS is classified from flow patterns, not by reading queries. In capture files, UDP traffic to port
443 is assumed to be QUIC.

**Why are there so many AI alerts?** The bundled model was trained on synthetic traffic and may misjudge
yours. Treat its verdicts as suggestions.
