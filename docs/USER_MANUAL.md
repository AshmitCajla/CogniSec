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
| **Alert only** | Someone should look at it. Nothing was blocked |
| **Emergency stop** | The rule is kept but **not applied**, because an administrator stopped all enforcement |
| **Expired / removed** | Its time ran out / a person removed it. It no longer applies |
| **Pending approval, executed, rejected** | The steps of a proposed action |
| **Uninspected** | This traffic was not analysed. It passes unless an address rule stops it |

### The stages of a response

| Stage | Meaning |
|---|---|
| **Detected** | Something suspicious was seen. Nothing was changed |
| **Recommended** | A response is waiting for a person |
| **Approved** | A person approved it. **This does not mean that it is in the firewall** |
| **Enforced** | The kernel confirmed the rule |
| **Failed** | Not confirmed. Treat the traffic as not blocked |
| **Expired** | Its time ran out |
| **Recovered** | It had failed or been stopped, and is now confirmed in the kernel |

*Simulated*, *stopped*, *removed* and *rejected* mean that nothing is being enforced. An alert shows its
stage **when it was detected**. For what is true now, see **Firewall > Recent state changes**.

**Firewall > Firewall states** lists every state, which states it can change to, and recent changes. Every
change is audited, including rules that expire.

The bar at the top always shows whether CogniSecure is enforcing. Repeated identical events may be
summarised as one audit record a minute.

## The pages

**Security overview:** current status and recent activity. *Action needed* means a health check is failing, the
emergency stop is active, or there are new critical alerts. *Protected* means enforcement is working and
there are no new critical alerts. **It does not guarantee that there are no attacks.** Counts restart
with the service.

**Live network:** a map of devices by segment. `!` marks a device with suspicious traffic. Select one to
highlight its connections. The tables below show the same information.

**Threat detection:** alerts, which are kept after a restart. Filter them, then select one to see why it was
raised, what happened and what to do. Record your findings in its status and note. Blue bars support
the AI's decision, and red bars count against it. An explanation shows what influenced the model. **It
does not prove the verdict is right.**

**Investigation:** alerts being investigated, and a timeline of everything the audit log holds about one
address: alerts, rule changes and people's actions. Timelines need the analyst role.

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
posture record, or with one older than 24 hours. Nobody can approve a temporary grant that they requested,
even for someone else. This page makes decisions. They are enforced only where you connect something that
asks, such as Envoy.

**AI model:** version, health, speed, confidence and input drift, with test results for new attack tools and
real normal traffic. It lists the attacks the model can recognise. **It cannot recognise any others, and
these tests do not measure your network.** The demo uses an older model. Models cannot be trained or
replaced here.

**Response (SOAR):** the automation level, approvals and response history. Before approving, check the source,
destination and alert, because a false positive can interrupt real work. A response is **completed** only if every
step that applied was done. Otherwise it is *simulated*, *awaiting approval*, *held*, *partial*, *failed*,
*interrupted* or *nothing to do*. Select it to see each step. *Queued* notifications are not confirmed as delivered. *Undo rules*
removes only rules that the response created, and lists anything it could not remove or cannot undo,
such as ended sessions. Responses that change something are kept for 30 days. Those that only suggest
something are kept until a restart. Tickets are kept for 30 days, in CogniSecure only.

**Audit and compliance:** search, export and verify the record of decisions and changes. A failed check means the log
may have been changed. Keep the files and tell your security team.

**System health:** service checks, sensors, network interfaces and certificate status. *Not analysed* counts
packets that a sensor could not check, such as ICMP. *Flows lost* should be 0. Administrators also see
threat intelligence and logs. The demo's simulator is here too.

**Backup and recovery:** create and download backups, and check the schedule (administrators). Restoring
is done from the command line.

**Users and roles:** change your own password, and set up two-step sign-in. Administrators also manage users and API keys.

**Configuration:** the current settings (administrators). Secrets are never shown.

Long tables are split into pages. **If the server cannot be reached, the console says so and keeps showing
the last data, marked as possibly out of date.**

## Two-step sign-in

It also asks for a 6-digit code from an authenticator app on your phone. Your role may need it. If so, you
can do nothing else until it is on.

1. Open **Users and roles > Two-step sign-in**, choose **Set up** and enter your password.
2. Enter the key in your authenticator app, then type in the code that it shows.
3. **Save the 10 recovery codes** somewhere other than your phone. Each one works once. They are shown only once.

After that, sign in with your password **and** a code. Each code works only once, so wait for the next one
if you sign in again. Lost your phone? Use a recovery code, or ask an administrator to reset it. Never
give a code to anyone, including support staff. **Codes do not stop phishing.** Check the address before you sign in.

## Common tasks

**Investigate an alert:** open it in Threat detection, read the explanation, and check the device's history. Ask
whether the activity was expected. Open the address's timeline in Investigation. Set the status to *Investigating*, *Resolved* or *False positive*,
and say why in the note.

**Stop a harmful device:** find it in Devices, choose Block or Isolate, and confirm. **Check that the
result is *enforced*.** Then check that the device really cannot connect.

**Something stopped working:** search for the device in Firewall and Audit. If CogniSecure blocked it,
unblock it and mark the alert as a false positive. For a widespread problem, an administrator can use
the emergency stop.

## Questions

**Does it decrypt traffic?** No. It uses the amount and timing of data, and how each connection ended. It
does not analyse TLS or QUIC handshakes. If an imported capture file contains TLS handshake details, they
are kept for investigation but not scored.

**Which protocols does it analyse?** TCP and UDP, on IPv4 and IPv6. It can block ICMP, and
limits how many ICMP requests one source can send, but does not analyse ICMP in any other way. It reads the name in unencrypted DNS queries on UDP port 53. It cannot read encrypted DNS (DoH or DoT).
Later packet fragments have no port numbers, so they are not analysed, but address rules still block them.

**Why was something alerted but not blocked?** Slow scans, unusual logins to databases and similar services,
possible DNS tunnels, possible Slowloris attacks, and FIN, NULL and Xmas scans only raise alerts by default, because faulty devices and some ordinary software
can look the same. AI verdicts also need approval.

**What can it miss?** Any attack the model was not trained on, attacks spread over many sources, slow
password guessing, slow attacks with few connections or with some replies, large floods inside a single connection, and anything inside encrypted
traffic. An overloaded inline sensor lets extra packets pass without inspecting them. Anyone who can forge an address can also make it look guilty, so use anti-spoofing filters and
mark important devices as trusted or protected.
