# Threat model

What CogniSecure protects, who might attack it, and what is left. [SECURITY](SECURITY.md) describes
each control. This is the team's own analysis, **not an independent review**.

## System and trust boundaries

```mermaid
flowchart LR
  U[Untrusted network] -->|packets| K
  subgraph GW[Gateway: root with NET_ADMIN and NET_RAW only]
    K[Kernel: nftables rules and NFQUEUE] -->|limited packets| S[Sensor and packet parser]
    S -->|collector key| A[API, rules and AI]
    A -->|one transaction, then readback| K
    A --- D[(Database and audit log)]
  end
  P[People: browser] -->|HTTPS, session, two-step sign-in| A
  I[Integrations] -->|API key or OIDC| A
  A -->|no redirects| X[SIEM, webhook or threat feed]
```

Data is untrusted at each arrow that enters a box. The main boundaries are packets into the parser, sensor
reports into the API, requests from people and integrations, and replies from outside services.

## What matters most

1. Management access. A mistake must never lock administrators out.
2. Normal traffic. A wrong block is itself a denial of service.
3. Honest status. A block that failed must never look as if it worked.
4. The audit log, credentials, secrets and backups.

## Threats and controls

| # | Threat | Controls | What is left |
|---|---|---|---|
| 1 | Malformed packets crash or mislead the sensor | Our own bounded parser. It matched Scapy on 8.7 million recorded packets, and was fuzzed. One bad packet cannot stop the sensor | Unknown parser bugs |
| 2 | A flood with no TCP or UDP stops the sensor | Fixed in rc2. **In rc1, 1,000 pings on a quiet network stopped the whole service in passive mode** | |
| 3 | A flood overloads inline inspection | Inspection has a packet limit. The rest pass, are counted and raise an alert. Blocks still apply | **Attacks can pass uninspected during a flood.** This is the chosen trade-off: blocking everything would let a flood cut off the network |
| 4 | Forged addresses get an innocent device blocked | Rules judge outcomes, not first packets. Optional anti-spoofing. Trusted, protected and management addresses. Limits on blocks | With anti-spoofing off (the default) or where it cannot help, forged addresses on the same network can still cause blocks |
| 5 | Replies from a victim get the victim limited | Replies and errors do not count in the ICMP rule. SYN-ACKs show who the client is | |
| 6 | The AI is fooled or wrong | AI verdicts only recommend (`NGFW_ML_ENFORCE=0`), and people approve them. Model files are hashed | **New attacks and traffic can be missed or misjudged.** See [AI_MODEL_VALIDATION](AI_MODEL_VALIDATION.md) |
| 7 | A stolen password | Two-step sign-in, required for administrators in real setups. Lockout counts wrong codes too. Limited sessions | Phishing in real time can capture a code. TOTP does not resist phishing. Use a VPN as well |
| 8 | A stolen session | HttpOnly, Secure, SameSite cookies and CSRF checks. Idle and total time limits. Turning two-step sign-in on or off ends other sessions, and needs the password | A live session can be used until it ends |
| 9 | A stolen collector key | Collectors can only send flows and reports. Keys can expire and be revoked | **False flows and reports can cause blocks and rate limits**, within the guardrails. Use one key for each sensor |
| 10 | Server-side requests or token theft through redirects | Addresses come only from settings. Only HTTP and HTTPS. Redirects are refused | A wrong address in settings |
| 11 | Injection | Strict types. Rules are built from checked values, never text. Parameterised SQL. React escapes text. CSV formulas are neutralised | Unknown flaws |
| 12 | A dishonest administrator | Roles, audit records and no self-approval of grants | **A full administrator is trusted.** Send the audit log to another system |
| 13 | Changes to the audit log | A keyed chain across all files. Missing files are detected | Root access with the key, or restoring older copies of every file |
| 14 | A crash or power cut during a change | Rules change in one transaction. Database upgrades are copied first. Rotation, restores and responses were tested by stopping the process at each step | Failing hardware. A real power cut was not tested |
| 15 | A vulnerable dependency or image | Pinned Python versions and scanners in the release check | Vulnerabilities not yet known or fixed. Images are not signed |
| 16 | Root access or physical access | **Out of scope** | Everything |

## Assumptions

- The gateway is on the path of the traffic, and its operating system is maintained.
- `.env` (which holds every secret) is private. It is backed up separately from the data.
- Clocks are roughly correct. Two-step codes allow about 30 seconds of difference.
- **Device identity is not proven by cryptography.** CogniSecure sees addresses, network behaviour and
  reports from other systems. It does not check device certificates or a TPM, so any of these can be imitated.
- Segmentation and Zero Trust decisions depend on the policy file and on integrations telling the truth.
