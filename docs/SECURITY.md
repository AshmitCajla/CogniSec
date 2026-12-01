# Security architecture

## What it protects against

| Threat | Protection |
|---|---|
| Someone on the network using the API | Deny by default, sessions, roles, rate limits and HTTPS |
| Malicious traffic data | Strict parsing, size and range limits, and no commands built from text. React escapes displayed text |
| Stolen passwords | Two-step sign-in, required for administrators in real setups. It can still be phished |
| Tokens leaked by redirects | Outgoing requests refuse redirects, and go only to addresses in the settings |
| Mistakes by administrators | Confirmations, rule checks, management networks, change history and emergency stop |
| Automation mistakes | Shadow mode, guardrails, trusted devices and approvals. By default, AI verdicts only recommend and cannot end sessions |
| Someone approving their own request | The requester of a temporary grant is recorded, and cannot approve it |
| Restoring old access | Restoring a backup ends all sessions and grants, and keeps an active emergency stop |
| Tampering with the audit log | Keyed hash chain and an authenticated `.head` file |
| Tampering with model files | Hashes are checked before loading; the manifest can be pinned |
| A compromised proxy user claiming another identity | A shared proxy secret. Roles come from CogniSecure's own directory |

**Not protected against:** someone with root access on the server, a compromised administrator, theft of
both `.env` and the data, restoring older copies of both audit files, physical access, or attacks that do
not cross the gateway. Attacks spread over many sources, slow password guessing, slow attacks with few
connections and large floods inside a single connection can evade the rules. An overloaded inline sensor lets extra traffic pass uninspected. Attackers can also
**fake source addresses to get someone else blocked**. Protect important systems with
`NGFW_PROTECTED_CIDRS`, and block fake addresses at your network edge.

## Trust boundaries

- **API:** every request under `/api`, `/ws`, `/metrics` and `/docs` needs credentials, except sign-in.
  `/healthz` and `/readyz` are open and show only basic status.
- **Collectors are trusted to describe traffic honestly.** A stolen collector key can submit fake flows
  and cause addresses to be blocked, within the guardrails. **It can also send false sensor reports.** A false
  ICMP flood report can get an address rate-limited, and a false Slowloris report can get it blocked if you
  allow that. Trusted, protected and management addresses are never affected. Reports are audited.
  Give each sensor its own key, with an expiry date.
- **`mfa_passed` is the calling integration's word.** CogniSecure cannot check MFA without an identity
  provider, so only give the analyst role to integrations that check it themselves.
- **DNS names in queries are sent from sensors to the API** to detect tunnels. They are used in memory and
  are not stored, except that a tunnel alert names the parent domain.
- **The sensor and API run as root in the gateway container,** with only NET_ADMIN and NET_RAW. They share
  the host's network, so a flaw in either could affect the host's networking. The monitoring and demo
  containers do not run as root.
- **`/authz` trusts identity headers only from a proxy that knows `NGFW_PEP_TOKEN`.** That proxy must
  authenticate users and remove any identity headers they send.

## Standards

The design uses ideas from NIST SP 800-207 (Zero Trust), the NIST Cybersecurity Framework and OWASP
guidance. **No formal assessment was done, and CogniSecure has no certification.** The CERT-In and DPDP
helpers are tools, not proof of compliance, and need legal review.

## Recommendations

1. Keep `NGFW_REQUIRE_MFA=admin` or `all`, and allow only administrators' networks to reach the console,
   ideally through a VPN. Two-step codes do not resist phishing.
2. Send audit events to a SIEM on another machine.
3. Encrypt the disk and backups, and keep `.env` in a secret manager.
4. Pin the model with `NGFW_MODEL_DIGEST`, stored separately from the model.
5. Update every month, and rebuild the image to include operating system fixes.
6. Arrange an independent penetration test before production use.

## Report a vulnerability

**BLOCKED: the project's owner must choose a private contact** before sharing CogniSecure with anyone else.
Until then, contact the maintainers privately, and **do not open a public issue**.

Please include the version, the affected part, how to reproduce it and its effect. Use your own test
system. **Never include real passwords, keys, `.env` files, audit logs or other people's data,** and never
test a system that you do not have permission to test.

The owner should then: confirm receipt, reproduce the problem privately, fix it with a regression test,
agree a publication date with the reporter, and name the affected versions in the release notes. These
are steps to follow, **not a promised response time**.
