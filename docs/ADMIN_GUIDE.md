# Administrator guide

Run these commands where CogniSecure runs. With Docker, put
`docker compose -f <file> exec <api|cognisecure>` in front and leave out `--env .env`, because the
container already has its settings.

| Task | Command |
|---|---|
| Readiness report | `python -m ngfw.cli doctor --env .env` |
| Check settings | `python -m ngfw.cli validate --env .env` |
| Add a user | `python -m ngfw.cli create-user NAME --role analyst --env .env` |
| Recover an account | `python -m ngfw.cli reset-password NAME --env .env` |
| Reset someone's two-step sign-in | `python -m ngfw.cli reset-mfa NAME --env .env` |
| Verify the audit log | `python -m ngfw.cli audit-verify --env .env` |
| Back up | `python -m ngfw.cli backup --env .env` |
| **Emergency stop** / resume | `python -m ngfw.cli emergency-stop --env .env` / `resume` |

## First day

1. Give each person their own account with the lowest role they need. Keep **two** administrators, in
   case one is locked out.
2. Set `NGFW_PROTECTED_CIDRS` to your critical servers, and update `config/policy.yaml`.
3. Create a backup, test restoring it on another machine, and store `.env` somewhere safe.
4. Send events to a SIEM. Someone who controls this server could restore an older copy of both the log
   and its `.head` file, and the built-in check **cannot detect that**.
5. Set up [monitoring](DOCKER_DEPLOYMENT.md#metrics-and-alerts), and **send a real test alert to the people who will respond**.
6. Practise the [emergency stop](NETWORK_DEPLOYMENT.md#emergency-stop).

## Accounts

- Passwords need at least 12 characters and no more than 72 bytes, and cannot contain the username.
- Five failed sign-ins within 15 minutes lock an account for 15 minutes. An administrator can unlock it
  sooner. **Anyone who can reach the sign-in page can lock an account by guessing**, so limit who can
  reach it.
- Changing a user's role, password or status signs them out everywhere. The last active administrator
  cannot be removed, disabled or demoted.
- **Two-step sign-in** (TOTP codes and recovery codes) is required for administrators in real setups. Set
  `NGFW_REQUIRE_MFA` to change this. Wrong codes count towards the same lockout. An administrator
  cannot reset their own, so another must, or use `reset-mfa` on the server. **Confirm who is asking first.**
- Two-step sign-in does not cover API keys or OIDC. The `mfa_passed` value in Zero Trust covers access
  decisions, **not** signing in to the console. Codes can be phished, so also limit who can reach the console.
- There is no self-service password reset. Each user can have 10 sessions (`NGFW_MAX_SESSIONS`), and signing in again ends the oldest.
- Give API keys an expiry date (the console suggests a year). Keys made before 2.0.0-rc2 never expire.
  Expired keys stay in the list. Revoke unused keys in **Users and roles > API keys**.

## Automation

Scan, flood and brute-force rules judge how connections **turned out**. Opening many connections is
normal, and only failed or empty ones count as probes. Slow scans, unusual numbers of service logins,
possible DNS tunnels, possible Slowloris attacks, and FIN, NULL and Xmas scans **only raise alerts** at every level,
unless you set `NGFW_PROT_SLOW_SCAN_ACTION` or `NGFW_PROT_SLOWLORIS_ACTION` to `BLOCK`. Too many ICMP
requests get a rate limit.

**Mark these as trusted:** vulnerability scanners, monitoring systems, busy proxies, and servers that run
many short SSH jobs. Trusted devices skip these rules in both passive and inline modes, and playbooks
cannot act on them without approval.

| Level | Scan and flood rules, threat intelligence, segmentation | AI verdicts (`NGFW_ML_ENFORCE=0`) |
|---|---|---|
| Shadow | Recorded only | Recorded only |
| Supervised | **Wait in the approval queue.** Nothing is blocked until a person approves it | Wait in the approval queue, marked as AI recommendations |
| Assisted | Act within guardrails | Disruptive steps wait for approval, or are only recommended |
| Autonomous | Act within guardrails | **The same as assisted** |

Supervised mode proposes the shipped playbook step that would carry out the rule (for a port scan,
*Block source* in PB-02). Approving it installs the rule and reads it back from the kernel. Undo
(**Response > Incident response**, or `POST /api/v1/soar/rollback/{approval id}`) removes only that rule.
The same attacker gets one request at a time, across the API and the inline sensor. Requests do not
count towards the limit of automatic blocks a minute.

While `NGFW_ML_ENFORCE=0`, AI verdicts also cannot raise anyone's behaviour risk, so they cannot end access
sessions.

With `NGFW_ML_ENFORCE=1`, assisted asks before its more disruptive playbook steps, and autonomous asks
for nothing. **Guardrails** apply to automation at every level:

- Protected networks and allow-listed addresses are not blocked by automated rules. Playbook checks
  cover the main steps, so review playbooks before turning on AI enforcement.
- No more than 60 automated blocks a minute and 5 isolations in 5 minutes, counted separately by the
  API and by the inline data plane. During a large attack, **the limit also stops further automatic
  blocks**.
- Management networks are never filtered, even by administrators.

## Deciding whether to trust the AI

The bundled models **do not meet** the requirements in
[EXPERIMENTAL_METHODOLOGY](EXPERIMENTAL_METHODOLOGY.md#requirements-before-the-ai-may-block-by-itself).
Leave `NGFW_ML_ENFORCE=0` unless your own evidence meets those requirements **and** all of these are true:

1. You ran it in shadow mode on your own traffic for at least two weeks, including busy periods.
2. People reviewed a representative sample, **including flows labelled benign**, to find missed attacks.
3. False positives and missed attacks are low enough for the harm each could cause.
4. Input drift is within limits, and someone is responsible for checking again.

If not, retrain on your own labelled data and repeat these checks. See
[Maintenance](MAINTENANCE.md#replace-the-ai-model).

## Change secrets

| Secret | How |
|---|---|
| `JWT_SECRET` | Copy the current value to `JWT_SECRET_PREVIOUS`, set a new `JWT_SECRET` (`openssl rand -hex 32`) and restart. After 8 hours, remove the previous value and restart. **If it leaked, skip the previous value.** Everyone is signed out |
| `NGFW_AUDIT_KEY` | Stop the service. Verify and archive the log, its `.head` file **and the old key** together. Move both files out of the way, set a new key and start |
| `NGFW_MFA_KEY` | **Changing it stops every authenticator app from working.** If it leaked, stop the service, set a new key and restart. Then run `reset-mfa` for each person, starting with yourself. Recovery codes still work until then |
| `NGFW_METRICS_TOKEN`, `NGFW_PEP_TOKEN` | Change both sides and restart |
| API keys | Create a new key, switch to it, then revoke the old one |
| Passwords | Use the console or `reset-password`. All sessions end |
