# Incident response

For CogniSecure administrators. Follow your organisation's own plan first, including any legal duty to report.

## First steps for any incident

1. **Do not delete anything.** Keep the audit log, the database, and backups.
2. Copy the evidence: `python -m ngfw.cli backup --env .env --out /another/disk`.
3. Check the log: `python -m ngfw.cli audit-verify --env .env`. Write down the result.
4. Note the time, who is involved and what you see. Use the alert's notes in the console too.

## A normal device or service is blocked

1. On **Firewall**, find the rule and read its reason and state. Remove it, or use **Undo** on the Response page.
2. **Undo only removes rules that the response created.** It lists rules that could not be removed, and things it
   cannot undo, such as ended sessions.
3. If it could happen again, trust the device, add it to `NGFW_PROTECTED_CIDRS`, or change the rule's limit.
4. Many wrong blocks? Change the automation level to **shadow**. Existing rules stay, so remove them separately.

## Network trouble that may be caused by CogniSecure

1. On the gateway: `python -m ngfw.cli emergency-stop --env .env`. It removes only CogniSecure's rules, and works without the API.
2. If that fails, as root: `nft delete table inet cognisecure`.
3. **The network is not protected by CogniSecure until you run `resume`.** Fix the cause first.

## Blocks are failing

`ENFORCEMENT_FAILED`, or the EnforcementFailing alert, means **treat that traffic as not blocked**. Block it
with another device if needed. Read the kernel error on the Firewall page, and look for other firewall
tools changing rules. CogniSecure keeps retrying.

## A response is partial, failed or interrupted

Open it on the Response page. Each step shows what it did. `STILL ACTIVE` lists rules that a failed step
could not undo. **Interrupted** means that the service stopped partway, so compare its rules with the
Firewall page. Then finish it or undo it.

## A stolen password, phone or key

| What | Do this |
|---|---|
| Password | An administrator resets it. This ends their sessions. Check what they did in the audit log |
| Phone | Confirm who is asking, for example in person. Then **Reset two-step** in the console, or `python -m ngfw.cli reset-mfa NAME` |
| Recovery codes | The user makes new ones, which cancels the old ones |
| API key | Revoke it. Check its reports and flows, and any rules they caused, then make a new key that expires |
| `.env` file | **Assume that every secret in it is known.** Make new secrets. Keep the old `NGFW_AUDIT_KEY` safe, with the old log, to verify past records. After changing `NGFW_MFA_KEY`, everyone must set up two-step sign-in again |

## The audit log fails verification

Keep every file, including `.head`, `.torn-*` and the numbered ones. Compare them with a backup and with
your SIEM. **"Missing earlier files" may just mean that they were archived.** Put them back and check again.
`--partial` only checks what is left, and says that it is not complete. Anything else could be tampering
or disk damage, so treat it as an incident.

## A sensor is overloaded or stopped

Existing blocks still apply. **Some or all new traffic is not inspected.** Find the source of a flood and
stop it before it reaches the gateway. Then check the sensor's service, interface and key.

## Data loss or a damaged server

Follow [BACKUP_AND_RECOVERY](BACKUP_AND_RECOVERY.md). If a restore is interrupted, CogniSecure will not
start. Run the restore again. An emergency stop pressed in between is remembered.

## Afterwards

Write down the cause, what people and systems did, and how long it took. Add a regression test if
CogniSecure was at fault. [COMPLIANCE helpers](SECURITY.md#standards) are not proof of compliance.
