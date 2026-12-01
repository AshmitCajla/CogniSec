# Troubleshooting

Start with `python -m ngfw.cli doctor --env .env`. With Docker, use
`docker compose -f <file> exec <service> python -m ngfw.cli doctor` and
`docker compose -f <file> logs --tail 100 <service>`.

## I'm locked out, or something important was blocked

1. Use the machine's console and run
   `python -m ngfw.cli emergency-stop --env .env`
   ([Docker](NETWORK_DEPLOYMENT.md#emergency-stop)).
2. If that fails, **stop CogniSecure first**, then run `sudo nft delete table inet cognisecure`.
3. Still blocked? Another rule is responsible. Check `sudo nft list ruleset`.
4. Find the cause in **Investigation** (search for the address), fix the rule, then resume.

Never use `nft flush ruleset`. It deletes **all** firewall rules, including ones that protect the machine.

## It will not start

| Message | What to do |
|---|---|
| `startup refused: …` | Fix the setting it names. `validate` lists them all |
| `NGFW_MGMT_CIDRS must name…` | Add the address you manage the machine from |
| `… has been altered`, or files differ from the manifest | The model was changed or is incomplete. Restore it from the release. **Do not create a new manifest to hide the problem** |
| `NGFW_… must be a number`, or is out of range | Fix that setting. Invalid values stop startup instead of being ignored |
| `a restore to … was interrupted` | Run the restore again. **Do not delete the marker file** to get around this |
| `… was made by a newer version` | Use that version, or restore an older backup. Nothing was changed |
| `NGFW_REQUIRE_MFA needs NGFW_MFA_KEY` | Add the key from your saved `.env`. Only make a new one if nobody has set up two-step sign-in |
| `file is not a database` | The state database is damaged. Keep it for investigation, then [restore a backup](BACKUP_AND_RECOVERY.md#restore) |
| `NGFW_STATE must be sqlite or redis` | Use setup. In-memory state is lost on restart |
| `needs CAP_IFACE` | Set the interface to watch |
| `nft binary not found`, or `NET_ADMIN is required` | Install nftables. Use root, or the gateway Compose file |
| `Refusing to start the inline data plane` | Use setup with `--mode gateway` or `--mode host` |
| Port in use | Another program is using port 8000. Stop it or set `NGFW_PORT` (with Docker, change the Compose file, Caddy's `UPSTREAM` and the health check too) |
| Permission denied on the data folder | It must belong to the user running the service. Do not use `chmod 777` |

## I can't sign in

- **Signing in seems to work, then returns to the sign-in page:** you are using HTTP. Except in the demo,
  the console needs HTTPS.
- **Invalid credentials, or temporarily locked:** wait 15 minutes, ask an administrator to unlock the
  account, or run `reset-password`.
- **The code is not accepted:** check that your phone's clock is automatic. Each code works once, so wait for a
  new one. Otherwise use a recovery code, or ask an administrator to reset two-step sign-in. If **everyone's**
  codes fail, `NGFW_MFA_KEY` may be missing or may have changed. Check the service log, and restore the old key.
- **Only a setup page is shown:** your role must use two-step sign-in, so set it up.
- **Too many requests:** wait a minute. Behind a proxy, everyone shares one limit unless
  `FORWARDED_ALLOW_IPS` is set.
- **Certificate warning:** expected with `SITE_ADDRESS=localhost`. Trust Caddy's root certificate or use a
  real domain. Do not get used to ignoring certificate warnings.
- **No users exist:** run `create-user`, using the **same** `.env` as the service.

## No traffic appears

1. Check `NGFW_DATAPLANE` and `CAP_IFACE`. With `none`, flows must come from a collector.
2. The log should say `listening on <interface>` or `bound to NFQUEUE`.
3. Test with `sudo tcpdump -i <interface> -c 5`. If this shows nothing, the traffic does not cross that
   interface. A switch normally hides other devices' traffic, so use a gateway, or a mirror (SPAN) port.
4. Unfinished flows take about 15 seconds to appear.
5. Collectors: **401** means a bad or revoked key, **403** the wrong role, and **422** invalid data.
6. After an emergency stop in nfqueue mode, resume **and restart the service**.

## Rules don't work

| Result | Meaning |
|---|---|
| Simulated | This deployment does not enforce rules |
| Emergency stop | An administrator stopped all enforcement. Resume it when it is safe |
| Alert only | This rule type does not block by default |
| Failed | See the error on the Firewall page. **Treat that traffic as unprotected** |
| Suppressed | See the reason in the alert: shadow mode, a guardrail or an AI recommendation |
| Enforced, but the traffic continues | See below |

If a rule is enforced but traffic continues, check that it matches the **right IP version** and
direction, and that the traffic crosses this machine. In gateway mode, traffic to the gateway itself is
not filtered. Also check that neither end is in a management network. If *Packets matched* stays at
zero, the rule does not match.

"Refused: this would affect the management network" is protection against locking yourself out. Make the
rule more specific.

## Other problems

| Problem | What to do |
|---|---|
| Too many AI alerts | Check *Input drift* on the AI model page. The model may not suit your network. Leave `NGFW_ML_ENFORCE=0`, and see [Maintenance](MAINTENANCE.md#replace-the-ai-model) |
| The simulator button is missing | It needs the demo model (`NGFW_DETECTOR=ensemble`), outside production |
| A sensor is not reporting, or flows are lost | Check its log and key, and whether the API is overloaded. A key can be replaced without restarting the API |
| Everyone was signed out after a restore | This is expected. It stops ended sessions from coming back |
| Enforcement is still stopped after a restore | The emergency stop was on, or its state could not be read. Check the rules, then run `resume` |
| A device is suddenly non-compliant | Its last posture report is more than 24 hours old. Send reports more often, or change `NGFW_POSTURE_MAX_AGE` |
| `audit_writable: false` | **Free some disk space before restarting**, or the waiting records are lost |
| A busy proxy or scanner is blocked | Trust it, or raise the matching `NGFW_PROT_…` limit |
| `SENSOR_OVERLOADED` | Too many packets. Some pass uninspected, but blocks still apply. Find the source of the traffic, or use faster hardware |
| Anti-spoofing counts or drops normal packets | Traffic may leave and return by different routes. Use `NGFW_ANTISPOOF=off` or `monitor` |
| *Earlier log files missing* | Put back any archived files. If nobody archived them, treat it as an incident. See [INCIDENT_RESPONSE](INCIDENT_RESPONSE.md) |
| Audit check failed | **Treat it as a possible security incident.** Keep the log, its `.head` file and the key, and compare them with backups and your SIEM. If the key changed recently, test with the old one |
| A `.torn-…` file appeared | A crash interrupted a write. The unfinished record was moved there, and the rest of the log is intact |
| `/readyz` returns 503 | It names the failing check. `/healthz` may still be OK, because it only shows that the process is running |
| Rules were "changed outside CogniSecure" | Find what else edits nftables, such as another tool or person |
| The service keeps restarting | Often the sensor has failed. Look for `stopped unexpectedly` in the log |
| The console says *Reconnecting* | The proxy may not support WebSockets, or `Host` is not passed on |
| Out of memory, or slow | Check CPU and the rate of incoming flows. One process handles flows in order, so more clients do not make it faster |
| Docker build cannot download packages | Building needs internet access. Try again if a download timed out |

When asking for help, include the version, the `doctor` report and relevant log lines. **Never share
`.env`, API keys, backups or the database.** Remove private addresses and usernames first.
