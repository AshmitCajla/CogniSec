# Network deployment (Linux)

> **A mistake here can disconnect machines.** Test in a lab first, choose a quiet time, and keep
> **console access that does not use this network**. Our tests used a real Linux kernel and real
> packets between virtual networks. **Physical network cards and production traffic were not tested.**

## Before you start

- [ ] Console access works (keyboard and screen, serial, or your provider's console).
- [ ] You know the address you manage this machine from.
- [ ] You have practised the emergency stop below.
- [ ] Other firewall rules are documented and backed up (`sudo nft list ruleset > before.nft`).
- [ ] Anyone who could be affected knows.
- [ ] Gateway: routing between the networks **already works without CogniSecure**. CogniSecure never
      changes forwarding, routes, NAT, DNS, SSH or interfaces.

## Where it sits

```
Gateway mode:   outside ── [ Linux router + CogniSecure ] ── protected devices
Host mode:      network ── [ Linux machine + CogniSecure ]
```

Gateway mode filters traffic **passing through** the router, not traffic to the router itself. Protect
the router with your own rules. Devices that talk without crossing it are neither seen nor filtered.

## Step 1. Monitor for at least a week

```bash
docker compose -f docker-compose.gateway.yml build
docker run --rm -it --network host --user "$(id -u):$(id -g)" -v "$PWD:/out" cognisecure/ngfw:2.0.0-rc2 \
  python -m ngfw.cli setup --docker --mode monitor --interface eth1 \
    --data /var/lib/cognisecure --no-user --env /out/.env
docker compose -f docker-compose.gateway.yml run --rm cognisecure python -m ngfw.cli doctor
docker compose -f docker-compose.gateway.yml run --rm cognisecure python -m ngfw.cli create-user admin
export SITE_ADDRESS=ngfw.example.com
docker compose -f docker-compose.gateway.yml up -d
```

Use your interface's name instead of `eth1`. The first `doctor` warns that there is no administrator
yet, which is expected. Check that your devices appear under **Devices**, then review the alerts.
**Expect some false alarms from the AI.** In **System health**, every sensor should be reporting, with no lost
flows. Mark scanners, monitoring systems and busy proxies as trusted. Edit `config/policy.yaml` to match your networks, and rebuild.

## Step 2. Enable enforcement

Save the old configuration with `mv .env env.monitor`, then repeat setup with `--mode gateway` (or
`host`). It asks for your management address and makes you type `ENFORCE`. Run `doctor`, then:

```bash
docker compose -f docker-compose.gateway.yml up -d --force-recreate
```

Setup creates new keys, and the new audit key cannot verify the existing log. **Before restarting**,
either copy the old `NGFW_AUDIT_KEY` value into the new `.env` (recommended), or archive the old log
with its key.

- **Management address:** keep it as small as possible, ideally one computer. CogniSecure never filters
  its traffic, even if that computer is attacked. Other firewall rules still apply to it.
- **`--dataplane nfqueue`** inspects packets inline and can react while connections are still opening. It is
  slower, because every packet that no rule has already dropped goes through a Python program. The
  default, `capture`, watches passively and adds rules after connections finish or time out. Failed
  connections are usually clear at once if they are refused, but take 3 seconds (inline) or about 15
  seconds (capture) if nothing answers. [TEST_REPORTS](TEST_REPORTS.md) has the measurements.
- **Never use inline enforcement from 1.2.** It could block normal users.

## Step 3. Prove that it works

Use a test device, never a critical one.

1. In **Firewall**, block the device for 5 minutes. The result must be **enforced**.
2. Confirm the device cannot connect, and that *Packets matched* increases.
3. Delete the rule, and confirm the device can connect again.
4. Run `sudo nft list table inet cognisecure` to see the rules for yourself.
5. Practise the **emergency stop**, confirm traffic flows, then resume.
6. Restart the service, and confirm that your rules come back.

Only then change **Response (SOAR) > Automation level** from shadow to *assisted*. Leave `NGFW_ML_ENFORCE=0`
unless you have measured the AI's false positives on **your** traffic and accept them. *Autonomous* does
not let an unvalidated AI act on its own.

## Emergency stop

```bash
docker compose -f docker-compose.gateway.yml exec cognisecure python -m ngfw.cli emergency-stop
```

It removes every CogniSecure rule and **keeps enforcement off, even after a restart**. It works even if
the API, database or AI is broken. If it says the stop could not be saved, stop the service, or it may
restore its rules. As a last resort:

```bash
docker compose -f docker-compose.gateway.yml stop
sudo nft delete table inet cognisecure
```

To resume, use the **Firewall** page, or replace `emergency-stop` with `resume` in the first command.
In nfqueue mode, also **restart the service** so inline inspection is set up again.

## What happens when something fails

**Each mode has its own policy.** Passive monitoring cannot affect traffic. Inline gateways and host
firewalls **fail open** for traffic that they have not blocked, so a fault does not cut off the network
or lock you out. **Access decisions fail closed**, because allowing access based on old trust data is unsafe.

| Mode | If CogniSecure stops | Existing blocks | Why |
|---|---|---|---|
| Passive monitoring (`none`, or `capture` without enforcement) | Traffic is unaffected, but nothing is detected | None | It is never in the traffic path |
| Gateway or host with `capture` | Other traffic passes. New attacks are not detected | Stay active, **but cannot expire** | Losing the whole network is usually worse than a detection gap |
| Gateway or host with `nfqueue` | Same: `bypass` lets packets skip inspection | Same | Same |
| Zero Trust (`/authz`) | Errors, not approvals. **Set your proxy to deny when it gets an error or no answer** | Not applicable | Old trust data is unsafe |

If traffic must stop when protection fails, use your own default-deny rules. There is no fail-closed
firewall option, high availability or automatic failover.

| Failure | Existing blocks | New attacks | What you see |
|---|---|---|---|
| Service stopped or crashed | Stay, **but cannot expire** | **Not detected** | `/readyz` fails; `CogniSecureDown` alert |
| Inline sensor overloaded | Stay, and still apply to every packet | **Packets over the limit are not inspected**, and scans and SYN floods can be missed | `SENSOR_OVERLOADED` in the audit log; `SensorOverloaded` alert |
| Sensor crashed | Stay | Not detected until restart | The whole service stops, and Docker restarts it |
| API slow or unreachable from the sensor | Stay | Fast inline rules still work. Up to 20,000 flows wait in memory | *Flows lost* and a high-severity audit record if any are lost |
| AI failed | Stay | Rules still work | *Uninspected* alerts; `ModelErrors` alert |
| AI stuck | Stay, **and still expire** | Finished flows wait. Fast inline rules still work | `/readyz` fails |
| Model file altered or missing | Stay, but cannot expire | **Not detected** | Altered: the service will not start. Missing: the API starts but is not ready |
| A rule cannot be applied | The last good rules stay | That rule is **not** enforced | The rule shows *failed*, with an audit record. Retried every 2 seconds |
| Database or Redis unavailable | The last known rules stay | New rules apply, and are saved later. Access decisions fail | Unhealthy status |
| Restore interrupted | Stay, but cannot expire | **Not detected** | The service will not start until the restore has finished |
| Database damaged at startup | Stay, but cannot expire | **Not detected** | The service will not start, rather than start with no users, rules or emergency stop |
| Disk full | Stay | Detected. Audit records wait in memory, but **are lost if you restart before freeing space** | `/readyz` fails; critical log message |
| Scheduled backup failed | Not affected | Not affected | `/readyz` fails; high-severity audit record. Nothing is deleted |
| TLS certificate expired | Not affected | Not affected, but clients refuse to connect | If `NGFW_TLS_CERT_FILE` is set: warnings from 21 days before, then `/readyz` fails |
| Reboot | **None until the service starts** | Not detected until then | Rules return when the service starts. Not tested with a real reboot |
| Rules changed by another tool | Restored within seconds | Detected | Repair counter; warning |
| Emergency stop | **None, until an administrator resumes** | Detected but not blocked | Shown on every page. It survives restarts and restores |

If `/readyz` fails for any reason, Docker does **not** restart the service by itself, because a restart
could lose waiting audit records. Set up alerts for it.
