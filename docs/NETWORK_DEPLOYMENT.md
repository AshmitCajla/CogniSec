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
docker run --rm -it --network host --user "$(id -u):$(id -g)" -v "$PWD:/out" cognisecure/ngfw:1.2.0 \
  python -m ngfw.cli setup --docker --mode monitor --interface eth1 \
    --data /var/lib/cognisecure --no-user --env /out/.env
docker compose -f docker-compose.gateway.yml run --rm cognisecure python -m ngfw.cli doctor
docker compose -f docker-compose.gateway.yml run --rm cognisecure python -m ngfw.cli create-user admin
export SITE_ADDRESS=ngfw.example.com
docker compose -f docker-compose.gateway.yml up -d
```

Use your interface's name instead of `eth1`. The first `doctor` warns that there is no administrator
yet, which is expected. Check that your devices appear under **Devices**, then review the alerts.
**Expect false positives from the AI.** Edit `config/policy.yaml` to match your networks, and rebuild.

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
- **`--dataplane nfqueue`** inspects packets inline, and can block from the packet that triggers a rule.
  It is slower: our packet parser alone handled about 20,000 packets a second on one core. The default,
  `capture`, watches passively and adds rules after detecting an attack. In our lab, both had a rule
  visible about 3.5 seconds after a scan began.

## Step 3. Prove that it works

Use a test device, never a critical one.

1. In **Firewall**, block the device for 5 minutes. The result must be **enforced**.
2. Confirm the device cannot connect, and that *Packets matched* increases.
3. Delete the rule, and confirm the device can connect again.
4. Run `sudo nft list table inet cognisecure` to see the rules for yourself.
5. Practise the **emergency stop**, confirm traffic flows, then resume.
6. Restart the service, and confirm that your rules come back.

Only then change **Response > Automation level** from shadow to *assisted*. Leave `NGFW_ML_ENFORCE=0`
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

| Failure | Existing blocks | New attacks | Other traffic | What you see |
|---|---|---|---|---|
| Service stopped or crashed | Stay active, **but cannot expire** | **Not detected** | Allowed (fail-open) | `/readyz` fails; `CogniSecureDown` alert |
| Sensor crashed | Stay active | Not detected until restart | Allowed | The whole service stops; Docker restarts it |
| AI failed | Stay active | Scan and flood rules still work | Allowed | *Uninspected* alerts; `ModelErrors` alert |
| A rule cannot be applied | The last good rules stay | That rule is **not** enforced | Allowed | Rule shows *failed*; critical audit record. Retried every 2 seconds |
| Database unavailable | The last known rules stay | New rules apply but are not saved yet | Allowed | Unhealthy status; saved when it returns |
| Reboot | **None until the service starts** | Not detected until then | Allowed | Rules return when the service starts |
| Rules changed by another tool | Restored within seconds | Detected | May be allowed briefly | Repair counter; warning alert |

CogniSecure **fails open** for traffic it has not blocked, so a fault does not take down the network. If
you need traffic to stop when protection fails, use your own default-deny rules. There is no fail-closed
option, high availability or automatic failover.

Detection can also be delayed or missed if traffic exceeds what the service can process. Watch for
dropped flows in the service log.
