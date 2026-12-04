# CogniSecure: offline demo runbook (gateway on this Mac)

**Status (4 December 2026):** the `cs-offline` VM is deployed and `scripts/offline-gateway.sh verify`
passes. The full rehearsal (`team-demo.sh` with the local settings) ended with **`RESULT: PASS`**; the
evidence is in `~/CogniSecure-local/results/team-demo-20261204-103833.json`.

**The tunnel is not in the WireGuard app.** The app sends its encrypted packets only over the Mac's
Wi‑Fi (en0), so it cannot reach a VM on the Mac's own bridge (its log says `sendto: no route to host`).
The offline tunnel uses the command-line `wg-quick` instead: `scripts/offline-gateway.sh tunnel-up`
(asks for your Mac password) and `tunnel-down`. The Azure tunnel `cs-gw2` stays in the app.

This is the backup to the Azure gateway (`TEAM_DEMO_RUNBOOK.md`). It does **not** need the internet: the gateway is
an Ubuntu 24.04 VM running **on this Mac** (Multipass, arm64, 4 CPUs, 6 GB, 30 GB), installed by the
same `deploy/cloud/gateway-install.sh` as the Azure VM. The Mac connects to it over WireGuard with a
**lab-only** tunnel, so a venue network that blocks WireGuard, or no network at all, cannot stop it.

| | Azure gateway (main) | Offline gateway (backup) |
|---|---|---|
| Gateway | Azure VM, public address | Multipass VM `cs-offline`, `192.168.252.x` (on the Mac) |
| WireGuard tunnel | `cs-gw2` in the WireGuard app: all IPv4 through the gateway | `cs-local` with `wg-quick` (`scripts/offline-gateway.sh tunnel-up`): only `10.66.0.1/32` and `10.88.0.0/24` |
| Settings | `~/CogniSecure-cloud/demo.env` | `~/CogniSecure-local/demo.env` |
| Session, CA, evidence | `~/CogniSecure-cloud/` | `~/CogniSecure-local/` |
| Dashboard | <https://10.66.0.1:8443> | <https://10.66.0.1:8443> (same address, other gateway) |
| Lab target | `http://10.88.0.2:8080` | `http://10.88.0.2:8080` |
| Mac's VPN address | 10.66.0.2 | 10.66.0.2 |

What is the same: the product, the installer, the lab target in its own namespace, NFQUEUE inline
inspection, nftables enforcement on a real Linux kernel, supervised mode, the AI scoped to
`10.88.0.0/24`, the audit chain, and `scripts/team-demo.sh`. What differs: the gateway runs on the
presenter's Mac instead of in a data centre, and the Mac's internet traffic does not go through it (so
the demo does not show "HTTPS to a public site through the gateway"; the preflight says
"lab-only tunnel" for that).

All commands run in Terminal in the repository folder (the checkout of this branch).

## Start (5 minutes before)

1. **Start the VM** (it does not start itself after a reboot of the Mac):
   ```bash
   scripts/offline-gateway.sh start
   ```
   It prints `VM cs-offline at 192.168.252.N`. Then check the gateway (all lines PASS or INFO):
   ```bash
   scripts/offline-gateway.sh verify
   ```
2. **Tunnel.** In the WireGuard app, make sure **cs-gw2** (and **cs-local**, if it is still listed
   there) is **not** active. Then:
   ```bash
   scripts/offline-gateway.sh tunnel-up
   ```
   Type your Mac password. Expected: `tunnel up: gateway 10.66.0.1 answers`.
3. **Reset** any block left from a rehearsal:
   ```bash
   CS_DEMO_ENV=~/CogniSecure-local/demo.env scripts/team-demo-reset.sh
   ```
   Expected: `kernel rules for this Mac (10.66.0.2): none`.
4. **Dashboard.** <https://10.66.0.1:8443>. Accept the certificate warning (this gateway made its own
   certificate). Sign in as `admin` with the offline gateway's password and authenticator code (its
   own account, not the Azure one: see [First-time setup](#first-time-setup)).

## The demonstration

```bash
CS_DEMO_ENV=~/CogniSecure-local/demo.env scripts/team-demo.sh
```

Same sequence and script as `TEAM_DEMO_RUNBOOK.md`: preflight → health → normal traffic → type `yes`
→ bounded scan of 10.88.0.2 → approval request (nothing blocked yet) → **you click Approve** in the
dashboard → kernel rule, counter, capture, target log, console still answers → undo → recovery →
scoped AI step (type `yes`; autonomous for this step only, then back to supervised) → audit chain.

**Approve only once.** After the AI step the scan's last flows can raise a second approval request
for the Mac. The script rejects it by itself (`late approval request ... rejected`); do not click
**Approve** on it, or the Mac is blocked again (fix: `team-demo-reset.sh`, see Troubleshooting).
It ends with `RESULT: PASS`. Evidence: `~/CogniSecure-local/results/team-demo-*.json`.

Differences you will see:

- Preflight: `lab-only tunnel: only 10.66.0.1 and 10.88.0.0/24 go through utunN; the default route stays
  on en0 (egress check does not apply)`.
- Normal traffic: `lab-only tunnel: public HTTPS and DNS do not cross the gateway, so they are not checked`.

To show the firewall yourself while the Mac is blocked:

```bash
scripts/offline-gateway.sh ssh sudo nft list chain inet cognisecure forward
```

```bash
curl -m 3 http://10.88.0.2:8080/health
```

## Stop

1. `scripts/offline-gateway.sh tunnel-down` (asks for your Mac password).
2. `scripts/offline-gateway.sh stop` (frees the VM's 6 GB of memory; everything on it is kept).

## Switch between cloud and local

| To | Do |
|---|---|
| Azure → offline | WireGuard app: Deactivate **cs-gw2**. Then `scripts/offline-gateway.sh tunnel-up`. Then run every demo command with `CS_DEMO_ENV=~/CogniSecure-local/demo.env` in front. Reload the dashboard tab and sign in again (a different gateway). |
| Offline → Azure | `scripts/offline-gateway.sh tunnel-down`, then WireGuard app: Activate **cs-gw2**. Run the commands without `CS_DEMO_ENV` (they default to `~/CogniSecure-cloud/demo.env`). Sign in again in the dashboard. |

Tip, to avoid typing it each time in one Terminal window: `export CS_DEMO_ENV=~/CogniSecure-local/demo.env`
(and `unset CS_DEMO_ENV` to go back to Azure). The two gateways never share session, CA or state
files, so a stale sign-in from one cannot be used against the other.

## Troubleshooting

| Problem | Do this |
|---|---|
| `scripts/offline-gateway.sh start` hangs or the VM has no address | `multipass list`; if it says `Unknown`, quit and reopen Multipass (menu bar icon → Quit, then `open -a Multipass`), or `sudo launchctl kickstart -k system/com.canonical.multipassd` (asks for your Mac password) |
| The VM's address changed (`192.168.252.N` differs from `~/CogniSecure-local/demo.env`) | `scripts/offline-gateway.sh deploy` (updates `demo.env` and `cs-local.conf`; keeps the console data and password), then `scripts/offline-gateway.sh tunnel-down` and `tunnel-up` |
| `tunnel-up` says `10.66.0.1 does not answer` | Is the VM running (`scripts/offline-gateway.sh status`)? `tunnel-down`, then `tunnel-up`. Check `scripts/offline-gateway.sh ssh sudo wg show` shows peer `10.66.0.2/32` with a recent handshake |
| Preflight: `route to 10.88.0.2 uses en0` | The tunnel is not up: `scripts/offline-gateway.sh tunnel-up` |
| `tunnel-up` says `deactivate the tunnel in the WireGuard app first` | WireGuard app: Deactivate **cs-gw2** (or an old **cs-local** imported in the app; you can delete that one) |
| The tunnel is Active in the WireGuard app but nothing loads; the app's log says `sendto: no route to host` | Expected: the app cannot reach the VM (it sends only over Wi‑Fi). Deactivate it in the app and use `scripts/offline-gateway.sh tunnel-up` |
| Preflight: `the default route uses the tunnel` | **cs-gw2** (full tunnel) is active but you use the local settings. Deactivate it, or unset `CS_DEMO_ENV` |
| `STOPPED: ...` after a step | `CS_DEMO_ENV=~/CogniSecure-local/demo.env scripts/team-demo.sh --from wait-approval` (or `verify-block`, `undo`, `ai-attack`, `audit`) |
| `the session expired` | `CS_DEMO_ENV=~/CogniSecure-local/demo.env scripts/team-demo.sh login`, then `--from` |
| Forgot the offline admin password | `scripts/offline-gateway.sh ssh -t sudo docker exec -it cs-cloud-gateway python -m ngfw.cli reset-password admin --env /var/lib/cognisecure/cs.env` |
| The Mac is left blocked | `CS_DEMO_ENV=~/CogniSecure-local/demo.env scripts/team-demo-reset.sh`. Last resort: `scripts/offline-gateway.sh ssh sudo docker exec cs-cloud-gateway python -m ngfw.cli emergency-stop --env /var/lib/cognisecure/cs.env` |
| Gateway unhealthy | `scripts/offline-gateway.sh verify`; repair with `scripts/offline-gateway.sh deploy` (idempotent) |
| Mac is slow | The VM takes 6 GB and 4 CPUs. Close other apps; stop the VM after the demo |
| The Mac is blocked after the demo, and reset says `nothing_active` but still lists a rule | A second approval was approved (see "Approve only once"). Undo it in the console (**Response (SOAR)** → that incident → **Undo**), then run the reset again |
| Anything else | `scripts/offline-gateway.sh tunnel-down`: the Mac's own network is untouched by this tunnel anyway |

## First-time setup

Needs the internet once (packages and the Ubuntu image); after that, none. If `create` fails with
`Hash ... does not match` (Multipass's own download gave up on a slow network), download the image
with curl (resumable) and run `create` again; it uses the file when it is there:

```bash
curl -fL -C - --retry 20 -o ~/CogniSecure-local/noble-arm64.img https://cloud-images.ubuntu.com/releases/server/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-arm64.img
```

```bash
brew install --cask multipass            # asks for your Mac password
brew install wireguard-tools             # wg-quick, for the lab-only tunnel
df -h /System/Volumes/Data               # needs 15 GB or more free
scripts/offline-gateway.sh create        # VM cs-offline: 24.04, 4 CPUs, 6 GB, 30 GB, SSH key in ~/CogniSecure-local
scripts/offline-gateway.sh deploy        # cloud-deploy.sh with the VM's address; asks for a NEW console password (12+)
scripts/offline-gateway.sh ai-scope      # NGFW_ML_ENFORCE=1 with NGFW_ML_ENFORCE_SCOPE=10.88.0.0/24, as on Azure
```

Then `scripts/offline-gateway.sh tunnel-up` (do **not** import `cs-local.conf` into the WireGuard app:
the app cannot reach the VM, see the status note at the top). Sign in once to <https://10.66.0.1:8443> as `admin` and set up the
authenticator (scan the QR code into your authenticator app; it shows up as a second CogniSecure entry).

`deploy` builds the image on the VM (about 5–10 minutes on 4 cores, but much longer when the VM's
internet is slow). Faster: build it on the Mac with Docker Desktop and copy it in, which is what the
current VM was set up with:

```bash
git archive HEAD | docker build --platform linux/arm64 -t cognisecure/ngfw:offline-arm64 -
```

```bash
scripts/offline-gateway.sh deploy --prebuilt cognisecure/ngfw:offline-arm64
```

Either way it writes, all mode 600 in
`~/CogniSecure-local` (mode 700, outside the repository): `demo.env` (VM address, SSH key path,
`CS_TUNNEL=lab-only`), `cs-local.conf` (the lab-only WireGuard file; it holds the Mac's private key for
this gateway), `vm_key` (SSH key for the VM). The Azure files in `~/CogniSecure-cloud` are not touched.

To remove everything: `scripts/offline-gateway.sh tunnel-down`, `multipass delete --purge cs-offline`,
`rm -rf ~/CogniSecure-local`.
