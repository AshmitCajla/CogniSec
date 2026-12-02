# Live demonstration runbook

This runbook covers CogniSecure v2.0.0-rc2 plus the `demo/tonight-live-prototype` changes, in an isolated
lab on one computer. It uses real packets, real detection, a human approval, a real Linux kernel firewall
rule and an undo, and every step is checked. It is a **working isolated-lab prototype with demonstrated
real enforcement**. It is not a production deployment: see [section M](#m-known-limitations-and-honest-claims).

```
client   10.66.1.20 ─┐                                       ┌─ target 10.66.2.10:8080 (HTTP)
                     ├── clients ── gateway (CogniSecure) ── servers
attacker 10.66.1.66 ─┘    10.66.1.2   inline NFQUEUE + nftables   10.66.2.2
                                              │ management only
                                   console: https://localhost:8443
```

The client and attacker reach the target only **through** the gateway. In the gateway's own network
namespace, the Linux kernel hands each packet to CogniSecure (NFQUEUE) and enforces its rules with
nftables. The `make demo-up` target is a different thing: the older demo with **simulated** traffic. This
runbook uses only the `live-*` targets.

## A. Prerequisites

- Docker Desktop (or Docker Engine on Linux) with Compose v2, about 6 GB of free memory and 10 GB of disk.
- Python 3.10 or newer on this computer (standard library only), and `make`.
- An authenticator app (any TOTP app) on your phone, for the administrator's two-step sign-in.
- No internet access is needed once the images are built. The first build downloads packages, and
  `caddy:2.8-alpine` is pulled if it is missing.

Isolation, checked by `make live-health` every time:

- No container uses host networking. The lab networks have Docker's NAT to the outside turned off.
- A one-shot container removes each node's default route, and the nodes cannot add one back
  (no NET_ADMIN or NET_RAW).
- Only the gateway has NET_ADMIN, and it uses it inside its own namespace. **This computer's firewall is
  never changed.**
- The API listens on the gateway's loopback only. The HTTPS console is published on `127.0.0.1:8443`.
  A separate nftables table (`lab/live/node/mgmt-guard.nft`) drops console and API connections from every
  lab node.
- The traffic generator (`lab/live/node/trafficgen.py`) refuses any destination outside `10.66.2.0/24`
  before sending anything. It caps its rate, stops after at most 60 seconds, and prints exact counts.

## B. Startup commands

```bash
make live-up
```

`make live-up` checks Docker, builds `cognisecure/ngfw:live-demo` from this checkout, and validates the
lab file. On the **first** start, it asks for the administrator's password (hidden) and runs
`python -m ngfw.cli setup`. That setup uses gateway mode, the inline NFQUEUE data plane, **supervised**
automation, `NGFW_ML_ENFORCE=0`, and two-step sign-in required for administrators. The generated secrets
live only in the lab's Docker volume. It then starts the lab, waits for health, and runs every health and
isolation check. To check again at any time:

```bash
make live-health
```

## C. Administrator and two-step sign-in setup

Do this **before** the audience arrives.

1. Open <https://localhost:8443>. Caddy signs the certificate with its own local authority, so the browser
   warns once. Continue to the site, or trust `lab/live/.private/console-root.crt`, which is created by
   the first terminal step that uses the API.
2. Sign in as `admin` with the password you chose. The console requires two-step setup before anything
   else (every other API call answers 403 until then). Scan the QR code with your authenticator app,
   enter a code, and **store the ten recovery codes** somewhere safe. They are shown once.
3. Sign this terminal in, so the `make` steps can use the API:

   ```bash
   make live-login
   ```

   It asks for the user name, the password (hidden), and a code from the app. It stores only the session
   token, in `lab/live/.private/` (mode 600, ignored by Git). The session expires like any console session.
   Run `make live-login` again when it does.

Optional: in **Users and roles**, create an `analyst` account for the person approving responses.

**Recovery:**

- **Lost phone:** sign in with a recovery code, or have another administrator run
  `docker compose -f lab/live/docker-compose.live.yml exec gateway python -m ngfw.cli reset-mfa --env /var/lib/cognisecure/cs.env admin`.
- **Forgotten password:** run the same command with `reset-password` instead of `reset-mfa`.

Both are recorded in the audit log.

## D. Dashboard URL

<https://localhost:8443>. It is reachable only from this computer. Pages to show:

- **Security overview:** sensor health, automation mode (*Supervised*, AI advisory), requests waiting for
  approval, the **Incident response** lifecycle, recent activity (source, destination, origin and stage),
  and recent audit records.
- **Response (SOAR):** the approval queue, the full incident-response history with *Approve*, *Reject* and
  *Undo*, and the playbooks.
- **Firewall:** the rules as the kernel reports them, the state history, and what each state means.

All of it is refreshed from the API every few seconds, and the activity list is a live stream. Nothing on
these pages is simulated in this lab: the simulator is off (`SIM_AUTOSTART=0`), and the setup used gateway
mode.

## E. Normal traffic

```bash
make live-normal
```

The client sends 20 HTTP requests to `http://10.66.2.10:8080` through the gateway, and all 20 must succeed.
Then the step checks three things:

- The attacker's address can also reach the target, because nothing is blocked yet.
- The inline sensor reported the new flows.
- The client appears in **Devices**.

## F. The controlled test attack

```bash
make live-attack
```

The attacker runs a **TCP connect scan** of ports 1–200 on the target, at 50 attempts per second, stopping
by itself (hard limit 30 seconds). The inline port-scan rule fires when 15 different ports of one host
fail within 10 seconds. It is a deterministic detector that the release's kernel and gateway tests
exercise.

The step waits for two things:

- The **real detection** (`PORTSCAN`, detector `portscan`, enforcement `awaiting_approval`).
- The **approval request** (`block_source`, playbook PB-02).

It then proves **nothing has been blocked yet**: there is no kernel rule, and the attacker can still
connect.

## G. Inspecting the alert

- **Console:** **Security overview > Incident response** shows the row at *Awaiting approval*.
  **Threat detection** lists the alert, with stage *Recommended* (waiting for a person) and the rule's
  reason, for example "port scan: 152 ports / 1 hosts failed or sent no data in 10s".
- **Terminal:**

  ```bash
  make live-status
  ```

  It shows the sensor, the detections, pending approvals, rules in the API and rules **in the kernel**.

## H. Approving the response

In the console, open **Security overview > Incident response** (or **Response (SOAR)**), click **Approve** on
the row for `10.66.1.66`, and confirm. Or, from the terminal:

```bash
make live-approve
```

Approval runs the playbook step. CogniSecure installs an nftables rule and marks it *Enforced* only after
reading it back from the kernel. `make live-approve` then runs the checks in section I by itself.

## I. Verifying kernel enforcement

```bash
make live-verify-block
```

This step reads the kernel directly, not CogniSecure's word for it:

1. `nft -j list table inet cognisecure` in the gateway's namespace must contain the rule ID with
   `ip saddr 10.66.1.66 ... drop`. The step prints the `nft` line.
2. An HTTP request from the attacker must time out (dropped).
3. The rule's packet counter must rise during that attempt.
4. An HTTP request from the client must still succeed.

To show the kernel yourself:

```bash
docker exec cslive-gateway nft list table inet cognisecure
```

## J. Undo and recovery

In the console, click **Undo** on the row in **Incident response**. Or, from the terminal:

```bash
make live-undo
```

The undo removes only the rule that this response created, and reports it removed only after the kernel
confirms it. `make live-undo` waits until the scan's 10-second evidence window has passed. Otherwise the
attacker's first new connection would meet the scan's own evidence and fire the detector again, which
would be a correct detection, but a confusing one on stage. The step then runs the recovery checks:

- No kernel rule remains for the attacker.
- The attacker connects again.
- The client still works.

Once traffic from the attacker is seen again, the console row moves from *Removed* to *Recovered*.

```bash
make live-verify-recovery
```

## K. Verifying the audit log

```bash
make live-audit
```

This step checks the audit log's keyed hash chain through the API and again with
`python -m ngfw.cli audit-verify` inside the gateway. It shows, in order:

1. The detection (`awaiting_approval`).
2. `APPROVAL_APPROVE`, with who approved it and the rule ID.
3. `SOAR_ROLLBACK`.

It also shows the sign-ins and the kernel state changes. In the console, see **Audit and compliance**.

### The whole sequence, automated

```bash
make live-e2e
```

`scripts/demo_e2e.py` runs everything above and checks the real state at each stage:

- isolation and health
- two-step sign-in and role checks
- a clean start
- normal traffic
- attack and detection
- approval and enforcement
- undo and recovery
- the audit trail

It signs in as its own analyst account, `e2e-runner`, with a new random password and two-step secret
on each run. Both are kept in memory only. Along the way it proves several security checks:

- Requests without a sign-in get 401.
- The password alone is refused once two-step sign-in is on.
- A code cannot be used twice.
- An analyst cannot change the automation mode.

It writes a JSON summary to `lab/live/.private/results/`, and exits non-zero if any stage fails.

## L. Stopping and cleaning up

```bash
make live-down
```

`make live-down` stops the lab and keeps its data (configuration, users, audit log), so `make live-up`
resumes it.

```bash
make live-clean
```

`make live-clean` removes the lab's containers, networks and volumes, plus this terminal's session, and
checks that nothing is left. It keeps the image. To remove that too, run
`docker image rm cognisecure/ngfw:live-demo`. Neither command touches this computer's firewall, other
containers, or other Docker networks.

## M. Known limitations and honest claims

What this demonstrates, and was run end to end before this document was written:

- Real packets through a Linux gateway, with real inline inspection (NFQUEUE).
- A deterministic port-scan detection.
- A response that waits for a person: nothing is blocked before approval.
- A real nftables drop rule, read back from the kernel, with a rising packet counter.
- The attacker cut off, while the client keeps working.
- An undo that removes only that rule, confirmed by the kernel, and the attacker reconnecting.
- A tamper-evident audit trail of the whole sequence.

What it does **not** show:

- **It is a lab on one computer**, inside Docker's Linux VM: it is not a physical gateway. Throughput,
  packet loss under real load, real reboots and hardware failures are not tested here.
- **Detection is partial.** Use the port scan for the demo.
  - Slow POST and the nping UDP flood were **not detected** in the release's tests.
  - Slowloris detection is **partial**.
  - FIN, NULL and Xmas scans are **alerted only**, never blocked, because their source is easy to fake.
- **The AI is advisory.** `NGFW_ML_ENFORCE=0`: the shipped model is not used to block on its own. Its
  verdicts can appear as recommendations, marked *AI · advisory*, and in supervised mode they wait in the
  same approval queue. Only one of the five requirements for AI blocking is met.
- **The console's certificate** comes from Caddy's local authority, so browsers warn until it is trusted.
- **Two-step sign-in** uses authenticator codes, which can be phished. API keys are not covered by it.
- **Overload:** when inline inspection is overloaded, extra packets pass uninspected (existing blocks still
  apply), and the console shows it.
- **Not for real use:** not reviewed by an independent penetration tester, not run on a real network,
  licence undecided. See [KNOWN_ISSUES.md](KNOWN_ISSUES.md) and
  [ACCEPTANCE_MATRIX.md](ACCEPTANCE_MATRIX.md).

If anything fails during a demo, `make live-status` and `make live-health` show what is true right now.
**Emergency stop**, which removes every CogniSecure rule from the gateway's kernel:

```bash
docker compose -f lab/live/docker-compose.live.yml exec gateway python -m ngfw.cli emergency-stop --env /var/lib/cognisecure/cs.env
```
