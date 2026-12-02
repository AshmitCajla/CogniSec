# CogniSecure: technical demonstration talk track

About ten minutes. Run the lab from [TONIGHT_LIVE_DEMO.md](TONIGHT_LIVE_DEMO.md), and finish sections B and C
before the meeting. Say what is true, and nothing more: this is a **working isolated-lab prototype with
demonstrated real enforcement**. It is **not production-ready**.

## 1. The problem (1 minute)

Small organisations and campus networks get scanned and probed constantly. They rarely have a
security team watching. They have two kinds of tools:

- **Detection-only tools** raise alerts, but someone still has to act on them.
- **"AI firewalls"** act automatically, and when the model is wrong they cut off legitimate users.

Either way, it is hard to prove what actually happened on the wire.

CogniSecure's position: **detect in real time, let a person decide, enforce in the kernel, and prove every
step.**

## 2. Architecture (1.5 minutes)

Show the diagram at the top of the runbook.

- **Gateway:** CogniSecure sits in the forwarding path of a Linux gateway. The kernel's NFQUEUE hands it
  packets that are not yet classified. Rules that already exist are enforced by nftables in an earlier
  chain, at kernel speed, without CogniSecure in the loop.
- **Inline engine:** follows each TCP handshake and how it ended. The deterministic detectors (port scans,
  SYN, connection and ICMP floods) work on that.
- **API:** completed flows go to the API, which runs the slower rules and the AI model: a flow classifier
  (version `2fff253d71c0`) that uses only features the sensors really measure. It can name only attack
  types it was trained on.
- **Shared state:** the API and the sensor share one rule table, one approval queue and one tamper-evident
  audit log.
- **Console:** HTTPS, two-step sign-in, and role checks on every action.

## 3. Live: normal traffic and packet inspection (1 minute)

```bash
make live-normal
```

Say: *"A normal user makes 20 requests through the gateway, and every packet passes through CogniSecure.
On the overview, the sensor tile counts packets and flows, and the client appears as a device."*

## 4. Live: an attack is detected, and nothing happens yet (2 minutes)

```bash
make live-attack
```

Say: *"The attacker scans 200 ports on the protected server, at a bounded rate, inside the lab. The inline
detector sees the refused handshakes and raises a port-scan detection within seconds."*

Show **Incident response**: the row is *Awaiting approval*. Then say:

*"This is the important part. CogniSecure has not blocked anything. It proposed a response, and that
response waits for a person. The terminal just proved it: no rule in the kernel, and the attacker can
still connect."*

Point at the origin column. *"This came from a deterministic rule. When the AI model flags something, it
is labelled 'AI, advisory'. The model has not been validated for blocking on real networks, so it never
acts by itself."*

## 5. Live: human approval and kernel enforcement (2 minutes)

Click **Approve** in the console. Then run:

```bash
make live-verify-block
```

Say:

- *"Approval installs a real nftables rule. We don't trust the API's word for it. We read the rule back
  from the Linux kernel."* Show the `nft>` line.
- *"The attacker's next request times out, and the rule's packet counter went up, so the kernel dropped
  those packets."*
- *"The normal client is unaffected. Only the attacker's address is blocked."*

## 6. Live: undo, recovery and audit (1.5 minutes)

Click **Undo**, then run:

```bash
make live-verify-recovery
make live-audit
```

Say:

- *"Undo removes only the rule this response created, and only reports success when the kernel confirms
  it. The attacker can connect again, and the row shows Recovered."*
- *"Every step is in a keyed, hash-chained audit log: the detection, who approved it, the kernel state
  changes, and the undo. We verify it twice, once through the API and once with an independent tool
  inside the gateway."*

The whole sequence is also automated (`make live-e2e`). That run checks the real state at every stage and
writes a machine-readable report.

## 7. The AI's role (30 seconds)

- The model scores every flow and explains its verdicts. **AI blocking is off** (`NGFW_ML_ENFORCE=0`).
- In our last blind evaluation, the shipped model caught about half the attacks made by seven tools it
  had never seen, when the attacker shared a normal user's address.
- Turning blocking on needs five requirements. **It meets one.** We would rather say that than switch it
  on.

## 8. Current limitations, stated plainly (30 seconds)

- **Where it has run:** a lab on one computer, in Docker's Linux VM. Never a physical gateway or a real
  network.
- **Detection gaps:**
  - Slow POST and UDP floods within one flow are **missed**.
  - Slowloris detection is **partial**.
  - FIN, NULL and Xmas scans are **alerted only**.
- **External checks:** no independent penetration test, and no 14-day run.
- **Licence:** still to be decided. It blocks any distribution.

## 9. What has to happen before production (30 seconds)

1. Deploy on a physical gateway. Measure real throughput, packet loss and fail-open behaviour.
2. Run it for 14 days on real traffic, then commission an independent penetration test.
3. Validate the AI on the customer's own network before it is ever allowed to act. Until then, it only
   recommends.
4. Add an identity provider (OIDC), high availability, and a decided licence.

The repository's `validation/` folder holds the tool for each of these checks. None of them has evidence
yet, and none is claimed.

## If asked

- **"Is the block real?"** Yes, in the lab: an nftables drop rule in the gateway's kernel, read back, with a
  rising packet counter. It is not yet tested on physical hardware.
- **"What if CogniSecure crashes?"** The queue uses `bypass`, so traffic keeps flowing (fail-open, by
  design for this mode), and existing blocks stay in the kernel. The release tests kill it on purpose to
  check this.
- **"Can the AI block on its own?"** Not in this configuration, and not until it is validated on that
  network.
