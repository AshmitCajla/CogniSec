# CogniSecure: recorded fallback (shot list)

If neither the Azure gateway nor the offline gateway can run in the room, play a recording. Record it
from the **offline gateway** (`OFFLINE_DEMO_RUNBOOK.md`), which needs no network, the day before.

## Set up the screen (once)

- macOS: **Cmd-Shift-5** → **Record Entire Screen** (or **Record Selected Portion** around Terminal
  and the browser) → **Options** → *Microphone: None* (narrate live) or your mic, *Save to: Desktop*,
  *Show Mouse Clicks* on. Click **Record**; stop with the ■ in the menu bar. The first time, macOS asks
  to allow screen recording for **Screenshot**: allow it in System Settings → Privacy & Security.
- Terminal: font 16–18 pt, a dark or light theme with good contrast, window on the left half.
  Browser with <https://10.66.0.1:8443> on the right half, signed in, **Response (SOAR)** open.
- Hide notifications: Control Centre → **Focus → Do Not Disturb**.
- Before recording: `scripts/offline-gateway.sh tunnel-up` (the offline tunnel runs with `wg-quick`,
  not in the WireGuard app; see `OFFLINE_DEMO_RUNBOOK.md`), then
  `CS_DEMO_ENV=~/CogniSecure-local/demo.env scripts/team-demo-reset.sh` (expect `none`).
- One continuous take of shots 2–10 is best (about 6 minutes); it shows nothing was edited. If you
  must cut, cut only between shots, and keep the terminal's clock (`date`) visible at the start of each.

## Shots

Run every command in the repository folder; `export CS_DEMO_ENV=~/CogniSecure-local/demo.env` first.

| # | Show / run | What it proves |
|---|---|---|
| 1 | `sudo wg show` (interface for peer `10.66.0.1/32, 10.88.0.0/24`, latest handshake a few seconds ago). Then `scripts/offline-gateway.sh status` (Ubuntu 24.04, 4 CPUs, running) and `date` | A real Linux gateway VM, a real VPN tunnel, and when it was recorded |
| 2 | `scripts/team-demo.sh` → *Preflight* lines: route to 10.88.0.2 via `utun`, lab-only tunnel, target reached, the VM sees peer 10.66.0.2 | The Mac's traffic to the lab really goes through the gateway |
| 3 | *Gateway health*: NFQUEUE bound, container healthy, AI enforcement scoped to 10.88.0.0/24, console closed outside the VPN | Inline inspection is active on a real kernel; the AI is restricted to the lab |
| 4 | *Normal traffic*: 20/20 requests, target logged them, sensor reported flows, 10.66.0.2 in the device list. Switch to the browser → **Devices**: 10.66.0.2 | Ordinary traffic passes and is observed, not blocked |
| 5 | Type `yes` → bounded scan (ports 1–200, 40/s, 30 s max, 10.88.0.2 only) → approval request, detection, **nothing blocked yet**, Mac still reaches the target | Detection; human in the loop: no enforcement without approval |
| 6 | Browser → **Response (SOAR)** → *Waiting for approval*: block_source, PORTSCAN → click **Approve** (mouse clicks visible). Approve only this one: a later request after shot 10 is rejected by the script | A person makes the decision, in the console |
| 7 | Terminal: *Verify enforcement*: `nft>` line `ip saddr 10.66.0.2 ... drop`, capture shows SYNs on `wg0` and none on `cs-lab0`, counter rose, target logged nothing, console still answers | The block is in the Linux kernel and really drops packets, without cutting off management |
| 8 | (optional, while blocked, second Terminal) `scripts/offline-gateway.sh ssh sudo nft list chain inet cognisecure forward` and `curl -m 3 http://10.88.0.2:8080/health` (times out) | Independent proof with the standard tools, not the demo script |
| 9 | *Undo* and *Verify recovery*: rule removed (kernel confirmed), Mac reaches the target again. Browser → *Incident response*: stages up to **Removed** | Enforcement is reversible and verified |
| 10 | *AI enforcement*: autonomous for this step only, type `yes`, UDP scan, rule made by the AI (score, rationale), no approval involved, kernel drop, undo, back to **supervised** | The AI can act alone, but only inside its scope (10.88.0.0/24), and the mode is restored |
| 11 | *Audit*: chain valid and keyed, detection → approval → undo in order, `RESULT: PASS`, evidence file path. Browser → **Audit and compliance** | Every action is recorded in a tamper-evident log |
| 12 | `ls -l ~/CogniSecure-local/results/` and `python3 -m json.tool <latest file> \| head -40` | The machine-readable evidence matches what was shown |

## Narration (one line per shot)

1. "This is our gateway: a Linux VM; the laptop is connected to it over WireGuard."
2. "First the script checks the laptop's lab traffic really goes through the gateway."
3. "Every forwarded packet is queued to CogniSecure on the Linux kernel; the AI may only act on the lab segment."
4. "Normal traffic passes and the device appears in the inventory."
5. "Now a bounded port scan of our own lab target. It is detected, but nothing is blocked until a person approves."
6. "I approve it in the console."
7. "The rule is in nftables, its counter rises, the target sees nothing, and management still works."
8. "Here it is with the standard tools."
9. "Undo removes exactly that rule, and access returns."
10. "In autonomous mode the model blocks a UDP scan by itself, but only for the lab; then we go back to supervised."
11. "Everything is in a hash-chained audit log, and the script ends with PASS."

## Afterwards

- Trim only the start and end (QuickTime Player → **Edit → Trim**). Export **File → Export As → 1080p**.
- Keep two copies: on the Mac's Desktop and on a USB stick (or phone). Do not upload it anywhere
  public: it shows internal addresses (all private lab addresses, but still).
- Play it from QuickTime full screen; narrate live, or record narration in the take.
