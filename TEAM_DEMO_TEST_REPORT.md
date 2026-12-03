# Team demonstration test report (3 December 2026)

**Status: CogniSecure v2.0.0-rc2 — Working Isolated-Lab Team Demonstration**, with the Mac as the
physical client. The rehearsal ran in two parts (see below), not in one uninterrupted run.

Gateway: Azure VM, Ubuntu 24.04.5, kernel 7.0.0-1020-azure, x86_64, CogniSecure 2.0.0-rc2 (image from
`ae7d48a`). Client: the physical Mac over WireGuard (`cs-gw2`, UDP 443) on a phone hotspot.
Evidence: `TEAM_DEMO_EVIDENCE/` (the gateway's public address is replaced by `<gateway-public-ip>`).

## Results

| # | Check | Status | Evidence |
|---|---|---|---|
| 1 | CogniSecure running | PASS | container healthy, `readyz` 200, verify `RESULT: PASS` |
| 2 | Real Linux kernel gateway | PASS | x86_64 Azure VM; NFQUEUE queue 0 bound; nftables table `inet cognisecure` |
| 3 | Real packets enter the gateway | PASS | handshake 75 s before; 207 MB received from the Mac; inline sensor reported flows; SYN captured on `wg0` |
| 4 | Physical Mac as VPN client | PASS | route to 10.88.0.2 via `utun6`; egress address is the gateway's |
| 4b | Phone as VPN client | NOT RUN today | passed earlier on 3 December (E2 in `docs/CLOUD_GATEWAY_TEST_REPORT.md`); not connected during this rehearsal |
| 5 | Normal traffic | PASS | 20/20 requests (15 GET, 5 POST), target logged 20; HTTPS 200; DNS |
| 6 | Controlled test traffic to the private target only | PASS | 89 connect attempts to 10.88.0.2 ports 1–200 (26 refused; the rest timed out over the hotspot) |
| 7 | Detection | PASS | PORTSCAN by the deterministic rule (25 ports / 1 host in 10 s); the AI also flagged it (advisory) |
| 8 | Administrator approval | PASS | `appr-c9ce41e3` approved by `admin` in the console at 10:42:03 |
| 9 | Kernel firewall block | PASS | `ip saddr 10.66.0.2 counter packets 79 bytes 6002 drop comment "r-cd4bf45c"`, read back over SSH |
| 10 | Target stops receiving | PASS | Mac request: no answer in 3 s; counter +38 packets; capture: SYN on `wg0`, nothing on `cs-lab0`; target log: 0 requests from 10.66.0.2 |
| 10b | Console reachable while blocked | PASS | HTTP 200 from 10.66.0.1:8443 while the Mac was blocked |
| 11 | Unblock and recovery | PASS | undo removed 1 rule (kernel confirmed); Mac HTTP 200 again; target logged it |
| 12 | Audit evidence | PASS | chain valid and keyed; detection, APPROVAL_APPROVE 10:42:03, SOAR_ROLLBACK 10:43:04 |
| — | Full IPv4 tunnel | PARTIAL | all IPv4 except Anthropic's range and the gateway's own address |
| — | IPv6 | NOT RUN | not tunnelled; demo is IPv4 only |

## Rerun with AI enforcement (3 December, afternoon)

Gateway image: the ae7d48a image with five product files from commit `50d6a6e` overlaid
(`org.cognisecure.patch` label; the full image could not be uploaded over the hotspot). Settings:
`supervised`, rules on, `NGFW_ML_ENFORCE=1` with `NGFW_ML_ENFORCE_SCOPE=10.88.0.0/24`.
Evidence: `TEAM_DEMO_EVIDENCE/rerun-2026-12-03-*` and `team-demo-20261203-142325-with-ai.json`.

| Check | Status | Evidence |
|---|---|---|
| Preflight, health, normal traffic, scan, approval request, nothing blocked before approval | PASS | part 1 log |
| Approval (from the terminal by the signed-in admin, `--approve-here`), kernel rule, drop, capture, target log, console while blocked, undo, recovery | PASS | `r-a7c3e58e`, counter +32; part 2 log |
| **AI blocks alone, inside its scope** | PASS | autonomous mode; UDP scan of 10.88.0.2; model: PORTSCAN, score 0.995; rule `r-8c140466` by playbook PB-02; **no approval involved**; kernel drop, counter +30; undone; mode back to supervised |
| AI outside its scope does not act | PASS | three "DOS" proposals about internet traffic were held for approval, not enforced |
| Third-party tools, autonomous mode | PASS | `nmap -sT -p 1-1000`: blocked within seconds (330 packets dropped). `ab -n 1500 -c 50`: inline rate limit, then a block after 18.5 s |
| Audit chain | PASS | 1261 records, valid and keyed |

Part 1 stopped once when an SSH check stalled over the hotspot; checks now retry, and the run was
continued with `--from verify-block`. The settings found on the gateway before this rerun (rules off,
unscoped AI, autonomous, left by an earlier attempt in this session) were corrected first; backups are
on the VM in `/var/lib/cognisecure/`.

## How the rehearsal actually ran

1. **Part 1** (`rehearsal-part1-terminal.txt`): sign-in, preflight, health, normal traffic, scan,
   detection and approval request all passed. It then stopped: one console request timed out over the
   hotspot while waiting for the approval.
2. Two causes were fixed: large packets were being lost on the hotspot path (tunnel MTU set to 1280 and
   TCP MSS clamped on the gateway), and the approval wait now retries after a timeout. A `--from`
   option was added to continue a stopped run.
3. **Part 2** (`rehearsal-part2-terminal.txt`): sign-in again (the password reset had ended the old
   session), then approval, enforcement, undo, recovery and audit all passed: `RESULT: PASS`.

Before that, two sign-ins were refused (one because an arrow key put an escape code into the user name)
and the password was reset by the owner. Earlier still, the college Wi-Fi was found to block WireGuard.

## What is new, what is historical

- **Newly executed today, real VM and physical Mac:** everything in the table marked PASS.
- **Historical (not re-run today):** rc2 release check (18 suites), round 4 detection results, the
  phone peer (2–3 December).
- **Simulations:** none in this report.
