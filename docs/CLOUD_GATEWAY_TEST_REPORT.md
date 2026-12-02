# Cloud gateway test report

**Status: deployed and demonstrated on a real cloud VM with the physical Mac (2 December 2026).**
The phone was then connected as its own peer (E2). The "Cloud" column below is from the Azure run; see
"Azure run" for the details and what differed from the plan. Isolated-lab prototype, not production.

What has been tested is the whole design on a **real Linux kernel with a real WireGuard tunnel**,
using `scripts/cloud-gateway-selftest.sh`:

* A throwaway Ubuntu 24.04 container plays the VM. It has Oracle's own iptables rules and Docker's
  `FORWARD` drop policy.
* The real `deploy/cloud` firewall, lab namespace and target are installed, with CogniSecure in the
  same network namespace (as with host networking).
* A network namespace plays the Mac, and reaches the gateway only through WireGuard.
* It all runs inside Docker Desktop's Linux VM on this Mac. It proves the packet path, the policy and
  the enforcement logic. It does **not** prove anything about Oracle's network, a physical client, the
  public internet path, or arm64 performance on Ampere.

Source: commit `4e597e5` of `demo/tonight-live-prototype` (the `supervised` mode and the undo fix),
built with `git archive` as the image `cognisecure/ngfw:cloud-selftest`. The earlier runs described
below used the uncommitted working tree. Machine-readable results:
`CLOUD_GATEWAY_TEST_RESULTS.json`.

## Results

| ID | Test | Self-test (real kernel, simulated VM and client) | Cloud (real VM, physical Mac) | Notes |
|---|---|---|---|---|
| A1 | HTTP GET to the private target | PASS | PASS | 20/20 over WireGuard; target logged 20 requests from 10.66.0.2 |
| A2 | HTTP POST to the private target | PASS | PASS | 5 of the 20 requests were POST /echo |
| A3 | Repeated normal requests | PASS | PASS | 20 requests at 4/s, no failure |
| A4 | DNS lookup through the tunnel | NOT RUN | PASS | in cloud-demo.sh normal; the self-test has no DNS check |
| A5 | HTTPS to a legitimate public site | PASS | PASS | HTTP 200 from www.wikipedia.org through NAT on the simulated WAN |
| B1 | Small port scan of the private target | PASS | PASS | 200 connect attempts, 200 refused; detected as PORTSCAN |
| B2 | Controlled connection attempts | PASS | PASS | probe before, during and after the block |
| B3 | Unusual connection patterns (other than scans) | NOT IMPLEMENTED | NOT IMPLEMENTED | no separate scenario |
| C1 | Bounded SYN-rate simulation | NOT IMPLEMENTED | NOT IMPLEMENTED | needs raw sockets; the generator deliberately has none |
| C2 | Bounded HTTP request rate | NOT RUN | NOT RUN | trafficgen 'burst' exists (max 50/s); not run yet. No detector is expected to fire on 50/s HTTP |
| C3 | Repeated connection attempts | PASS | PASS | covered by B1 |
| C4 | Malformed HTTP requests | NOT RUN | NOT RUN | trafficgen 'malformed' exists; not run yet |
| D1 | Detection from real traffic | PASS | PASS | approval request 0.3-0.4 s after the scan began (2 runs) |
| D2 | Approval requested, nothing blocked before it | PASS | PASS | no kernel rule; client still connected |
| D3 | Human-approved nftables block installed | PASS | PASS | ip saddr 10.66.0.2 counter drop comment r-... |
| D4 | Kernel counter rises on the blocked request | PASS | PASS | +2 packets |
| D5 | Target does not receive blocked requests | PASS | PASS | target log: 0 requests from 10.66.0.2 while blocked |
| D6 | Console still reachable by the blocked client | PASS | NOT RUN | HTTP 200 on 10.66.0.1:8443 while blocked (stand-in listener) |
| D7 | Undo by approval id removes the rule | PASS | PASS | failed once before the fix (see below); 2 consecutive runs on 4e597e5 passed |
| D8 | Normal service resumes after undo | PASS | PASS | run 1 and the console check: HTTP 200 again, target logged it |
| D9 | Audit chain and sequence | PASS | PASS | run 1: keyed chain valid; detection, APPROVAL_APPROVE, SOAR_ROLLBACK present |
| E1 | Mac physically connected, egress through the VM | BLOCKED BY ENVIRONMENT | PASS | Azure VM; Mac on its Wi-Fi, WireGuard over UDP 443; egress <vm-public-ip> |
| E2 | Phone connected as a separate peer | BLOCKED BY ENVIRONMENT | PASS | phone as peer 10.66.0.3 over UDP 443 (QR); opened the target and saw the VM as its public address; the target logged 18 requests from 10.66.0.3 |

## Azure run (real VM, physical Mac)

**Where.** Oracle needed a credit card, so the gateway runs on **Azure for Students**: VM `CogniSec`,
region East Asia, size `Standard_B2ats_v2` (2 vCPU, **1 GB** memory, x86_64), Ubuntu 24.04.5, kernel
7.0.0-1020-azure. Azure NSG allows inbound TCP 22, UDP 51820, and UDP 443 and 53 only.

**Deployed.** Commit `4e597e5`, image built on the Mac for amd64 (`--prebuilt`, because 1 GB cannot
build it) and loaded on the VM; the installer added 2 GB of swap. `cloud-gateway-verify.sh` on the VM:
**PASS, no check failed** (kernel modules, forwarding, WireGuard, `cs_gateway`, NFQUEUE bound,
container healthy, API needs sign-in, console only on 10.66.0.1, nothing on 8080 or 8443 publicly,
`NGFW_ML_ENFORCE=0`, audit chain 603 records intact). From the Mac's public network, 8443 and 8080 on
the VM's public address did not answer.

**Client.** The Mac, on its usual Wi-Fi. That Wi-Fi drops UDP 51820 (a 4-minute capture on the VM saw
no packet from the Mac), so the gateway also accepts WireGuard on UDP 443 and 53 (redirected to 51820),
and the Mac uses port 443. Because the VM is in a region where Claude is not available, the Mac's
tunnel leaves out Anthropic's `160.79.104.0/23` and the VM's own address; everything else IPv4 goes
through the gateway.

**Sequence** (`scripts/cloud-demo.sh`, the analyst decisions made by you in the console):

```
PASS  route to 10.88.0.2 uses utun7 (the WireGuard tunnel)
PASS  public IPv4 egress is the VM's address (<vm-public-ip>)
PASS  private target http://10.88.0.2:8080 reached through the gateway (HTTP 200 in 0.361s)
PASS  the VM sees this Mac as peer 10.66.0.2 (handshake 18 s ago)
PASS  signed in as admin / two-step sign-in is set up
PASS  20/20 requests (15 GET, 5 POST) to the private target succeeded; the target logged 20
PASS  HTTPS to a public site through the tunnel: 200; DNS lookup works through the tunnel
PASS  the inline sensor on the gateway reported flows; 10.66.0.2 is in the console's device list
PASS  193 attempts (191 refused, 0 open)
PASS  approval request appr-b1f226b7: block_source for 10.66.0.2 (PB-02, PORTSCAN -> 10.88.0.2)
PASS  detection: PORTSCAN - port scan: 66 ports / 1 hosts failed or sent no data in 10s
PASS  nothing blocked yet; before approval this Mac still reaches the target (HTTP 200)
      (approved by admin in the console: APPROVAL_APPROVE ... BLOCK rule r-b3c29050 (enforced))
PASS  VM kernel: 1 nftables drop rule r-b3c29050
      nft> ip saddr 10.66.0.2 counter packets 29 bytes 2938 drop comment "r-b3c29050"
PASS  this Mac -> target: no answer within 3.0s (dropped); kernel counter rose by 38 packets
PASS  the target's log shows no request from this Mac while blocked (it still served a local check)
PASS  undo by admin: 1 rule removed (kernel confirmed); no kernel rule for 10.66.0.2
PASS  this Mac reaches the target again (HTTP 200); the target logged it
PASS  audit chain valid and keyed (603 records); detection, approval and undo are all in it
```

Evidence JSON on the Mac: `~/CogniSecure-cloud/results/cloud-demo-20261202-235645.json` (not in the
repository).

**Phone (3 December 2026).** The phone imported the phone peer by QR code, with the endpoint port
changed to 443 when the code was shown (the file on the VM keeps 51820). With its tunnel on, it opened
`http://10.88.0.2:8080` (the lab target's test page) and `https://checkip.amazonaws.com` showed the VM's
address. On the VM: peer 10.66.0.3 with a handshake 77 s earlier and traffic both ways, and the target's
log had 18 requests from 10.66.0.3. The phone's own results are as you reported them; the VM side was
read directly.

**Found on the real network.**

| Finding | Effect | What was done |
|---|---|---|
| The AI flagged ordinary browsing | Several pending AI recommendations per hour for the Mac: "DOS" towards AWS and Cloudflare addresses, "PORTSCAN" from Apple's 17.248.x servers. None was enforced (`NGFW_ML_ENFORCE=0`, supervised) | Rejected on your instruction, through the API with your admin session (5 requests). Recorded as a model false-positive problem on real traffic; not fixed |
| One pending question per action and source for an hour | The first scan's request was merged into an older AI request about the Mac, so the approval shown was not the scan's | `attack` now only accepts a request newer than the scan and about the lab target, and names older ones that hide it. After rejecting the old ones, the second scan got its own request |
| Caddy rewrites header names (`X-Mfa-Required`) | `cloud-demo.sh login` did not ask for the authenticator code | Header names are compared case-insensitively |
| The console rule dropped the VM's own checks on `lo` | Verify reported the console down | `lo` accepted for 8443; still closed on the WAN |
| Verify failed on a new install with no audit events | False FAIL | Reported as INFO until the first event |
| The Mac's Wi-Fi blocks UDP 51820 | No tunnel | WireGuard also on UDP 443 and 53 |
| 1 GB VM | Cannot build the image | `cloud-deploy.sh --prebuilt`; installer adds swap; `uninstall.sh` removes it |

During debugging, most of the VM's first audit key appeared in local tool output (not in the
repository). The key was replaced before any demo event; the one earlier record is kept on the VM in
`/var/lib/cognisecure/audit-retired-20261202T100235Z/`.

## Evidence from the self-test

Both runs of the demonstration sequence gave the same results up to the undo (the second run's lines
are quoted; the first matched except for IDs and counts):

```
PASS  normal traffic over WireGuard: requests 20, succeeded 20 (15 GET, 5 POST)
PASS  target logged 20 requests from 10.66.0.2
PASS  VPN client -> internet through NAT: HTTP 200
PASS  inline sensor reported flows: 21 (packets 375)
PASS  scan over WireGuard: attempts 200, refused 200
PASS  approval request appr-75a76b5c: block_source PB-02 (0.3 s after the scan began)
PASS  detection: PORTSCAN / portscan: port scan: 186 ports / 1 hosts failed or sent no data in 10s
PASS  before approval: no kernel rule
PASS  before approval the client still connects: HTTP 200
PASS  approved: BLOCK rule r-cba1789e (enforced)
      nft> ip saddr 10.66.0.2 counter packets 0 bytes 0 drop comment "r-cba1789e" # handle 12
PASS  blocked client -> target: no answer within 3.0s (dropped)
PASS  kernel counter rose by 2
PASS  target received nothing from the blocked client
```

First run, from the undo on:

```
PASS  undo: status undone, rules_removed 1, failed {}
PASS  kernel readback: rule removed
PASS  client reconnects: HTTP 200 in 1.062s
PASS  target logged the request again
PASS  audit chain valid (181 records)
PASS  audit has detection, approval, undo
```

A separate check approved a second block and confirmed that the blocked client still reaches the
gateway's console port (HTTP 200 from `10.66.0.1:8443`) while its forwarded traffic is dropped. After
the undo, both work.

## Found and fixed during testing

| Problem | Effect | Fix |
|---|---|---|
| Re-running `lab-netns.sh up` failed | With `pipefail`, `ip netns list \| grep -q` reported failure | Checks `/run/netns/cslab` instead. Re-tested twice |
| Docker's "internal" networks drop routed traffic | Affected only the local Docker lab design, not the cloud | Recorded for the local lab session |
| Gateway hosts whose iptables reject loopback | CogniSecure's own health check would fail | `gateway-firewall.sh` accepts `lo` explicitly |
| Replies from the lab to the gateway itself | A host-side check of the target could be rejected | Accepts `ESTABLISHED` on `cs-lab0` |

## Fixed: undo by approval ID

In an early self-test run (on the uncommitted working tree), the undo returned `not_found`, although
the approval had worked and the kernel block was verified. One scan can create the approval through
either of two detectors: the inline scan rule, or the AI path (the model labelled the scan flows
`PORTSCAN`, which runs playbook PB-02). The undo record was stored under the flow ID when the AI path
came first, and under the approval ID otherwise.

The local demo session fixed it in `4e597e5`: undo records now also carry the approval ID, and
rollback matches either. Its new unit test fails without the fix. On an image built from that commit,
the self-test then passed **twice in a row**, including the undo, the recovery and a second
block/undo cycle:

```
PASS  undo: {'incident': 'appr-6f15093a', 'status': 'undone', 'rules_removed': 1, 'already_gone': 0, 'failed': {}}
PASS  kernel readback: rule removed
PASS  client reconnects: HTTP 200 in 0.003s
PASS  target logged the request again
PASS  audit chain valid (194 records)
PASS  audit has detection, approval, undo
PASS  while blocked, the client still reaches the console port on 10.66.0.1 (input is never blocked)
ALL PASSED
```

## Not run yet

* The console-while-blocked check (D6) and blocking one peer while the other keeps working, on the real VM.
* DNS, HTTP burst and malformed-request scenarios (the scripts exist; they run in `cloud-demo.sh normal`
  or by hand).
* A reboot of the VM, and `uninstall.sh` as a whole.
* The full 18-suite release check on `4e597e5`. The local demo session ran the product suite (688
  passed, 1 approved skip), the kernel suite and the live-gateway suite on its rebuilt image.
