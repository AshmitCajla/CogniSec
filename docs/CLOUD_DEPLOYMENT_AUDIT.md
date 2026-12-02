# Cloud deployment audit

Phase 1 of the cloud gateway work. It records what the repository can already do on a Linux
gateway, what is missing for a WireGuard cloud deployment, and the plan. Written on 2026-12-02 from
the code itself, not from earlier reports.

## Repository state

| | |
|---|---|
| Base | `v2.0.0-rc2` (`63e3d0d`), the same commit as `master` |
| Working branch | `demo/tonight-live-prototype` |
| Uncommitted on that branch | The `supervised` safety mode and the local live lab (`lab/live/`, `scripts/live_demo.py`, `scripts/demo_e2e.py`), being finished in a parallel session |
| Cloud work | New files only: `deploy/cloud/`, `scripts/cloud-*.sh`, `scripts/cloud_demo.py`, `docs/CLOUD_*.md` |

The cloud deployment depends on the `supervised` mode (see "Human approval" below). It must be
deployed from a commit that contains it.

## How CogniSecure sees and stops packets

| Question | Answer | Where |
|---|---|---|
| Packet acquisition, inline | **NFQUEUE.** A `cs_inspect` chain on the `forward` hook (priority 0) queues packets to userspace with `bypass`. Inspection is capped at `NGFW_INLINE_MAX_PPS` (8,000/s); the rest passes uninspected and is counted. | `ngfw/dataplane/nfqueue.py` |
| Packet acquisition, passive | `tcpdump` streaming into the same flow tracker | `ngfw/capture/live.py` |
| Packet parsing | The project's own IPv4/IPv6/TCP/UDP/ICMP parser (Scapy was removed in rc2) | `ngfw/dataplane/packet.py` |
| Firewall | **nftables**, through the `nft` command. One table, `inet cognisecure`. Block rules go in a `forward` chain at priority -10, so blocked sources are dropped by the kernel before they reach the queue. Each rule carries its rule ID as a comment and a counter. | `ngfw/firewall/nft.py`, `enforcer.py` |
| iptables | Not used by CogniSecure | |
| eBPF / XDP | Not in the product. Only a design note (`lab/XDP_DATAPLANE.md`) | |
| Raw sockets | Not used for inspection. Raw packet injection is not used | |
| Simulated processing | Only in `demo` mode (`SIM_AUTOSTART=1`, dry-run firewall). Gateway mode uses real packets and the real kernel | `ngfw/simulator.py` |
| Host enforcement | **Yes.** `docker-compose.gateway.yml` runs the image with `network_mode: host`, `NET_ADMIN` and `NET_RAW`, so the rules are in the host's kernel and affect host forwarding, not a Docker bridge | `docker-compose.gateway.yml` |
| Forwarded traffic | Yes: in `forward` mode, both the queue and the rules are on the `forward` hook. Traffic from `wg0` to another interface is forwarded traffic | |
| Management lockout | `NGFW_MGMT_CIDRS` is required and those addresses are accepted before any block. **In forward mode no rule is put on `input`**, so a block never stops a client from reaching the gateway itself (SSH, WireGuard handshakes, the console) | `nft.py` (`self.chains`) |
| Fail-open / fail-closed | Fail-open by design: `queue ... bypass` passes traffic if the inspector is not running; overload passes the excess uninspected; existing block rules still apply because they are kernel rules. Documented in `docs/THREAT_MODEL.md` | |
| Audit | Keyed (HMAC) hash chain, rotated, verified by `ngfw.cli audit-verify` and `/api/v1/audit/verify` | `ngfw/audit.py` |
| Human approval | rc2 queues approvals only for playbook steps; deterministic detectors block immediately in `assisted` mode, and `shadow` queues nothing. The new **`supervised`** mode queues every block and rate limit, from rules or the AI, for an analyst. Approving runs the shipped playbook step; undo uses the existing rollback (kernel-confirmed). | `ngfw/soar/safety.py` (uncommitted) |
| AI | Advisory: `NGFW_ML_ENFORCE=0` by default outside the demo, and kept | |
| Console | React; Monitor, Control and Admin pages; MFA required for administrators | `dashboard/` |
| Tests | 18 release suites; kernel tests (53) and gateway journey (26) run in isolated namespaces | `scripts/run_tests.py` |

**Conclusion:** CogniSecure can inspect and enforce on packets forwarded between Linux interfaces,
on the host kernel, with no simulated path. The building blocks exist and were tested in isolated
labs. They have never run on a real cloud VM, with WireGuard, or with physical clients.

## What is missing for the cloud gateway

| Missing | Plan |
|---|---|
| WireGuard server and client configurations | `deploy/cloud/gateway-install.sh` creates `wg0` (10.66.0.1/24), keys for the Mac (10.66.0.2) and phone (10.66.0.3), client files readable only by root, and a QR code for the phone |
| NAT and forwarding policy | A separate nftables table owned by the deployment, `inet cs_gateway`: masquerade from 10.66.0.0/24 out of the WAN interface; forwarding only from the VPN; nothing from the internet to the lab. CogniSecure's own table is never touched by it |
| Cloud image firewall | Oracle's Ubuntu images ship iptables rules that reject everything except SSH, and Docker sets the iptables `FORWARD` policy to drop. A packet must be accepted by every base chain, so the installer inserts narrow `ACCEPT` rules for WireGuard and the VPN/lab interfaces, and saves them |
| Private target | A network namespace `cslab` with a veth pair (gateway 10.88.0.1, target 10.88.0.2), running the HTTP target on 8080 as a systemd service. No public port; only reachable from the VPN through the gateway |
| Console access | Caddy bound only to 10.66.0.1:8443 (the VPN address); the host firewall accepts 8443 only on `wg0` |
| Service management | systemd units for the target namespace; Docker Compose with `restart: unless-stopped` for CogniSecure |
| Verification | `scripts/cloud-gateway-verify.sh` (on the VM): kernel, WAN, WireGuard, forwarding, NAT, nftables, CogniSecure, target |
| Demo | `scripts/cloud-demo.sh` (on the Mac, over the VPN): normal traffic, bounded scan after confirmation, approval, kernel readback, block evidence, undo, recovery, audit |
| WireGuard peers on the console | Not implemented. The console shows sensors and devices seen in traffic, not `wg show`. The verify script reports peers. |

## Security risks and how they are handled

| Risk | Handling |
|---|---|
| Locking yourself out of SSH | Forward mode never puts rules on `input`; the installer only *adds* accept rules for 22/tcp and never changes the SSH daemon; the cloud security list keeps 22 open |
| Console exposed to the internet | Bound to the VPN address only; 8443 accepted only on `wg0`; not opened in the cloud security list |
| Target exposed | No public port; `cs_gateway` drops new connections from the WAN to 10.88.0.0/24 |
| Open relay | Only WireGuard peers (key-authenticated) are forwarded and NATed |
| Private keys | Generated on the VM, kept in `/etc/wireguard` (root, 0600). Client files are in `/root/cognisecure-clients` (0600) and copied to the Mac over SSH into a 0700 folder outside the repository. Never committed, never printed by the scripts (the QR code is shown only when you ask for it) |
| Attacks leaving the lab | The traffic generator refuses anything outside 10.88.0.0/24 before sending a packet, is rate-capped, and stops after at most 60 seconds |
| Blocking the Mac cuts its internet | Expected: the block is on the Mac's VPN address, so all its forwarded traffic is dropped until the undo. The Mac can still reach the console and the VM, and can disconnect the VPN at any time |
| Fail-open | A crash of the inspector lets traffic through uninspected. Existing blocks remain |
| Free-tier changes | Oracle has changed its limits in 2026. The deployment needs about 2 OCPU and 4 GB; it fits even the reduced allowance |

## Compatibility

* **Architecture:** the image is built and tested on arm64 (this Mac). An Oracle Ampere A1 VM is
  arm64, so the same Dockerfile builds there. x86-64 has never been tested.
* **Kernel:** needs nftables, `nfnetlink_queue` and WireGuard. Ubuntu 24.04 has all three.
* **Memory:** the CogniSecure container is limited to 3 GB; about 4 GB of RAM is the minimum.
  Oracle's AMD micro VMs (1 GB) and Google's e2-micro (1 GB) are too small.

## Implementation order

1. Write the installer, target service, verify and demo scripts (no cloud access needed).
2. You create a free Oracle account and one Ampere A1 VM (needs your identity and card check).
3. Install over SSH, verify, and start CogniSecure in `supervised` mode with `NGFW_ML_ENFORCE=0`.
4. You import the Mac's WireGuard file, and connect.
5. Check the egress IP, the target, and the packet path; run the demo; record the evidence.
6. Repeat with the phone.
