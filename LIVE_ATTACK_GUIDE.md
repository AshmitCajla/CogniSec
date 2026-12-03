# Live attack in front of judges: from a second laptop

The second laptop joins the gateway as its own VPN peer, **guest (10.66.0.4)**, and attacks only the
private lab target **10.88.0.2**. Your Mac stays the presenter: dashboard, terminal, explanation.

## What was tested, and what to expect

Tested on 3 December from the Mac (a real client through the real gateway, autonomous mode, AI scoped
to the lab). **Not yet tested from a second physical laptop.**

| Attack (run on the attacker) | What stopped it | How fast | Status |
|---|---|---|---|
| `nmap -sT -Pn -n -p 1-1000 --host-timeout 40s 10.88.0.2` | Kernel block of the source (PORTSCAN, playbook PB-02); 330 packets dropped | a few seconds | PASS |
| `ab -n 1500 -c 50 -s 5 http://10.88.0.2:8080/health` | Inline rate limit (50 packets/s), then a block (DOS, PB-01); `ab` times out | 18.5 s to the block | PASS |
| UDP port scan (`python3 trafficgen.py udpscan --dst 10.88.0.2 --count 150 --rate 15`) | **The AI alone** (rules only alert on this): PORTSCAN, score 0.995, block by PB-02, no person involved | under 90 s | PASS |
| TCP connect scan (`trafficgen.py scan --dst 10.88.0.2 --ports 1-200 --rate 40`) | Rule PORTSCAN → approval (supervised) or block (autonomous) | seconds | PASS |

**Do not use these in front of judges** (they are known gaps; say so if asked): HTTP floods inside a few
kept-alive connections (`ab -k`, `wrk`), nmap ACK scans (`-sA`), Slowloris / Slow POST (alert only),
attacks spread over many source addresses, ICMP reply floods, anything aimed at a public address.

## Before the session (10 minutes)

1. **Network.** Both laptops on a **phone hotspot**, not the college Wi-Fi (it blocks WireGuard).
2. **Attacker laptop:** install WireGuard (Mac App Store, or wireguard.com for Windows/Linux). Copy
   `~/CogniSecure-cloud/cognisecure-guest.conf` to it **privately** (AirDrop or a USB stick; it holds a
   private key; never email or chat it). Import it, Activate. It routes only 10.66.0.0/24 and
   10.88.0.0/24, so the attacker keeps its own internet. Check: `curl http://10.88.0.2:8080/health` → `ok`.
3. **Attack tools on the attacker:** macOS `brew install nmap` (`ab` is built in); Windows: nmap from
   nmap.org; Linux: `sudo apt install nmap apache2-utils`. The safest option is this repository's
   `deploy/cloud/trafficgen.py` (Python only): it refuses any address outside 10.88.0.0/24.
4. **Presenter Mac:** tunnel `cs-gw2` active, dashboard open and signed in, then
   `scripts/team-demo-reset.sh`.

## During the session

1. **Show normal traffic** from the attacker: `curl http://10.88.0.2:8080/` → the target page.
2. **Choose the story:**
   - *Human in the loop* (default, **supervised**): the attack raises an approval request; you click
     **Approve**; the block appears in the kernel.
   - *It stops by itself* (**autonomous**): dashboard → **Control → Automation level → Autonomous**.
     Rules block scans and floods at once; the AI may block alone, but only traffic to 10.88.0.0/24. Your
     Mac's internet traffic can never be blocked by the AI in this setting.
3. **Attack** with one of the PASS commands above, from the attacker.
4. **Show the proof** (presenter Mac):
   ```bash
   . ~/CogniSecure-cloud/demo.env; ssh -i "$CS_CLOUD_KEY" "$CS_CLOUD_HOST" sudo nft list chain inet cognisecure forward
   ```
   The rule `ip saddr 10.66.0.4 ... drop` and its packet counter. On the attacker,
   `curl -m 3 http://10.88.0.2:8080/health` now times out. Dashboard → *Incident response*: Detected →
   Enforced; for the AI case the request is marked as made by the AI (playbook, score, explanation).
5. **Undo**: dashboard → Response → Undo (or Firewall → remove the rule). On the attacker the `curl` works again.
6. **Set automation back to Supervised.**

## If a judge asks

- *"Is the AI blocking on its own?"* Only for traffic to the protected lab segment, and only in
  autonomous mode (`NGFW_ML_ENFORCE=1`, `NGFW_ML_ENFORCE_SCOPE=10.88.0.0/24`). Outside it, the AI only
  recommends, because on real browsing it raises false alarms; the demo showed several "DOS" proposals
  about ordinary internet traffic that were held for a person and never enforced.
- *"How accurate is it?"* On eight attack tools it had never seen (round 4), with an attacker sharing an
  address, 60.1% of attack flows; rules plus model caught 35 of 40 attack runs. See
  `docs/AI_MODEL_VALIDATION.md`. It is an isolated-lab prototype, not a production firewall.
- *"What if I attack something you did not test?"* It may be missed; the known gaps are listed above
  and in `KNOWN_LIMITATIONS_FOR_DEMO.md`.

## If something goes wrong

| Problem | Do this |
|---|---|
| Attacker's tunnel shows no handshake | Hotspot, not college Wi-Fi; Deactivate and Activate |
| The presenter Mac got blocked | Dashboard → Firewall → remove the rule for 10.66.0.2, or `scripts/team-demo-reset.sh` |
| Everything should stop now | `ssh ... sudo docker exec cs-cloud-gateway python -m ngfw.cli emergency-stop --env /var/lib/cognisecure/cs.env` |
| Remove the guest laptop afterwards | `ssh ... sudo bash /opt/cognisecure-cloud/add-peer.sh guest --remove` |
