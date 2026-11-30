# Attack lab

An isolated attacker, CogniSecure gateway and victim on your own computer. The attacker and victim
networks have no internet or LAN access. Attack only this lab, never systems you do not own.

```bash
./lab/up.sh                    # builds, asks for an admin password, and starts the lab
docker compose -f lab/docker-compose.lab.yml exec attacker /opt/attack.sh
docker compose -f lab/docker-compose.lab.yml exec sensor nft list table inet cognisecure
docker compose -f lab/docker-compose.lab.yml down -v     # remove everything, including lab data
```

Open http://localhost:8000 and watch **Threats** and **Firewall**. The first build needs internet
access and downloads a large Kali Linux image. For automated checks, use `make test-e2e` instead:
it runs the same journey and is what the acceptance report relies on. This Kali lab's
configuration was validated, but the full lab was not run for 1.2.0.
