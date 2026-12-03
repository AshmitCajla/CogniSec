# Known limitations to state during the demo

**CogniSecure v2.0.0-rc2 is an isolated-lab prototype.** It is not production-ready, and nothing here
claims otherwise.

| Limitation | What to say |
|---|---|
| AI is advisory | `NGFW_ML_ENFORCE=0`. The model only recommends; a person approves every block. On real browsing it raises false alarms (for example "DOS" for ordinary DNS and web traffic), which is why. |
| What the model misses | In round 4, with a shared address, it found 60.1% of the flows of eight never-seen tools, and none from the keep-alive HTTP flood or medusa SSH brute force. See `docs/AI_MODEL_VALIDATION.md`. |
| What the rules miss | Floods inside a few kept-alive TCP connections, ACK scans, DNS tunnels that keep one source port, scans from many sources. Slow POST and Slowloris are alert-only by default. FIN, NULL and Xmas scans are alert-only. ICMP reply floods are not detected. |
| Approval requests are merged | One pending question per action and source for an hour; later detections show under "Seen again". Ordinary AI false alarms can therefore already be pending for the Mac. |
| One gateway | No failover. If CogniSecure stops, traffic passes uninspected (fail-open); approved blocks stay in the kernel. |
| Inspection limit | 8,000 packets a second are inspected; more passes uninspected and is counted. |
| IPv4 only | IPv6 is not tunnelled. A device with IPv6 internet sends IPv6 directly, uninspected. |
| Split tunnel on the Mac | The Mac's tunnel (`cs-gw2`) leaves out Anthropic's range and the gateway's own address. Everything else IPv4 goes through the gateway. |
| A block covers the whole address | Blocking 10.66.0.2 stops all of the Mac's tunnelled traffic, not only the scan. |
| Network | The college Wi-Fi blocks WireGuard. Use a phone hotspot. |
| Architecture | Gateway is x86_64 (Azure); rc2's historical results are mostly arm64. |
| Not validated | Physical access-point gateway, 14-day trial, independent pentest, production traffic, licence clearance. |
