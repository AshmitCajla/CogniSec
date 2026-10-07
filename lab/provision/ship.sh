#!/usr/bin/env bash
# tcpdump -z postrotate hook: turn one capture slice into flows and POST them to the
# CogniSecure API (reuses the project's tested ngfw.capture.pcap_flows extractor).
pcap="$1"
[ -s "$pcap" ] && python -m ngfw.capture.pcap_flows "$pcap" \
  --post http://localhost:8000/api/v1/flows >> /caps/ship.log 2>&1
rm -f "$pcap"
