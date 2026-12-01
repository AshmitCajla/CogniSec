# Docker deployment

For the demo, see the [README](../README.md#try-the-demo). To watch an interface or enforce rules, see
[Network deployment](NETWORK_DEPLOYMENT.md). This guide is for monitoring flows sent by collectors, over
HTTPS. `make deployment-test` runs these steps automatically. See [TEST_REPORTS](TEST_REPORTS.md) for the results.

## Install

```bash
docker compose -f docker-compose.prod.yml build

docker run --rm -it --user "$(id -u):$(id -g)" -v "$PWD:/out" cognisecure/ngfw:2.0.0-rc2 \
  python -m ngfw.cli setup --docker --mode monitor --data /data --no-user --env /out/.env
```

Leave the interface blank: this container cannot see your network. Then:

```bash
docker compose -f docker-compose.prod.yml run --rm api python -m ngfw.cli create-user admin
export SITE_ADDRESS=ngfw.example.com     # or localhost
docker compose -f docker-compose.prod.yml up -d
docker compose -f docker-compose.prod.yml exec api python -m ngfw.cli doctor
```

Keep `SITE_ADDRESS` set whenever you run Compose. `doctor` should end with `READY`. Open
`https://<SITE_ADDRESS>` and sign in.

## Send it traffic

1. In **System > API keys**, create a key with the **Collector** role. It is shown only once.
2. Send flows from your exporter ([format](API_REFERENCE.md)), or import a capture file:

```bash
NGFW_API_KEY=<key> python -m ngfw.capture.pcap_flows capture.pcap \
  --post https://ngfw.example.com/api/v1/flows
```

With a private certificate authority, also set `SSL_CERT_FILE` to its root certificate.

## Metrics and alerts

Optional. Set `GRAFANA_PASSWORD` (12 or more characters), create the token file, and put your webhook's full
address in `alert-webhook-url`. Containers must be able to read both, so keep them in a folder that
other users cannot open:

```bash
chmod 700 . && grep '^NGFW_METRICS_TOKEN=' .env | cut -d= -f2 | tr -d '\n' > metrics-token
echo 'https://alerts.example.com/your/webhook' > alert-webhook-url     # use your own
chmod 644 metrics-token alert-webhook-url
docker compose -f docker-compose.prod.yml --profile metrics up -d
```

Grafana is at http://localhost:3000 on the server, with a CogniSecure dashboard. Alertmanager sends
alerts, and their recovery, to your webhook. `make monitoring-test` runs these services with the shipped
files and checks that real alerts reach a **local test webhook**. **That does not test your own webhook, email
or chat.** Stop the API for two minutes to check that the right people are told, then start it again and check that they
are told it recovered. Also monitor this server from somewhere else, because it cannot
report its own failure.

## Safety built in

The service runs without root or extra privileges, with read-only application files and memory, CPU and
process limits. Only Caddy is reachable from outside. Data is stored in Docker volumes.

Docker's health check only shows that the process is responding. Use `/readyz`, `doctor` or the
`NotReady` alert to check that protection is working.

## Update or roll back

See [Maintenance](MAINTENANCE.md#upgrade).
