# Docker deployment

For the demo, see the [README](../README.md#try-the-demo). To watch an interface or enforce rules, see
[Network deployment](NETWORK_DEPLOYMENT.md). This guide is for monitoring flows sent by collectors, over
HTTPS. `make deployment-test` runs these steps automatically. See [TEST_REPORTS](TEST_REPORTS.md) for the results.

## Install

```bash
docker compose -f docker-compose.prod.yml build

docker run --rm -it --user "$(id -u):$(id -g)" -v "$PWD:/out" cognisecure/ngfw:2.0.0-rc1 \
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

## Metrics (optional)

Set `GRAFANA_PASSWORD` (12 or more characters) and create the token file. Containers must be able to
read it, so keep it in a folder that other users cannot open:

```bash
chmod 700 . && grep '^NGFW_METRICS_TOKEN=' .env | cut -d= -f2 | tr -d '\n' > metrics-token
chmod 644 metrics-token
docker compose -f docker-compose.prod.yml --profile metrics up -d
```

Grafana is at http://localhost:3000 on the server, with Prometheus already connected. No dashboards are
included. Prometheus evaluates alerts, but **nobody is notified until you connect Alertmanager**. The
configuration was validated, but these two services were not run.

## Safety built in

The service runs without root or extra privileges, with read-only application files and memory, CPU and
process limits. Only Caddy is reachable from outside. Data is stored in Docker volumes.

Docker's health check only shows that the process is responding. Use `/readyz`, `doctor` or the
`NotReady` alert to check that protection is working.

## Update or roll back

See [Maintenance](MAINTENANCE.md#upgrade).
