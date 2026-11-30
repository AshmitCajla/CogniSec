# Installation

## Choose a deployment

| Mode | What it does | Changes traffic? | Runs on |
|---|---|---|---|
| Demo | Synthetic traffic | Never | macOS, Linux (Docker) |
| Monitor | Analyses flows sent by collectors; on Linux it can also watch an interface | Never | Docker; Python on Linux |
| Host | Protects one machine | **Yes** | Linux |
| Gateway | Protects the devices behind a Linux router | **Yes** | Linux |
| Kubernetes | Analyses flows sent by collectors | Never | Kubernetes |

**Start with Monitor, even if you plan to enforce.** Windows was not tested.

## Requirements

- 64-bit computer with 2 or more CPUs, 4 GB of memory and 10 GB of free disk. CogniSecure used about
  0.7 GB in our test. The rest is for the operating system and growth.
- Docker with Compose 2.24 or newer. **Or**, without Docker: Python 3.11 or newer (3.12 was tested),
  Node.js 22 to build the console, plus tcpdump, and nftables for enforcement.
- Host and Gateway: Linux with nftables (tested on kernel 6.12), **console access that does not rely on
  the network**, and the address you manage the machine from.
- Internet access to build the image. Running it does not need internet access.

## What setup does

Setup explains each choice, shows you everything before saving, and **never changes your network**.

1. Asks how you will use CogniSecure, and refuses modes this computer cannot support.
2. Lists network interfaces and asks which to monitor.
3. For enforcement, requires a management address that can never be blocked.
4. Generates secret keys. Nothing has a default password.
5. Shows a summary. Enforcement also makes you type `ENFORCE`.
6. Saves a private `.env` file, creates the administrator and prints a readiness report. With Docker,
   the administrator is created in a separate step.

Every real deployment starts in **shadow mode**, where automation records what it would do and does
nothing. Rules that an administrator adds still apply in host and gateway modes.

## With Docker

Follow [Docker](DOCKER_DEPLOYMENT.md) to monitor flows from collectors, or
[Network deployment](NETWORK_DEPLOYMENT.md) to watch an interface or enforce rules.

## Without Docker

```bash
python3 -m venv .venv && . .venv/bin/activate
make install && make ui
make setup
make doctor
make run
```

On Linux, `requirements.lock` gives you the exact tested versions. It also needs a compiler and
`libnetfilter-queue-dev`:
`pip install --extra-index-url https://download.pytorch.org/whl/cpu -r requirements.lock`.

Live capture and enforcement need root. Run those commands with the virtual environment's Python, for
example `sudo .venv/bin/python -m ngfw.cli run --env .env`. Use `sudo` for setup too, so root owns the
data. No systemd service file is supplied.

## HTTPS

The service listens only on this machine, over plain HTTP. Except in the demo, its sign-in cookie works
only over HTTPS, so you need an HTTPS proxy in front. The Docker files include Caddy. Set
`SITE_ADDRESS` to your server's name:

- **A public name** gets a certificate automatically. Ports 80 and 443 must be reachable from the
  internet.
- **`localhost`** uses Caddy's own certificate authority, so browsers warn until you trust its root.
- **Your own certificate:** see the comments in `deploy/Caddyfile`.

With any other proxy, do not expose `/metrics` or `/authz`. Pass on the original `Host` header and
WebSocket connections. Set `FORWARDED_ALLOW_IPS` to the proxy's address, so sign-in limits apply to each
visitor.

## Check the result

`python -m ngfw.cli doctor --env .env` should end with `READY`. Example:

```
[PASS] Configuration: no problems found
[PASS] AI model: version b9ebb4e73053: files verified and a test prediction ran
[PASS] Users: 1 administrator(s)
READY: 0 problem(s), 1 warning(s)
```

## Uninstall

1. Back up anything you need to keep ([how](BACKUP_AND_RECOVERY.md)).
2. Run `emergency-stop`, which removes the firewall rules. Stopping the service alone leaves them active.
3. Stop the service: `docker compose -f <file> down`. Adding `-v` **permanently deletes** its state,
   audit log and backups.
4. Delete `.env` once you no longer need to verify old audit logs.
