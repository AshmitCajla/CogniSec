# Backup and recovery

## What is included

| Included | Not included |
|---|---|
| Rules, trust, users, two-step secrets (encrypted), API keys (as hashes), approvals, responses and tickets, Zero Trust state, behaviour baselines | **`.env` and its secrets. Back these up separately** |
| The audit log (every file) and its `.head` file | The model and application (part of the release) |
| The policy, for reference | Caddy certificates, and Prometheus and Grafana data |

Without the matching `NGFW_AUDIT_KEY`, a restored audit log **cannot be verified**. Without `NGFW_MFA_KEY`,
authenticator codes do not work, although recovery codes do. Backups contain
password hashes and are **not encrypted**. Encrypt them before storing them elsewhere.

Built-in backup supports SQLite. If you use Redis, back it up with its own tools.

## Back up

Use **Backup and recovery > Back up now**, or:

```bash
python -m ngfw.cli backup --env .env
```

Backups are consistent even while the service is running, and each one is checked after it is created.
Also create one before every change.

**Scheduled backups.** Set `NGFW_BACKUP_EVERY_H` (the setup tool sets 24 hours, except for the demo) and
`NGFW_BACKUP_KEEP` (7). Old *scheduled* backups are deleted only after a newer one has been checked.
**Manual backups are never deleted.** A failure is audited, makes `/readyz` fail, and is retried every 10
minutes. Scheduled backups stay on the same server, so **they do not protect you if you lose it**. Copy them to another machine, and remove old ones according to
your retention policy. In Docker, download them from the console, or use
`docker compose -f <file> cp api:/data/backups ./backups` (for the gateway:
`cognisecure:/var/lib/cognisecure/backups`).

## Restore

Practise on a test machine first. Restoring checks the whole backup before changing anything, and
**renames current files instead of deleting them**.

```bash
# 1. Check the backup. This changes nothing.
python -m ngfw.cli restore BACKUP.tar.gz --env .env --verify-only
# 2. STOP THE SERVICE. Restoring while it runs can corrupt data.
# 3. Restore, then check.
python -m ngfw.cli restore BACKUP.tar.gz --env .env
python -m ngfw.cli doctor --env .env
# 4. Start the service.
```

With Docker, put the backup in its volume, stop the service, and restore using a temporary container:

```bash
docker compose -f docker-compose.prod.yml stop api
docker compose -f docker-compose.prod.yml run --rm -it api \
  python -m ngfw.cli restore /data/backups/BACKUP.tar.gz
docker compose -f docker-compose.prod.yml up -d
```

For the gateway, use `docker-compose.gateway.yml`, the service name `cognisecure` and
`/var/lib/cognisecure/backups`.

**When enforcing, review the rules first.** Starting the service applies the rules in the backup, which
may be out of date. A restore can also bring back recovery codes that have been used since the backup, so ask people
to make new ones. To start with enforcement off, run `emergency-stop` after restoring and **before**
starting. Check the rules in the console, then resume. Restoring also brings back old passwords, users
and API keys, so revoke any that should no longer work.

**What a restore never brings back.** Everyone is signed out, and all access sessions and temporary
grants end, so ended access cannot return. If the emergency stop is on, or its current state cannot
be read, **it stays on**. An administrator must resume enforcement.

**If a restore is interrupted,** CogniSecure refuses to start, because it might otherwise start with an empty
database and no rules. **Run the restore again.** The previous files are kept. An emergency stop pressed
in between is remembered.

To undo a restore, stop the service and rename the `.before-restore-…` files back to their original
names. First move aside the restored database, along with any new `-wal` and `-shm` files beside it.

## Recover a lost server

1. Install the **same version** of CogniSecure on a new machine.
2. Put your saved `.env` in place. Do not run setup again, because it creates new keys.
3. Restore the latest backup as above, then run `doctor` and `audit-verify`.
4. Check the rules, then start the service. Repeat the checks in
   [Network deployment](NETWORK_DEPLOYMENT.md#step-3-prove-that-it-works).

You lose any changes made since the last backup.

## What was tested

Automated tests cover creating and restoring a backup after data changed, keeping the previous files, and
refusing damaged, truncated or malicious archives without changing anything. They also cover scheduling, deleting old scheduled backups, failed
backups, a full disk, keeping the emergency stop, ending access, and creating backups in the production
container. Restores were killed at every file step, and each one was either complete or refused until it was run
again. A live gateway was restored into a separate installation, in different folders of the **same
container**. Its users, two-step sign-in, audit log and real blocking all worked. **Restoring to a different machine is BLOCKED:** see
[validation/README](../validation/README.md#7-recovery-on-another-machine). The Docker restore commands
above, large data sets and Redis were **not** tested.
