# Maintenance

| How often | Task |
|---|---|
| Daily | Check the overview, new critical alerts, sensors (no lost flows) and that backups succeeded |
| Weekly | Review approvals, false positives and temporary rules. Verify the audit log |
| Monthly | Install updates, review users, keys, trusted devices and permanent rules, and run `make audit` |
| Quarterly | Practise a restore and the emergency stop, and reassess the AI's accuracy |

**Audit log:** when it reaches 100 MB (`NGFW_AUDIT_MAX_MB`), it is renamed to `audit.jsonl.000001`, then
`.000002` and so on, and a new file begins. All the files form one chain, and **none are ever deleted**.
Watch the disk. To archive old files, copy them somewhere safe **with the key**, check the copies, and
only then remove the oldest. After that, the normal check fails because files are missing. `audit-verify --partial`
checks the rest, and says that it is not complete. Searches start with the newest file, but a search
with few matches reads them all. **If the disk fills up,** new audit records wait in memory and readiness fails,
so free some space **before restarting**, or those records will be lost. A warning is recorded below
`NGFW_MIN_FREE_MB` (200 MB by default). Docker keeps at most five 10 MB log files for each container. Developers can use `ngfw.compliance.retention.purge_expired`
to write a verified log without expired records. It never changes the original. There is no console or
command-line tool for this.

## Upgrade

1. Read the [release notes](RELEASE_NOTES.md), create a backup, and keep the old image and `.env`.
2. Try the new version on a test system.
3. Build the new version, run `doctor` with it, then recreate the service:
   `docker compose -f <file> up -d --build`.
4. Check `/readyz`, the Security overview and one test rule.

When enforcing, existing kernel rules stay active while the service restarts, but **new attacks are not
detected**.

**To roll back:** stop the service, start the old version with its old `.env`, and restore the backup
you made in step 1 if the database format changed. The release notes say when it does. This release
uses database format 2. The first time it opens a format 1 database, it makes a copy beside it
(`*.before-schema-2-*`) and then upgrades it in one step. If that fails, nothing changes. The copy contains
password hashes, so keep it private and delete it when you no longer need it. Changes made after the upgrade are not in
it. This version refuses databases from newer versions, **but versions 1.2 and 2.0.0-rc1 do not: they can
open a newer database and mark it as old. They also cannot continue an audit log that has been rotated,
or use two-step sign-in. Never open this version's data with them.** Restore the backup from step 1 instead.

**From 2.0.0-rc1:** **if you monitor passively, upgrade, because a flood of pings could stop the service**. Then:

- To turn on two-step sign-in, add `NGFW_MFA_KEY` (`openssl rand -hex 32`, and back it up) and
  `NGFW_REQUIRE_MFA=admin`. It stays off until you do. Administrators then set it up at their next request.
- Inline sensors now inspect up to 8,000 packets a second, and the rest pass uninspected. Measure your own
  hardware before changing `NGFW_INLINE_MAX_PPS`. Anti-spoofing is off until you set `NGFW_ANTISPOOF`.
- Update the sensors with the API. Connections to a SIEM, webhook, MISP or ticket system that **redirects**
  now fail, so use its final address.
- Monitoring now needs `alert-webhook-url` ([how to set it up](DOCKER_DEPLOYMENT.md#metrics-and-alerts)).

**From 1.2:** the database format has not changed. **If you used inline enforcement in 1.2, upgrade, because
it could block normal users.** Then review any automatic blocks it left. Other changes:

- Real deployments now use the flow model. Remove `NGFW_MODEL_DIR` unless you use your own model.
- Device posture expires after 24 hours (`NGFW_POSTURE_MAX_AGE`), so make sure your posture reports are
  sent more often than that.
- `NGFW_PROT_CONN_FLOOD_COUNT` is now 400 by default. An invalid `NGFW_PROT_*` value now stops startup.
- To turn on scheduled backups, add `NGFW_BACKUP_EVERY_H=24`.
- Update your sensors together with the API: older sensors cannot report outcomes.

**From 1.1:** there is no automatic migration. Version 1.1 kept rules, users and trust in memory (or
Redis), so add them again in 1.2. Archive the old audit log, because 1.2 cannot continue an unkeyed log
once a key is set. Version 1.1 could leave orphaned rules in the kernel. **If you used it with
enforcement, stop it and run `sudo nft delete table inet cognisecure` before starting 1.2.**

## Replace the AI model

Follow the [reproducibility guide](REPRODUCIBILITY_GUIDE.md), and add labelled captures from **your** network.
Keep whole captures separate for training and testing. The test captures should be newer, and must include
normal traffic from your network. The experiment script refuses to overwrite results or models.

Check the new model folder, then set `NGFW_MODEL_DIR` and, to detect replacement, `NGFW_MODEL_DIGEST`:

```bash
python -m ngfw.models.integrity PATH_TO_NEW_MODEL
```

Restart in **shadow mode** and compare it with the old model. To roll back, restore the old settings.
**Only load models you trust:** model files can run code, and the manifest detects changes but does not
prove who made them.

## Update dependencies

`requirements.lock` lists the exact versions in the image. To update it, install `requirements.txt` (but
no test tools) and `NetfilterQueue` in a clean `python:3.12-slim` container with the packages from the
Dockerfile's `deps` stage. Save the output of `pip freeze`, without the `+cpu` suffix on torch. Then run
`make audit && make image && make release-check`. Keep `scikit-learn` at the version that saved the
model, or retrain it.

## Release

Use a folder **outside** the repository for the results:

```bash
make image
```
```bash
IMAGE=cognisecure/ngfw:2.0.0-rc2 python3 scripts/run_tests.py release-check --out /path/to/results
```
```bash
make release RESULTS=/path/to/results/summary.json
```

The release tool refuses to run unless **every suite passed on this exact commit**. It never overwrites a
release. It creates a ZIP, a checksum and a manifest, then extracts the ZIP and checks every file. Tag the
commit only after that. Pushing a `v*` tag to GitHub would also build, scan and sign images, but that
workflow has never been run.
