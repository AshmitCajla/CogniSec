# Maintenance

| How often | Task |
|---|---|
| Daily | Check the overview, new critical alerts, sensors (no lost flows) and that backups succeeded |
| Weekly | Review approvals, false positives and temporary rules. Verify the audit log |
| Monthly | Install updates, review users, keys, trusted devices and permanent rules, and run `make audit` |
| Quarterly | Practise a restore and the emergency stop, and reassess the AI's accuracy |

The audit log is **not rotated automatically** and is read in full by searches and the Threat detection page, so
those get slower as it grows. **If the disk fills up,** new audit records wait in memory and readiness fails,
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
uses database format 1. Never open a newer database with an older version.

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
IMAGE=cognisecure/ngfw:2.0.0-rc1 python3 scripts/run_tests.py release-check --out /path/to/results
```
```bash
make release RESULTS=/path/to/results/summary.json
```

The release tool refuses to run unless **every suite passed on this exact commit**. It never overwrites a
release. It creates a ZIP, a checksum and a manifest, then extracts the ZIP and checks every file. Tag the
commit only after that. Pushing a `v*` tag to GitHub would also build, scan and sign images, but that
workflow has never been run.
