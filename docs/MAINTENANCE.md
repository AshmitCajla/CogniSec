# Maintenance

| How often | Task |
|---|---|
| Daily | Check the Overview, new critical alerts, and that backups succeeded |
| Weekly | Review approvals, false positives and temporary rules. Verify the audit log |
| Monthly | Install updates, review users, keys, trusted devices and permanent rules, and run `make audit` |
| Quarterly | Practise a restore and the emergency stop, and reassess the AI's accuracy |

The audit log is **not rotated automatically** and is read in full by searches and the Threats page, so
those get slower as it grows. Watch disk space. Developers can use `ngfw.compliance.retention.purge_expired`
to write a verified log without expired records. It never changes the original. There is no console or
command-line tool for this.

## Upgrade

1. Read the [release notes](RELEASE_NOTES.md), create a backup, and keep the old image and `.env`.
2. Try the new version on a test system.
3. Build the new version, run `doctor` with it, then recreate the service:
   `docker compose -f <file> up -d --build`.
4. Check `/readyz`, the Overview page and one test rule.

When enforcing, existing kernel rules stay active while the service restarts, but **new attacks are not
detected**.

**To roll back:** stop the service, start the old version with its old `.env`, and restore the backup
you made in step 1 if the database format changed. The release notes say when it does. This release
uses database format 1. Never open a newer database with an older version.

**From 1.1:** there is no automatic migration. Version 1.1 kept rules, users and trust in memory (or
Redis), so add them again in 1.2. Archive the old audit log, because 1.2 cannot continue an unkeyed log
once a key is set. Version 1.1 could leave orphaned rules in the kernel. **If you used it with
enforcement, stop it and run `sudo nft delete table inet cognisecure` before starting 1.2.**

## Replace the AI model

Training replaces files in the model folder, so work on a copy:

```bash
python -m scripts.train --dataset cicids --path data/my-traffic --out new-model
```

Use labelled data that represents **your** network, keep separate test data from a later time period,
and check for missed attacks as well as false positives. Then train the response policy with
`python -m scripts.train_rl`; check its options so that it uses `new-model`. Finally, record the new
files and check them:

```bash
python -m ngfw.models.integrity new-model --write
```

Set `NGFW_MODEL_DIR` and, to detect replacement, `NGFW_MODEL_DIGEST`. Restart in **shadow mode**. To roll
back, restore the old settings. **Only load models you trust:** model files can run code, and the
manifest detects changes but does not prove who made them. Retraining on real data was not tested for
this release.

## Update dependencies

`requirements.lock` lists the exact versions in the image. To update it, install `requirements.txt` (but
no test tools) and `NetfilterQueue` in a clean `python:3.12-slim` container with the packages from the
Dockerfile's `deps` stage. Save the output of `pip freeze`, without the `+cpu` suffix on torch. Then run
`make audit && make image && make security-test`. Keep `scikit-learn` at the version that saved the
model, or retrain it.

## Release

```bash
make image && make security-test    # everything must pass
make release                        # creates a verified ZIP outside the repository
```

`make release` refuses to run with uncommitted changes or to overwrite an existing release. Pushing a
`v*` tag to GitHub also builds, scans and signs images. That workflow was not run for this release.
