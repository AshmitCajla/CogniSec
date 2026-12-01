# Reproducibility guide

How to repeat every experiment. The method and its limits are in
[EXPERIMENTAL_METHODOLOGY.md](EXPERIMENTAL_METHODOLOGY.md).

**You need** Docker with about 8 GB of memory, about 10 GB of free disk space (5 GB if the product image
is already built), and the product image (`make image`). Keep data **outside** the repository. Keep the
computer awake while recording traffic, because sleep would change the packet timings. Sleep during
training only slows it down, but do not use any timings taken at that time.

Set these first, using full paths:

```bash
export DATA=/path/to/CogniSecure-datasets
export IMAGE=cognisecure/ngfw:2.0.0-rc2
```

## 1. Get the public captures

Check the Stratosphere Laboratory's current terms first, and cite the lab. The files are 727 MB in total
and contain real recorded traffic. Open them only in a container with no network, as shown below.

| File | From | Bytes | SHA-256 starts with |
|---|---|---|---|
| `ctu-normal-20/2017-04-30_win-normal.pcap` | https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-20/ | 282415864 | `c78a00728f115ab8` |
| `ctu-normal-27/2017_04_30-normal.pcap` | https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-27/ | 444866158 | `41573eaf8775540e` |

The laboratory does not publish hashes for these files. The full SHA-256 of the files we used is in
`artifacts/experiments/round-2/dataset_manifest.json`.

## 2. Record the lab traffic (about 20 minutes)

```bash
python3 scripts/traffic_sessions.py "$DATA/lab-v2" --parallel 3
```
```bash
python3 scripts/traffic_sessions.py "$DATA/lab-v2" --parallel 3 --round2
```

```bash
python3 scripts/traffic_sessions.py "$DATA/lab-v2" --parallel 2 --round3
```

Expect 28 sessions, then 8 more, then 10 more, with 0 failed and no sessions with dropped packets. Stopped partway? Run
it again, and finished sessions are kept. **All attacks stay in containers with no network.** Session
plans and random seeds are fixed, but timing is not, so a new recording gives **similar, not identical**,
traffic.

## 3. Build the datasets

```bash
mkdir -p "$DATA/built" "$DATA/results"
```

Round 1 (about 10 minutes):

```bash
docker run --rm --network none --tmpfs /tmp -v "$PWD:/repo:ro" -v "$DATA:/in:ro" -v "$DATA/built:/out" \
  -w /repo -u root "$IMAGE" python -m ngfw.data.capture_dataset --lab /in/lab-v2 \
  --only train-,select-,calibrate-,test- \
  --benign "ctu-normal-20=/in/ctu-normal-20/2017-04-30_win-normal.pcap:train" \
  --benign "ctu-normal-27=/in/ctu-normal-27/2017_04_30-normal.pcap:external_test" --out /out/round-1
```

For round 2, change `test-` to `r2test-`, add `--views`, and use `--out /out/round-2`. Round 3:

```bash
docker run --rm --network none --tmpfs /tmp -v "$PWD:/repo:ro" -v "$DATA:/in:ro" -v "$DATA/built:/out" \
  -w /repo -u root "$IMAGE" python -m scripts.ai_round3 build --lab /in/lab-v2 \
  --ctu20 /in/ctu-normal-20/2017-04-30_win-normal.pcap --ctu27 /in/ctu-normal-27/2017_04_30-normal.pcap --data /out/round-3
```

Each saved `dataset_manifest.json` has our dataset's ID. With the same captures, the rows should be
identical. The ID also depends on file compression, so it can differ with other NumPy or zlib versions.
The build stops if a capture is in two splits, a tool has no flows, or too much normal UDP is unanswered.

## 4. Run the experiments

```bash
docker run --rm --network none --tmpfs /tmp -v "$PWD:/repo:ro" -v "$DATA/built/round-1:/data:ro" \
  -v "$DATA/results:/out" -w /repo -u root "$IMAGE" python -u -m scripts.ai_experiments \
  --data /data --out /out/my-round-1 --model /out/my-round-1-model
```
```bash
docker run --rm --network none --tmpfs /tmp -v "$PWD:/repo:ro" -v "$DATA/built/round-2:/data:ro" \
  -v "$DATA/results:/out" -w /repo -u root "$IMAGE" python -u -m scripts.ai_round2 \
  --data /data --out /out/my-round-2 --model /out/my-round-2-model
```

```bash
docker run --rm --network none --tmpfs /tmp -v "$PWD:/repo:ro" -v "$DATA/built/round-3:/data:ro" \
  -v "$DATA/results:/out" -w /repo -u root "$IMAGE" python -u -m scripts.ai_round3 run \
  --data /data --current artifacts/flow_model --out /out/my-round-3 --model /out/my-round-3-model
```

The first compares all models, including the deep ones. The second produces the shipped model. The third
compares a new candidate with the shipped model. **If you record new sessions, score them only once.** Each
writes `results.json` (every number) and a verified model, and refuses to overwrite either. The check for
attackers sharing normal users' addresses in round 1 is `scripts/ai_exploratory.py`. Small differences
between processors are expected. **Our round 1 training times include hours when the computer was
asleep, so do not use them.**

## 5. Replay the rules

This compares the rules in this version and in v1.2.0 on the same packets. It also needs the v1.2.0
image, built from the `v1.2.0` tag.

```bash
docker run --rm --network none --tmpfs /tmp -v "$PWD:/repo:ro" -v "$DATA:/in:ro" -w /tmp \
  -e REPLAY_CODE=/repo "$IMAGE" python /repo/scripts/replay_rules.py \
  /in/ctu-normal-20/2017-04-30_win-normal.pcap /in/ctu-normal-27/2017_04_30-normal.pcap
```

For v1.2.0, use `-e REPLAY_CODE=/app` and the image `cognisecure/ngfw:1.2.0`. For the lab sessions, replace
the capture files with `--lab /in/lab-v2`. For the rc2 results, also add `--only train-,select-,calibrate-,test-,r2test-` (36
sessions) or `--only r3test-` (10 sessions).

**Parser comparison:** `scripts/compare_parsers.py` needs Scapy, so use the test image (`tests/Dockerfile`).

## 6. Make the charts

```bash
docker run --rm --network none --tmpfs /tmp -v "$PWD:/repo" -w /repo -u "$(id -u):$(id -g)" "$IMAGE" \
  python -m scripts.research_charts
```

This draws `docs/research/figures/` directly from the saved results, so no number is typed in by hand.

## 7. Run the tests

```bash
make release-check
```

The product, kernel, gateway, failure, browser, performance and deployment tests all run here. The test
runner fails if tests are missing or skipped without approval. See [TEST_REPORTS.md](TEST_REPORTS.md).

## What is saved in the repository

| What | Where |
|---|---|
| All experiment results, and the dataset manifests | `artifacts/experiments/round-1/`, `round-2/`, `round-3/` |
| Rule replay and parser comparison results | `artifacts/experiments/rules/`, `parser/` |
| The shipped model | `artifacts/flow_model/` |
| Evidence that the v1.2.0 problems were real | `docs/research/evidence/v1.2.0-baseline/` |
| Captures and the built dataset | **Not included.** Public captures belong to their publishers, and lab captures are about 1 GB |
