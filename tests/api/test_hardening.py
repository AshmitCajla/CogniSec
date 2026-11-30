"""Production-hardening tests: auth startup guard, load shedding, dataset release, XDP guard."""
import json
import os

import pytest


# --------------------------------------------------------------- auth startup guard
def _with_env(**kv):
    """Context-ish helper: set env, return a restore callable."""
    old = {k: os.environ.get(k) for k in kv}
    os.environ.update({k: v for k, v in kv.items() if v is not None})
    for k, v in kv.items():
        if v is None:
            os.environ.pop(k, None)

    def restore():
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return restore


def test_prod_refuses_auth_disabled():
    from ngfw.security.auth import auth_enabled, validate_startup
    restore = _with_env(NGFW_ENV="prod", AUTH_DISABLED="1", JWT_SECRET="x" * 40)
    try:
        probs = validate_startup()
        assert any("AUTH_DISABLED" in p for p in probs)
        assert auth_enabled() is True          # cannot bypass auth in prod even if asked
    finally:
        restore()


def test_prod_refuses_weak_secret():
    from ngfw.security.auth import validate_startup
    restore = _with_env(NGFW_ENV="prod", AUTH_DISABLED=None, JWT_SECRET="please-change-me")
    try:
        assert any("JWT_SECRET" in p for p in validate_startup())
    finally:
        restore()


def test_prod_ok_with_strong_config():
    from ngfw.security.auth import validate_startup
    restore = _with_env(NGFW_ENV="prod", AUTH_DISABLED=None, JWT_SECRET="s" * 40,
                        BOOTSTRAP_ADMIN="admin:" + "p" * 12, NGFW_AUDIT_KEY="k" * 40, NGFW_STATE="sqlite")
    try:
        assert validate_startup() == []
    finally:
        restore()


def test_dev_is_unrestricted():
    from ngfw.security.auth import auth_enabled, validate_startup
    restore = _with_env(NGFW_ENV=None, AUTH_DISABLED="1", JWT_SECRET=None)
    try:
        assert validate_startup() == []        # dev never blocks on config
        assert auth_enabled() is False          # demo bypass works in dev
    finally:
        restore()


# --------------------------------------------------------------- load shedding
def test_load_shed_returns_503_past_capacity():
    import asyncio

    import httpx
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route

    from ngfw.api.loadshed import LoadShedMiddleware

    async def run():
        gate = asyncio.Event()

        async def heavy(request):
            await gate.wait()                   # hold admitted requests open to build concurrency
            return PlainTextResponse("ok")

        async def health(request):
            return PlainTextResponse("ok")

        app = Starlette(routes=[Route("/api/v1/flows", heavy, methods=["POST"]),
                                Route("/healthz", health)])
        app.add_middleware(LoadShedMiddleware, max_inflight=2)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            tasks = [asyncio.create_task(c.post("/api/v1/flows")) for _ in range(6)]
            await asyncio.sleep(0.15)           # let all 6 reach the middleware
            gate.set()                          # release the 2 that were admitted
            resps = await asyncio.gather(*tasks)
            health_code = (await c.get("/healthz")).status_code
        return [r.status_code for r in resps], health_code

    codes, health_code = asyncio.run(run())
    assert codes.count(200) == 2                 # exactly max_inflight admitted
    assert codes.count(503) == 4                 # the rest shed
    assert health_code == 200                    # non-heavy path never shed


# --------------------------------------------------------------- dataset release
def test_dataset_export_and_benchmark(tmp_path):
    import subprocess
    import sys
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    out = tmp_path / "ds"
    r = subprocess.run([sys.executable, "-m", "scripts.export_dataset", "--out", str(out),
                        "--train", "600", "--val", "150", "--test", "300"],
                       cwd=root, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    ds = out / "cognisecure-synth-v1.0"
    # all expected files + manifest + checksums
    for f in ("train.parquet", "test.parquet", "test_seq.npz", "metadata.json", "SHA256SUMS"):
        assert (ds / f).exists(), f
    meta = json.load(open(ds / "metadata.json"))
    assert meta["version"] == "1.0"
    assert len(meta["attack_classes"]) == 11
    assert meta["splits"]["train"]["rows"] == 600
    # reproducible: a second export yields identical data and byte-identical CSVs (parquet
    # containers embed library metadata, so compare content / the deterministic CSV mirror).
    out2 = tmp_path / "ds2"
    subprocess.run([sys.executable, "-m", "scripts.export_dataset", "--out", str(out2),
                    "--train", "600", "--val", "150", "--test", "300"],
                   cwd=root, capture_output=True, text=True, check=True)
    ds2 = out2 / "cognisecure-synth-v1.0"
    m2 = json.load(open(ds2 / "metadata.json"))
    assert meta["files"]["train.csv"] == m2["files"]["train.csv"]      # CSV is byte-stable
    import pandas as pd
    pd.testing.assert_frame_equal(pd.read_parquet(ds / "test.parquet"),
                                  pd.read_parquet(ds2 / "test.parquet"))

    # benchmark harness runs (RandomForest baseline, no model needed) and verifies integrity
    rb = subprocess.run([sys.executable, "-m", "scripts.dataset_benchmark", "--dataset", str(ds),
                         "--baseline", "--out", str(tmp_path / "bench.json")],
                        cwd=root, capture_output=True, text=True)
    assert rb.returncode == 0, rb.stderr
    res = json.load(open(tmp_path / "bench.json"))["result"]
    assert res["accuracy"] > 0.8 and res["detection_rate"] > 0.8


# --------------------------------------------------------------- xdp scaffold guard
def test_xdp_loader_imports_without_bcc():
    # Must import and report unavailability cleanly on non-Linux / no-bcc hosts.
    from ngfw.dataplane.xdp_loader import XDP_SOURCE, XDPEnforcer, available
    assert os.path.exists(XDP_SOURCE)
    if not available():
        with pytest.raises(RuntimeError):
            XDPEnforcer("eth0")
