"""Security settings that every deployment file must keep. Scripts test the running stacks."""
import os
import re

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def text(*parts):
    with open(os.path.join(ROOT, *parts)) as f:
        return f.read()


class Loader(yaml.SafeLoader):
    pass


for tag in ("!reset", "!override"):
    Loader.add_constructor(tag, lambda loader, node: None)


def compose(name):
    return yaml.load(text(name), Loader)["services"]


def environment(service):
    e = service.get("environment") or {}
    return e if isinstance(e, dict) else dict(x.split("=", 1) for x in e if "=" in x)


@pytest.mark.parametrize("name", ["docker-compose.yml", "docker-compose.prod.yml", "docker-compose.gateway.yml"])
def test_our_containers_have_limits_and_no_extra_privileges(name):
    ours = {k: s for k, s in compose(name).items() if "cognisecure" in str(s.get("image", ""))}
    assert ours
    for k, s in ours.items():
        assert s.get("privileged") is not True, k
        assert "ALL" in s["cap_drop"], k
        assert set(s.get("cap_add", [])) <= {"NET_ADMIN", "NET_RAW", "DAC_OVERRIDE", "CHOWN", "FOWNER"}, k
        assert any("no-new-privileges" in str(o) for o in s["security_opt"]), k
        assert s["read_only"] is True and s["mem_limit"] and s["pids_limit"], k
        assert "/var/run/docker.sock" not in str(s.get("volumes")), k


def test_only_the_gateway_uses_the_hosts_network_or_extra_capabilities():
    for name in ("docker-compose.yml", "docker-compose.prod.yml"):
        for k, s in compose(name).items():
            assert s.get("network_mode") != "host", (name, k)
            assert not {"NET_ADMIN", "SYS_ADMIN"} & set(s.get("cap_add", [])), (name, k)


def test_container_logs_cannot_fill_the_disk():
    for name in ("docker-compose.yml", "docker-compose.prod.yml", "docker-compose.gateway.yml"):
        for k, s in compose(name).items():
            opts = (s.get("logging") or {}).get("options", {})
            assert opts.get("max-size") and int(opts.get("max-file", 0)) >= 1, (name, k)


def test_only_the_demo_lets_its_model_act_alone():
    assert environment(next(iter(compose("docker-compose.yml").values())))["NGFW_ML_ENFORCE"] == "1"
    for name in ("docker-compose.prod.yml", "docker-compose.gateway.yml", "deploy/helm/cognisecure/values.yaml"):
        assert not re.search(r"NGFW_ML_ENFORCE\W+[\"']?1", text(name)), name
    from ngfw.cli import build_config
    for mode in ("monitor", "gateway", "host"):
        cfg = build_config(mode, "192.0.2.0/24", "/data")
        assert (cfg["NGFW_ML_ENFORCE"], cfg["NGFW_DETECTOR"], cfg["NGFW_MODE"], cfg["NGFW_BACKUP_EVERY_H"]) \
            == ("0", "flow", "shadow", "24"), mode
        assert cfg["SIM_AUTOSTART"] == "0" and cfg["NGFW_ENV"] == "prod"


def test_the_image_runs_as_a_normal_user_with_pinned_packages():
    d = text("Dockerfile")
    assert re.findall(r"^USER (\w+)", d, re.M)[-1] == "app"
    assert "HEALTHCHECK" in d and "requirements.lock" in d and "artifacts/flow_model" in d
    lock = [x for x in text("requirements.lock").splitlines() if x and not x.startswith(("#", "-"))]
    assert len(lock) > 30 and all("==" in x for x in lock)


def test_every_file_uses_the_version_in_the_code():
    from ngfw import __version__ as v
    for name in ("docker-compose.yml", "docker-compose.prod.yml", "docker-compose.gateway.yml", "Makefile", "tests/Dockerfile",
                 "tests/failure/Dockerfile", "tests/frontend/Dockerfile", "scripts/run_tests.py", "scripts/failure_lab.sh",
                 "scripts/frontend_lab.sh", "scripts/image_tests.sh", "scripts/check_source.sh", "scripts/resource_lab.sh", ".github/workflows/ci.yml",
                 "lab/docker-compose.lab.yml", "lab/up.sh", "deploy/experimental/workers.yml"):
        found = set(re.findall(r"cognisecure/ngfw:(\d[\w.\-]*\w)", text(name)))
        assert found <= {v}, (name, found)
    assert f'tag: "{v}"' in text("deploy", "helm", "cognisecure", "values.yaml")


def test_helm_security_settings():
    t = "".join(text("deploy", "helm", "cognisecure", "templates", f) for f in
                os.listdir(os.path.join(ROOT, "deploy", "helm", "cognisecure", "templates")))
    for need in ("runAsNonRoot: true", "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false", "kind: NetworkPolicy",
                 "automountServiceAccountToken: false", "readinessProbe", "livenessProbe", "resources:", "seccompProfile"):
        assert need in t, need
    assert "privileged: true" not in t and "hostNetwork: true" not in t


def test_every_alert_has_a_test_where_it_fires_and_one_where_it_does_not():
    import yaml
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(root, "deploy", "prometheus-alerts.yml")) as f:
        alerts = {r["alert"] for g in yaml.safe_load(f)["groups"] for r in g["rules"]}
    with open(os.path.join(root, "tests", "deployment", "alert_tests.yml")) as f:
        cases = [c for t in yaml.safe_load(f)["tests"] for c in t["alert_rule_test"]]
    assert len(alerts) >= 16
    assert {c["alertname"] for c in cases if c["exp_alerts"]} == {c["alertname"] for c in cases if not c["exp_alerts"]} == alerts


def test_the_grafana_files_are_complete_and_match_each_other():
    import json

    import yaml
    g = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "deploy", "grafana")
    with open(os.path.join(g, "datasources", "ds.yml")) as f:
        uid = yaml.safe_load(f)["datasources"][0]["uid"]        # an empty file is valid YAML, but useless
    with open(os.path.join(g, "dashboards", "cognisecure.json")) as f:
        panels = json.load(f)["panels"]
    assert len(panels) >= 14 and {p["datasource"]["uid"] for p in panels} == {uid}
    with open(os.path.join(g, "dashboards", "provider.yml")) as f:
        assert yaml.safe_load(f)["providers"]
