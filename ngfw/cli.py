"""CogniSecure command line: guided setup, checks, backup, restore and emergency stop.

    python -m ngfw.cli setup              guided configuration; writes a private .env file
    python -m ngfw.cli validate           check a configuration without changing anything
    python -m ngfw.cli doctor             deployment readiness report
    python -m ngfw.cli create-user        add a console user
    python -m ngfw.cli reset-password     set a password, unlock and enable the account
    python -m ngfw.cli reset-mfa          remove someone's two-step sign-in (a lost phone)
    python -m ngfw.cli audit-verify       check the audit log for tampering
    python -m ngfw.cli backup | restore   save or recover state and the audit log
    python -m ngfw.cli emergency-stop     remove all CogniSecure firewall rules now
    python -m ngfw.cli resume             allow enforcement again

Only ``emergency-stop`` and ``resume`` affect firewall rules. No command changes routes, DNS,
SSH or network interfaces.
"""
from __future__ import annotations

import argparse
import getpass
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODES = {
    "demo": "try it on this computer: synthetic traffic, changes nothing on the network",
    "monitor": "analyse real traffic and record decisions, but never block (start here)",
    "host": "enforce on this Linux machine, protecting this machine only",
    "gateway": "enforce on a Linux router, protecting the devices behind it",
}
LINUX_ONLY = ("host", "gateway")
SAFE_VALUE = re.compile(r"[A-Za-z0-9_./:,@%+=~-]*")


class SetupError(RuntimeError):
    pass


# ------------------------------------------------------------------------- .env files
def read_env(path: str) -> dict[str, str]:
    out = {}
    with open(path) as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if line and not line.startswith("#"):
                key, sep, value = line.partition("=")
                if not sep or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
                    raise SetupError(f"{path} line {n} is not KEY=value")
                out[key] = value
    return out


def write_env(path: str, values: dict[str, str]) -> None:
    """Create a file only its owner can read. Never overwrites an existing configuration."""
    for k, v in values.items():
        if not SAFE_VALUE.fullmatch(v):     # Docker, systemd and shells parse other characters differently
            raise SetupError(f"{k} contains a character that is not allowed in a configuration file")
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise SetupError(f"{path} already exists. Move it aside first; replacing it would discard its "
                         "secrets.") from None
    with os.fdopen(fd, "w") as f:
        f.write("# CogniSecure configuration. Contains secrets: keep it private and back it up separately.\n")
        f.writelines(f"{k}={v}\n" for k, v in values.items())


def load_env(path: str | None) -> None:
    """Load a configuration file the operator named. It wins over existing variables.

    Otherwise defaults (such as the image's data paths) could silently point a command at a
    different database from the running service.
    """
    if path:
        if not os.path.isfile(path):
            raise SetupError(f"{path} not found")
        os.environ.update(read_env(path))


# ---------------------------------------------------------------------- configuration
def build_config(mode: str, mgmt: str, data_dir: str, protected: str = "", automation: str = "") -> dict[str, str]:
    live = mode in LINUX_ONLY
    data_dir = os.path.abspath(data_dir)
    cfg = {
        "NGFW_ENV": "dev" if mode == "demo" else "prod",
        "NGFW_STATE": "sqlite",
        "NGFW_STATE_PATH": f"{data_dir}/state/cognisecure.db",
        "NGFW_AUDIT": f"{data_dir}/audit/audit.jsonl",
        "NGFW_BACKUP_DIR": f"{data_dir}/backups",
        "NGFW_BACKUP_EVERY_H": "0" if mode == "demo" else "24",
        "NGFW_BACKUP_KEEP": "7",
        "NGFW_BACKEND": "nftables" if live else "dryrun",
        "NGFW_EXECUTE": "1" if live else "0",
        # Real deployments start by recording decisions only, until an operator changes it.
        "NGFW_MODE": automation or ("assisted" if mode == "demo" else "shadow"),
        # No model has been validated on your network, so only the demo lets its model act alone.
        "NGFW_ML_ENFORCE": "1" if mode == "demo" else "0",
        "NGFW_DETECTOR": "ensemble" if mode == "demo" else "flow",
        "NGFW_SEGMENTATION": "monitor",
        "SIM_AUTOSTART": "1" if mode == "demo" else "0",
        "JWT_SECRET": secrets.token_hex(32),
        "NGFW_AUDIT_KEY": secrets.token_hex(32),
        "NGFW_METRICS_TOKEN": secrets.token_hex(16),
        "NGFW_MFA_KEY": secrets.token_hex(32),
        # Real deployments make administrators set up two-step sign-in the first time they sign in.
        "NGFW_REQUIRE_MFA": "off" if mode == "demo" else "admin",
    }
    if live:
        cfg["NGFW_FW_MODE"] = "host" if mode == "host" else "forward"
        cfg["NGFW_LOCK_FILE"] = f"{data_dir}/state/firewall.lock"
    if mgmt:
        cfg["NGFW_MGMT_CIDRS"] = mgmt
    if protected:
        cfg["NGFW_PROTECTED_CIDRS"] = protected
    return cfg


def check_networks(text: str, what: str, required: bool = False) -> str:
    from .firewall.enforcer import RuleError, parse_network
    items = [i.strip() for i in text.split(",") if i.strip()]
    if required and not items:
        raise SetupError(f"{what} is required when enforcing, so a rule can never lock you out")
    try:
        return ",".join(str(parse_network(i, what)) for i in items)
    except RuleError as e:
        raise SetupError(str(e)) from None


# ----------------------------------------------------------------------------- doctor
def checks() -> list[tuple[str, str, str]]:
    """(PASS|WARN|FAIL, subject, detail) for the current environment. Changes nothing."""
    from .security.auth import is_prod, live_enforcement, validate_startup
    out: list[tuple[str, str, str]] = []

    def add(ok, subject, detail, bad="FAIL"):
        out.append(("PASS" if ok else bad, subject, detail))

    live, linux = live_enforcement(), sys.platform == "linux"
    add(sys.version_info >= (3, 11), "Python", f"{platform.python_version()} (3.11 or newer is required)")
    add(linux or not live, "Operating system", platform.platform() + ("" if linux else " (enforcement needs Linux)"))
    for p in validate_startup():
        out.append(("FAIL", "Configuration", p))
    if not validate_startup():
        out.append(("PASS", "Configuration", "no problems found" if is_prod() or live else
                    "no problems found (development mode has few requirements)"))

    data = os.path.dirname(os.path.abspath(os.getenv("NGFW_STATE_PATH", os.path.join(ROOT, "artifacts", "state", "x"))))
    parent = data
    while not os.path.isdir(parent):
        parent = os.path.dirname(parent)
    add(os.access(parent, os.W_OK | os.X_OK), "Data folder", f"{data}" + ("" if parent == data else " (will be created)"))
    free = shutil.disk_usage(parent).free / 1e9
    add(free >= 2, "Disk space", f"{free:.1f} GB free (2 GB or more is recommended)", "WARN")
    try:
        total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1e9
        add(total >= 2, "Memory", f"{total:.1f} GB installed (2 GB or more is recommended)", "WARN")
    except (ValueError, OSError):
        out.append(("WARN", "Memory", "could not be measured"))
    add(os.path.isdir(os.path.join(ROOT, "dashboard", "dist")), "Console", "built" if os.path.isdir(
        os.path.join(ROOT, "dashboard", "dist")) else "not built; run: make ui", "WARN")

    try:
        from .models.flow_engine import bundled_model, load_engine
        model = bundled_model()
        eng = load_engine(model)
        m = eng.manifest
        import pandas as pd
        eng.predict(pd.DataFrame([{"src_ip": "192.0.2.1", "dst_ip": "192.0.2.2"}]))
        out.append(("PASS", "AI model", f"version {m['model_version']}: files verified and a test prediction ran"))
    except Exception as e:
        out.append(("FAIL", "AI model", str(e)))

    policy = os.getenv("NGFW_POLICY", os.path.join(ROOT, "config", "policy.yaml"))
    try:
        from .zerotrust.pdp import PolicyDecisionPoint
        p = PolicyDecisionPoint(policy)
        missing = {"roles", "resources", "segment_matrix", "risk_thresholds", "jit"} - set(p.policy)
        add(not missing, "Zero Trust policy", policy if not missing else f"missing sections: {sorted(missing)}")
    except Exception as e:
        out.append(("FAIL", "Zero Trust policy", f"{policy}: {e}"))

    try:
        from .state.store import SQLiteStore, make_store
        kind = os.getenv("NGFW_STATE", "memory")
        if kind == "sqlite" and not os.path.exists(os.getenv("NGFW_STATE_PATH", "")):
            out.append(("WARN", "Users", "no database yet; create an administrator before the first start"))
        else:
            store = make_store(kind)
            admins = [u for u in store.hvals("users") if u["role"] == "admin" and not u.get("disabled")]
            ok = bool(admins or os.getenv("BOOTSTRAP_ADMIN") or os.getenv("OIDC_JWKS_URL"))
            add(ok, "Users", f"{len(admins)} administrator(s)" if ok else
                "no administrator; run: python -m ngfw.cli create-user", "FAIL" if is_prod() else "WARN")
            if isinstance(store, SQLiteStore) and (store.hget("settings", "enforcement") or {}).get("suspended"):
                out.append(("WARN", "Emergency stop", "enforcement is stopped; use 'resume' when it is safe"))
    except Exception as e:
        out.append(("FAIL", "State storage", str(e)))

    audit = os.getenv("NGFW_AUDIT")
    from .audit import max_bytes
    try:
        size = max_bytes()
        add(bool(size), "Audit log rotation", f"a new file every {size / 1e6:g} MB" if size
            else "off, so the file grows without limit", "WARN")
    except ValueError as e:
        add(False, "Audit log rotation", str(e))
    if audit and os.path.exists(audit):
        from .audit import AuditLog
        v = AuditLog.verify(audit)
        add(v["valid"], "Audit log", f"{v['records_checked']} records intact" if v["valid"] else v["reason"])

    from . import maintenance
    try:
        cfg = maintenance.settings()
        add(bool(cfg["every_h"]) or not is_prod(), "Scheduled backups", f"every {cfg['every_h']:g} hours"
            if cfg["every_h"] else "off; set NGFW_BACKUP_EVERY_H", "WARN")
        if cfg["cert"]:
            c = maintenance.certificate(cfg["cert"])
            add(c["status"] == "ok", "TLS certificate", f"{c['path']}: {c['status'].replace('_', ' ')}" + (
                f" ({c['days_left']} days left)" if "days_left" in c else f" ({c['detail']})"),
                "WARN" if c["status"] == "expiring_soon" else "FAIL")
    except ValueError as e:
        out.append(("FAIL", "Maintenance settings", str(e)))
    try:
        from .firewall.protections import ProtectionConfig
        ProtectionConfig.from_env()
        out.append(("PASS", "Protection rules", "settings are valid"))
    except ValueError as e:
        out.append(("FAIL", "Protection rules", str(e)))

    if live:
        add(shutil.which("nft") is not None, "Firewall tool", shutil.which("nft") or "nft not found; install nftables")
        if shutil.which("nft"):     # --check asks the kernel to validate without changing anything
            r = subprocess.run(["nft", "--check", "-f", "-"], input="add table inet cognisecure\n",
                               capture_output=True, text=True, timeout=10)
            add(r.returncode == 0, "Firewall access", "the kernel accepts rule changes from this user"
                if r.returncode == 0 else f"{r.stderr.strip()[:200]} (NET_ADMIN is required)")
        if os.getenv("NGFW_FW_MODE", "forward") == "forward" and linux:
            for fam, path in (("IPv4", "/proc/sys/net/ipv4/ip_forward"),
                              ("IPv6", "/proc/sys/net/ipv6/conf/all/forwarding")):
                try:
                    with open(path) as f:
                        on = f.read().strip() == "1"
                except OSError:
                    on = False
                add(on, f"{fam} forwarding", "on" if on else "off, so this machine does not route it. CogniSecure "
                    "never changes this setting", "WARN")
        out.append(("WARN", "Recovery", "confirm console access, and practise 'emergency-stop', before relying on this"))
    port = int(os.getenv("NGFW_PORT", "8000"))
    with socket.socket() as s:
        s.settimeout(1)
        used = s.connect_ex(("127.0.0.1", port)) == 0
    add(not used, f"Port {port}", "free" if not used else "in use (expected if CogniSecure is running)", "WARN")
    return out


def report(rows) -> int:
    for level, subject, detail in rows:
        print(f"[{level}] {subject}: {detail}")
    fails = sum(r[0] == "FAIL" for r in rows)
    warns = sum(r[0] == "WARN" for r in rows)
    print(f"\n{'NOT READY' if fails else 'READY'}: {fails} problem(s), {warns} warning(s)")
    return 1 if fails else 0


# --------------------------------------------------------------------------- commands
def _ask(prompt: str, default: str = "") -> str:
    try:
        return input(f"{prompt}{f' [{default}]' if default else ''}: ").strip() or default
    except EOFError:
        raise SetupError("setup needs answers. For unattended use, pass --yes with --mode and the other options") \
            from None


def _password(username: str, from_stdin: bool = False) -> str:
    from .security.auth import AuthError, check_password_policy
    while True:
        if from_stdin:
            pw = sys.stdin.readline().rstrip("\n")
        else:
            pw = getpass.getpass(f"Password for {username} (12 characters or more): ")
            if pw != getpass.getpass("Type it again: "):
                print("The passwords do not match. Try again.")
                continue
        try:
            check_password_policy(username, pw)
            return pw
        except AuthError as e:
            if from_stdin:
                raise
            print(f"{e}. Try again.")


def cmd_setup(a) -> int:
    if os.path.exists(a.env):
        raise SetupError(f"{a.env} already exists. Use 'validate' to check it, or move it aside to start again.")
    print("CogniSecure setup\nNothing on your network changes. You review everything before it is saved.\n")
    mode = a.mode
    if not mode and a.yes:
        raise SetupError("--yes needs --mode")
    if not mode:
        print("Step 1. How will you use CogniSecure?")
        for i, (k, text) in enumerate(MODES.items(), 1):
            print(f"  {i}. {k}: {text}")
        while mode not in MODES:
            answer = _ask("Choose a number or name", "demo")
            mode = list(MODES)[int(answer) - 1] if answer in ("1", "2", "3", "4") else answer
    if mode in LINUX_ONLY and sys.platform != "linux" and not a.docker:
        raise SetupError(f"'{mode}' enforces with nftables, so it needs Linux. Use 'demo' or 'monitor' here.")

    interfaces = [n for _, n in socket.if_nameindex()]
    print(f"\nStep 2. Network\n  Interfaces on this machine: {', '.join(interfaces)}")
    iface = a.interface
    if not iface and not a.yes and mode != "demo":
        iface = _ask("Which interface should be monitored? (leave blank to decide later)")
    if iface and not a.docker and iface not in interfaces:
        raise SetupError(f"there is no interface called {iface!r}")
    mgmt, protected = a.mgmt or "", a.protect or ""
    if mode in LINUX_ONLY and not mgmt and not a.yes:
        print("  Enter the address or network you administer this machine from. CogniSecure never blocks it.\n"
              "  Keep it small (often a single computer), because its traffic is not filtered.")
        mgmt = _ask("Management address or network, for example 192.168.1.10")
    if mode != "demo" and not protected and not a.yes:
        protected = _ask("Critical servers that automation must never block (optional)")
    mgmt = check_networks(mgmt, "management network", mode in LINUX_ONLY)
    protected = check_networks(protected, "protected network")

    cfg = build_config(mode, mgmt, a.data, protected, a.automation or "")
    if iface:
        cfg["CAP_IFACE"] = iface
        cfg["NGFW_DATAPLANE"] = a.dataplane or "capture"
    elif a.dataplane == "nfqueue":
        cfg["NGFW_DATAPLANE"] = "nfqueue"
    elif a.dataplane:
        raise SetupError("--dataplane capture needs --interface")
    if cfg.get("NGFW_DATAPLANE") == "nfqueue" and mode not in LINUX_ONLY:
        raise SetupError("nfqueue inspects packets inline, so it needs host or gateway mode")
    print("\nStep 3. Sign-in and encryption\n  Secret keys are generated for you.")
    cfg["NGFW_COOKIE_SECURE"] = "0" if mode == "demo" else "1"
    if mode != "demo":
        print("  The console works only over HTTPS. Put a TLS proxy in front of it; see docs/INSTALLATION.md.")
    username = a.admin or ("admin" if a.yes else _ask("Administrator name", "admin"))
    password = None
    if not a.no_user:       # with Docker, the account is created inside the container's data volume
        password = _password(username, a.password_stdin)

    print("\nStep 4. Review")
    hidden = {"JWT_SECRET", "NGFW_AUDIT_KEY", "NGFW_METRICS_TOKEN"}
    for k, v in cfg.items():
        print(f"  {k}={'(generated secret)' if k in hidden else v}")
    if mode in LINUX_ONLY:
        print("\n  IMPORTANT: when the service starts, it can change this machine's firewall. It starts in shadow\n"
              "  mode, so nothing is blocked automatically, but rules an administrator adds DO apply.\n"
              "  If CogniSecure stops, rules already in the kernel stay active until it restarts or you run:\n"
              "    sudo nft delete table inet cognisecure")
        phrase = "ENFORCE"
        if a.yes and not a.confirm_enforcement:
            raise SetupError("add --confirm-enforcement to allow changes to the real firewall")
        if not a.yes and _ask(f"Type {phrase} to confirm you have console access and want this") != phrase:
            print("Cancelled. Nothing was saved.")
            return 1
    elif not a.yes and _ask("Save this configuration? (yes/no)", "yes").lower() not in ("y", "yes"):
        print("Cancelled. Nothing was saved.")
        return 1

    write_env(a.env, cfg)
    print(f"\nSaved {a.env} (only you can read it).")
    if password:
        for k, v in cfg.items():        # this configuration, not whatever the shell already had
            os.environ[k] = v
        from .security.auth import Identity
        from .state.store import SQLiteStore
        os.environ.pop("BOOTSTRAP_ADMIN", None)
        Identity(SQLiteStore(cfg["NGFW_STATE_PATH"])).create_user(username, password, "admin")
        print(f"Created administrator {username}.\n\nStep 5. Readiness check")
        code = report(checks())
        print(f"\nTo start: python -m ngfw.cli run --env {a.env}")
        return code
    print("Next: create the administrator, then start the service. See docs/DOCKER_DEPLOYMENT.md.")
    return 0


def cmd_validate(a) -> int:
    load_env(a.env)
    from .security.auth import validate_startup
    problems = validate_startup()
    for name in ("NGFW_MGMT_CIDRS", "NGFW_PROTECTED_CIDRS"):
        try:
            check_networks(os.getenv(name, ""), name)
        except SetupError as e:
            problems.append(str(e))
    for name, allowed in (("NGFW_MODE", ("shadow", "supervised", "assisted", "autonomous")), ("NGFW_BACKEND", ("dryrun", "nftables")),
                          ("NGFW_FW_MODE", ("host", "forward")), ("NGFW_SEGMENTATION", ("monitor", "enforce")),
                          ("NGFW_STATE", ("memory", "sqlite", "redis")), ("NGFW_ENV", ("dev", "prod"))):
        v = os.getenv(name)
        if v and v not in allowed:
            problems.append(f"{name} must be one of {', '.join(allowed)}, not {v!r}")
    if a.env and os.stat(a.env).st_mode & 0o077:
        problems.append(f"other users can read {a.env}; run: chmod 600 {a.env}")
    for p in problems:
        print(f"[FAIL] {p}")
    print("Configuration is valid." if not problems else f"{len(problems)} problem(s) found.")
    return 1 if problems else 0


def cmd_doctor(a) -> int:
    load_env(a.env)
    return report(checks())


def _store():
    from .state.store import MemoryStore, make_store
    s = make_store(os.getenv("NGFW_STATE", "memory"))
    if type(s) is MemoryStore:
        raise SetupError("this needs saved state (NGFW_STATE=sqlite or redis). Pass --env with your configuration file")
    return s


def _audit(action: str, detail: str, severity: str = "high") -> None:
    if os.getenv("NGFW_AUDIT"):
        import time

        from .audit import AuditLog
        AuditLog(os.environ["NGFW_AUDIT"]).append({
            "type": "admin", "action": action, "by": f"cli:{getpass.getuser()}", "ts": time.time(),
            "severity": severity, "rationale": detail})


def cmd_create_user(a) -> int:
    load_env(a.env)
    from .security.auth import Identity
    Identity(_store()).create_user(a.username, _password(a.username, a.password_stdin), a.role)
    _audit("USER_CREATE", f"created {a.username} ({a.role})")
    print(f"Created {a.username} ({a.role}).")
    return 0


def cmd_reset_password(a) -> int:
    load_env(a.env)
    from .security.auth import Identity
    ident = Identity(_store())
    ident.set_password(a.username, _password(a.username, a.password_stdin))
    ident.update_user(a.username, disabled=False)
    _audit("PASSWORD_RESET", f"reset the password of {a.username}")
    print(f"Password changed. {a.username} is enabled and unlocked, and has been signed out everywhere.")
    return 0


def cmd_reset_mfa(a) -> int:
    load_env(a.env)
    from .security.auth import AuthError, Identity
    ident = Identity(_store())
    if not ident.store.hget("users", a.username):
        raise AuthError("no such user")
    had = ident.mfa.remove(a.username)
    ident.revoke_sessions(a.username)
    _audit("MFA_RESET", f"reset two-step sign-in for {a.username} from the command line")
    print(f"Two-step sign-in for {a.username} {'was reset' if had else 'was not on'}. They have been signed out everywhere.")
    return 0


def cmd_audit_verify(a) -> int:
    load_env(a.env)
    from .audit import AuditLog
    path = a.file or os.getenv("NGFW_AUDIT")
    from .audit import segments
    if not path or not os.path.isdir(os.path.dirname(path) or ".") or not (os.path.exists(path) or segments(path)):
        raise SetupError("audit log not found. Pass --env or --file")
    v = AuditLog.verify(path, partial=getattr(a, "partial", False))
    if v["valid"]:
        print(f"OK: {v['records_checked']} records intact" + ("" if v["keyed"] else " (no key is set, so a full rewrite "
                                                             "would not be detected)"))
        if not v["complete"]:
            print("NOT COMPLETE. These earlier files were not here, so they were not checked: "
                  + ", ".join(f"{os.path.basename(path)}.{i:06d}" for i in v["missing_files"]))
        return 0
    print(f"FAILED in {v['file']}{' at record ' + str(v['broken_at_line']) if v['broken_at_line'] else ''}: {v['reason']}")
    return 1


def cmd_backup(a) -> int:
    load_env(a.env)
    from . import backup
    from .audit import AuditLog
    out = a.out or os.getenv("NGFW_BACKUP_DIR") or "backups"
    audit = os.getenv("NGFW_AUDIT")
    if not audit:
        raise SetupError("NGFW_AUDIT is not set. Pass --env with your configuration file")
    path = backup.create(_store(), AuditLog(audit), os.getenv("NGFW_POLICY", os.path.join(ROOT, "config", "policy.yaml")),
                         out)
    print(f"Created and verified {path}\nThe .env file is NOT included. Keep a copy somewhere safe: without its "
          "NGFW_AUDIT_KEY, restored audit records cannot be verified, and without its NGFW_MFA_KEY, "
          "authenticator codes will not work.")
    return 0


def cmd_restore(a) -> int:
    load_env(a.env)
    from . import backup
    state, audit = os.getenv("NGFW_STATE_PATH"), os.getenv("NGFW_AUDIT")
    if os.getenv("NGFW_STATE") != "sqlite" or not state or not audit:
        raise SetupError("restore needs NGFW_STATE=sqlite, NGFW_STATE_PATH and NGFW_AUDIT. Pass --env")
    m = backup.verify(a.file)
    import time
    print(f"Backup made {time.ctime(m['created'])} by version {m['version']}. All its files are intact.")
    if a.verify_only:
        return 0
    print("STOP CogniSecure before continuing. Current data is renamed, not deleted.")
    if not a.yes and _ask("Type RESTORE to continue") != "RESTORE":
        print("Cancelled. Nothing changed.")
        return 1
    out = backup.restore(a.file, state, audit)
    print("Restored:\n  " + "\n  ".join(out["restored"]))
    print("Everyone has been signed out, and all access sessions and JIT grants have ended.")
    if out["emergency_stop"]:
        print("THE EMERGENCY STOP IS ON, because it was on (or its state could not be read). Nothing is enforced.\n"
              "When it is safe, an administrator can turn enforcement back on with: python -m ngfw.cli resume")
    if out["previous_files"]:
        print("Previous files kept as:\n  " + "\n  ".join(out["previous_files"]))
    return cmd_audit_verify(argparse.Namespace(env=None, file=audit)) if os.path.exists(audit) else 0


def cmd_emergency_stop(a) -> int:
    """Kernel first, using only nft, so this works when the database, model or API is broken."""
    from .firewall.nft import NftablesBackend
    removed = saved = False
    try:
        load_env(a.env)
    except (SetupError, OSError) as e:
        print(f"[WARN] the configuration could not be read ({e}); continuing")

    def save() -> None:
        nonlocal saved
        state = os.getenv("NGFW_STATE_PATH", "")
        from .backup import stop_during_restore
        if os.getenv("NGFW_STATE") == "sqlite" and state and stop_during_restore(state):
            print("A restore was interrupted. The stop was recorded, and will be on when the restore has finished.")
        else:
            _store().hset("settings", "enforcement", {"suspended": True})
        saved = True

    def clear() -> None:
        nonlocal removed
        NftablesBackend(execute=True).teardown()
        removed = True

    # Clear, record the stop, then clear again: a running service may have restored its rules
    # between the first two steps. After the stop is recorded it will not.
    for step, what in ((clear, "removing the rules"), (save, "recording the stop"), (clear, "removing the rules")):
        try:
            step()
        except Exception as e:      # whatever goes wrong, still try the remaining steps
            print(f"[WARN] {what} failed: {e}")
    if removed:
        print("All CogniSecure rules were removed. Other firewall rules were not changed.")
    else:
        print("[FAIL] The rules could NOT be removed. As root, run:\n    nft delete table inet cognisecure")
    if saved:
        print("Enforcement stays off, even after a restart, until you run 'resume'.")
    else:
        print("[WARN] The stop could not be saved. STOP the CogniSecure service now, or it will restore its rules.")
    try:
        _audit("EMERGENCY_STOP", f"emergency stop: rules removed={removed}, saved={saved}", "critical")
    except Exception as e:
        print(f"[WARN] this could not be written to the audit log: {e}")
    return 0 if removed and saved else 1


def cmd_resume(a) -> int:
    load_env(a.env)
    if not a.yes and _ask("Rules will be applied again. Type RESUME to continue") != "RESUME":
        print("Cancelled. Enforcement is still stopped.")
        return 1
    _store().hset("settings", "enforcement", {"suspended": False})
    _audit("ENFORCEMENT_RESUME", "resumed enforcement")
    print("Enforcement is allowed again. A running service applies its rules within a few seconds.")
    return 0


def cmd_run(a) -> int:
    load_env(a.env)
    from .security.auth import validate_startup
    problems = validate_startup()
    if problems:
        raise SetupError("refusing to start:\n  - " + "\n  - ".join(problems))
    os.environ["NGFW_BIND"], os.environ["NGFW_PORT"] = a.host, str(a.port)
    from .dataplane.supervisor import main as supervise
    return supervise()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m ngfw.cli", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def command(name, fn, text, env=True):
        p = sub.add_parser(name, help=text, description=text)
        p.set_defaults(fn=fn)
        if env:
            p.add_argument("--env", help="configuration file made by setup")
        return p

    p = command("setup", cmd_setup, "guided configuration", env=False)
    p.add_argument("--env", default=".env", help="configuration file to create")
    p.add_argument("--mode", choices=list(MODES))
    p.add_argument("--data", default="data-cognisecure", help="folder for state, audit log and backups")
    p.add_argument("--mgmt", help="management addresses or networks that are never blocked")
    p.add_argument("--protect", help="networks that automation must never block")
    p.add_argument("--interface", help="network interface to monitor")
    p.add_argument("--dataplane", choices=["capture", "nfqueue"],
                   help="capture (passive, the default with --interface) or nfqueue (inline)")
    p.add_argument("--automation", choices=["shadow", "supervised", "assisted", "autonomous"])
    p.add_argument("--admin", help="administrator name")
    p.add_argument("--password-stdin", action="store_true", help="read the password from standard input")
    p.add_argument("--no-user", action="store_true", help="create the administrator later")
    p.add_argument("--docker", action="store_true", help="configure a container rather than this machine")
    p.add_argument("--yes", action="store_true", help="do not ask questions")
    p.add_argument("--confirm-enforcement", action="store_true",
                   help="with --yes: allow changes to the real firewall")
    command("validate", cmd_validate, "check the configuration")
    command("doctor", cmd_doctor, "deployment readiness report")
    p = command("run", cmd_run, "start the API and console")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=int(os.getenv("NGFW_PORT", "8000")))
    p = command("create-user", cmd_create_user, "add a console user")
    p.add_argument("username")
    p.add_argument("--role", default="admin", choices=["viewer", "analyst", "admin"])
    p.add_argument("--password-stdin", action="store_true")
    p = command("reset-mfa", cmd_reset_mfa, "remove someone's two-step sign-in, for example if they lost their phone")
    p.add_argument("username")
    p = command("reset-password", cmd_reset_password, "set a password, unlock and enable the account")
    p.add_argument("username")
    p.add_argument("--password-stdin", action="store_true")
    p = command("audit-verify", cmd_audit_verify, "check the audit log for tampering")
    p.add_argument("--partial", action="store_true", help="check the rest if older files were archived")
    p.add_argument("--file")
    p = command("backup", cmd_backup, "back up state and the audit log")
    p.add_argument("--out", help="destination folder")
    p = command("restore", cmd_restore, "restore a backup (stop the service first)")
    p.add_argument("file")
    p.add_argument("--verify-only", action="store_true", help="check the backup and change nothing")
    p.add_argument("--yes", action="store_true")
    command("emergency-stop", cmd_emergency_stop, "remove all CogniSecure firewall rules now")
    p = command("resume", cmd_resume, "allow enforcement again after an emergency stop")
    p.add_argument("--yes", action="store_true")

    a = ap.parse_args(argv)
    # Import nothing else before running a command. The emergency stop must work with only the
    # Python standard library, even if every installed package is broken.
    try:
        return a.fn(a)
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130
    except Exception as e:
        # Expected problems get one clear line. They are matched by name to avoid importing them.
        if isinstance(e, SetupError) or type(e).__name__ in ("BackupError", "AuthError"):
            print(f"Error: {e}", file=sys.stderr)
            return 2
        raise


if __name__ == "__main__":
    raise SystemExit(main())
