#!/usr/bin/env python3
"""Run outside Docker. Only a locally staged Git revision can be selected by the panel."""
import fcntl
import getpass
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time
from urllib.parse import urlsplit
from uuid import UUID

STATE = Path("/var/lib/tiscord-agent")
ROOT = Path("/opt/tiscord")
DEPLOY = ROOT / "deploy"
GUARD = Path("/etc/tiscord/maintenance-check")
HEX = re.compile("[a-f0-9]{40}")

ALLOWED_SERVICES = ("tiscord", "livekit", "caddy", "hbbr", "regional")
ALLOWED_ENV_KEYS = frozenset({
    # Identity & Network
    "TISCORD_NODE_NAME",
    "TISCORD_NODE_REGION",
    "TISCORD_NODE_COUNTRY",
    "TISCORD_PUBLIC_URL",
    "TISCORD_CORS_ORIGINS",
    "TISCORD_TRUSTED_PROXIES",
    "TISCORD_DOMAIN",
    "LIVEKIT_DOMAIN",
    "TISCORD_SEED_DEFAULT_GUILD",
    # Voice & LiveKit
    "LIVEKIT_URL",
    "LIVEKIT_HTTP_URL",
    "LIVEKIT_API_KEY",
    "LIVEKIT_API_SECRET",
    "TISCORD_HBBR_PORT",
    "TISCORD_HBBR_WS",
    # Auth, Push & Observability
    "TISCORD_VAPID_SUBJECT",
    "TISCORD_METRICS_TOKEN",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "TISCORD_OIDC_PROVIDERS",
})


def store(path, data):
    tmp = path.with_suffix(".tmp")
    with tmp.open("w") as out:
        json.dump(data, out)
        out.flush()
        os.fsync(out.fileno())
    tmp.replace(path)


def run(*args, **kw):
    return subprocess.run(args, cwd=DEPLOY, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          check=True, **kw).stdout.decode().strip()


def git(*args):
    return run("git", "-C", ROOT, *args, timeout=60)


def settings():
    return dict(line.split("=", 1) for line in (DEPLOY / ".env").read_text().splitlines()
                if "=" in line and not line.startswith("#"))


def role():
    return settings().get("TISCORD_ROLE", "standalone")


def approved():
    file = STATE / "release"
    value = file.read_text().strip() if file.exists() else ""
    if not HEX.fullmatch(value):
        return ""
    try:
        return value if git("rev-parse", value + "^{commit}") == value else ""
    except subprocess.CalledProcessError:
        return ""


def allowed(source, target, part):
    if source != target:
        return (source, target, part) == ("standalone", "primary", "all")
    return part in {"standalone": ("web", "server", "both", "all"), "primary": ("web",),
                    "edge": ("all",), "hybrid": ("all",)}.get(source, ())


def check(phase, job):
    # A site-specific check must verify room occupancy, compatibility, writer
    # fencing, hybrid queues, and after the install, identity and media health.
    run(GUARD, phase, job["source_role"], job["target_role"], job["component"],
        job["target_rev"], timeout=600)


def backup(folder, source, component):
    shutil.copytree(DEPLOY, folder / "deploy", symlinks=True)
    if component == "web" or source == "edge":
        return
    service, path = ("regional", "/var/lib/tiscord/hybrid") if source == "hybrid" else ("tiscord", "/data")
    compose = ("docker", "compose")
    try:
        run(*compose, "stop", service, timeout=120)
        run(*compose, "cp", service + ":" + path + "/.", folder / "data", timeout=1800)
        if service == "tiscord":
            import sqlite3
            db = sqlite3.connect((folder / "data/tiscord.db").as_uri() + "?mode=ro", uri=True)
            try:
                if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                    raise ValueError("invalid backup")
            finally:
                db.close()
    except Exception:
        run(*compose, "start", service, timeout=120)
        raise


def execute(job):
    stage = "preflight"
    stopped_service = None
    try:
        source, target, part = job["source_role"], job["target_role"], job["component"]
        commit = approved()
        cfg_env = settings()
        if (not allowed(source, target, part) or not commit or commit != job["target_rev"]
                or source != role() or git("rev-parse", "HEAD") != job["source_rev"]
                or git("status", "--porcelain", "--untracked-files=no")):
            return stage
        git("merge-base", "--is-ancestor", "HEAD", commit)
        branch = git("symbolic-ref", "--short", "HEAD")
        script = git("show", commit + ":install.sh")
        if "TISCORD_APPROVED_COMMIT" not in script or not cfg_env.get("LIVEKIT_API_KEY"):
            return stage
        folder = STATE / str(UUID(job["id"]))
        folder.mkdir(mode=0o700)  # Persistent replay guard.
        if min(shutil.disk_usage(d).free for d in (STATE, ROOT)) < 4 * 1024**3:
            return "disk"
        check("before", job)
        installer = folder / "install.sh"
        installer.write_text(script + "\n")
        stage = "backup"
        backup(folder, source, part)
        if part != "web" and source != "edge":
            stopped_service = "regional" if source == "hybrid" else "tiscord"
        stage = "install"
        pinned_img = cfg_env.get("TISCORD_IMAGE", "")
        build_local = "0" if (pinned_img and not pinned_img.endswith(":" + branch)) else "1"
        env = dict(PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", HOME="/root",
                   TISCORD_APPROVED_COMMIT=commit, TISCORD_BRANCH=branch, TISCORD_BUILD_LOCAL=build_local,
                   TISCORD_ROLE=target, TISCORD_UPDATE=part, TISCORD_DIR=str(ROOT), TISCORD_YES="1")
        # No shell interpolation, API connection or dependency on the web process.
        # Keep installer output private; it may contain deployment credentials.
        with (folder / "install.log").open("wb") as out:
            subprocess.run(["/bin/bash", installer], cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                           stdout=out, stderr=out, check=True, timeout=3600)
        stopped_service = None
        stage = "health"
        if role() != target or git("rev-parse", "HEAD") != commit:
            return stage
        check("after", job)
        return "verified"
    except Exception:
        if stopped_service:
            try:
                run("docker", "compose", "start", stopped_service, timeout=120)
            except Exception:
                pass
        return stage


def format_env_value(value):
    s = str(value)
    if any(ch in s for ch in ("\r", "\n", "\x00")):
        raise ValueError("multiline/control characters rejected")
    if not s:
        return ""
    if any(ch in s for ch in (" ", "\t", "#", ";", "=", '"', "'", "$", "\\")):
        escaped = s.replace("\\", "\\\\").replace('"', '\\"').replace("$", "$$")
        return '"' + escaped + '"'
    return s


def sync_env_file(values, recreate_tiscord=False):
    if not isinstance(values, dict) or not values:
        raise ValueError("empty env update")
    cleaned = {}
    for key, val in values.items():
        if key not in ALLOWED_ENV_KEYS:
            raise ValueError("disallowed env key: " + str(key))
        cleaned[key] = format_env_value(val)

    env_path = DEPLOY / ".env"
    existing_lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
    if env_path.exists():
        bak_path = DEPLOY / f".env.bak.{int(time.time())}"
        fd = os.open(bak_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as bak:
            bak.write("\n".join(existing_lines) + ("\n" if existing_lines else ""))
            bak.flush()
            os.fsync(bak.fileno())

    remaining = dict(cleaned)
    out_lines = []
    for line in existing_lines:
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            out_lines.append(line)
            continue
        k = line.split("=", 1)[0].strip()
        if k in remaining:
            out_lines.append(f"{k}={remaining.pop(k)}")
        else:
            out_lines.append(line)
    if remaining:
        if out_lines and out_lines[-1].strip():
            out_lines.append("")
        out_lines.append("# Synced by Tiscord Superadmin Panel")
        for k, v in remaining.items():
            out_lines.append(f"{k}={v}")

    tmp = DEPLOY / ".env.agent.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write("\n".join(out_lines) + "\n")
        out.flush()
        os.fsync(out.fileno())
    tmp.replace(env_path)

    if recreate_tiscord:
        run("docker", "compose", "up", "-d", "tiscord", timeout=180)
        return f"Synced {len(cleaned)} key(s) and recreated tiscord"
    return f"Synced {len(cleaned)} key(s) to deploy/.env"


def execute_action(action):
    try:
        kind = action.get("kind", "")
        payload = action.get("payload") or {}
        if kind == "sync_env":
            note = sync_env_file(payload.get("env") or {}, bool(payload.get("recreate_tiscord")))
            return "done", note
        if kind == "restart_service":
            svc = str(payload.get("service", "")).strip()
            if svc not in ALLOWED_SERVICES:
                return "failed", "disallowed service"
            if bool(payload.get("recreate")):
                run("docker", "compose", "up", "-d", "--force-recreate", svc, timeout=180)
                return "done", f"Recreated service '{svc}'"
            run("docker", "compose", "restart", svc, timeout=120)
            return "done", f"Restarted service '{svc}'"
        if kind == "compose_status":
            raw = run("docker", "compose", "ps", "--format", "json", timeout=15)
            count = 0
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                parsed = json.loads(line)
                count += len(parsed) if isinstance(parsed, list) else 1
            return "done", f"Refreshed status ({count} compose service(s))"
        return "failed", "unknown action kind"
    except ValueError as exc:
        return "failed", str(exc)[:200]
    except Exception as exc:
        return "failed", f"{type(exc).__name__}"


def poll_full(cfg, body, secret):
    origin = urlsplit(cfg["origin"])
    if (origin.scheme != "https" or not origin.hostname or origin.username or origin.password
            or origin.path not in ("", "/") or origin.query or origin.fragment):
        raise ValueError("expected HTTPS origin")
    conn = http.client.HTTPSConnection(origin.hostname, origin.port or 443, timeout=20)
    try:
        conn.request("POST", "/api/agent/" + str(UUID(cfg["id"])), json.dumps(body),
                     {"Content-Type": "application/json", "Authorization": "Bearer " + secret})
        response = conn.getresponse()
        if response.status != 200:
            raise ConnectionError(response.status)
        data = json.loads(response.read(131072))
        return data.get("job"), data.get("action")
    finally:
        conn.close()


def poll(cfg, body, secret):
    job, _ = poll_full(cfg, body, secret)
    return job


def collect_telemetry(current_role):
    """Best-effort sanitized host telemetry; never returns secrets or raw logs."""
    info = {}
    try:
        usage = shutil.disk_usage(ROOT)
        info["disk_free_bytes"] = int(usage.free)
        info["disk_total_bytes"] = int(usage.total)
    except Exception:
        pass
    try:
        info["load_1m"] = round(float(os.getloadavg()[0]), 2)
    except Exception:
        pass
    try:
        mem = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith(("MemTotal:", "MemAvailable:")):
                k, v = line.split(":", 1)
                mem[k] = int(v.strip().split()[0]) * 1024
        if "MemTotal" in mem:
            info["mem_total_bytes"] = mem["MemTotal"]
            info["mem_avail_bytes"] = mem.get("MemAvailable", 0)
    except Exception:
        pass
    try:
        traffic_total = 0
        metrics_port = ""
        try:
            metrics_port = settings().get("LIVEKIT_METRICS_PORT", "").strip()
        except Exception:
            pass
        if metrics_port.isdigit() and 1024 <= int(metrics_port) <= 65535:
            conn = http.client.HTTPConnection("127.0.0.1", int(metrics_port), timeout=3)
            try:
                conn.request("GET", "/metrics")
                resp = conn.getresponse()
                if resp.status == 200:
                    for line in resp.read(262144).decode("utf-8", "ignore").splitlines():
                        if line.startswith("livekit_packet_bytes{"):
                            parts = line.rsplit(None, 1)
                            if len(parts) == 2:
                                traffic_total += int(float(parts[1]))
            except Exception:
                traffic_total = 0
            finally:
                conn.close()
        if traffic_total <= 0:
            virtual_prefixes = ("lo", "docker", "br-", "veth", "virbr", "tun", "wg", "tailscale", "cni", "flannel")
            for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
                if ":" not in line:
                    continue
                iface, stats = line.split(":", 1)
                name = iface.strip()
                if name == "lo" or name.startswith(virtual_prefixes):
                    continue
                cols = stats.split()
                if len(cols) >= 10:
                    traffic_total += int(cols[0]) + int(cols[8])
        if traffic_total > 0:
            info["traffic_bytes"] = traffic_total
    except Exception:
        pass
    try:
        raw = run("docker", "compose", "ps", "--format", "json", timeout=10)
        services = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            parsed = json.loads(line)
            items = parsed if isinstance(parsed, list) else [parsed]
            for item in items:
                name = str(item.get("Service") or item.get("Name") or "")[:32]
                state = str(item.get("State") or item.get("Status") or "")[:32]
                if name:
                    services.append({"name": name, "state": state})
        if services:
            info["services"] = services[:16]
    except Exception:
        pass
    if current_role == "hybrid":
        try:
            st = json.loads(run("docker", "compose", "exec", "-T", "regional",
                                "python3", "-B", "hybrid.py", "status", timeout=10))
            info["hybrid"] = {
                "mode": str(st.get("mode", ""))[:32],
                "control": str(st.get("control", ""))[:32],
                "queued": int(st.get("queued", 0)),
                "failed": int(st.get("failed", 0)),
                "bytes": int(st.get("bytes", 0)),
                "failures": int(st.get("failures", 0)),
            }
        except Exception:
            pass
    elif current_role == "replica":
        try:
            st = None
            try:
                cid = run("docker", "compose", "ps", "-aq", "tiscord", timeout=10)
                if cid:
                    st = json.loads(run("python3", str(ROOT / "scripts/replica.py"), "agent", cid, "status", timeout=10))
            except Exception:
                st = None
            if st is None:
                for candidate in (Path("/var/lib/tiscord/replica-status.json"), STATE / "replica.json"):
                    if candidate.exists():
                        st = json.loads(candidate.read_text())
                        break
            if st is not None:
                db_age = st.get("database_age_seconds")
                if db_age is None:
                    db_age = st.get("db_age_secs")
                files_at = st.get("media_at")
                if files_at is None:
                    files_at = st.get("files_checked_at")
                info["replica"] = {
                    "mode": str(st.get("mode", "standby"))[:32],
                    "epoch": int(st.get("epoch", 0)),
                    "db_age_secs": int(db_age) if db_age is not None else None,
                    "files_checked_at": int(files_at) if files_at is not None else None,
                }
        except Exception:
            pass
    return info


def _unpack_poll(cfg, body, secret):
    # Support existing unit tests that mock `poll()` directly instead of `poll_full()`.
    if poll is not _ORIG_POLL:
        res = poll(cfg, body, secret)
        return res, None
    return poll_full(cfg, body, secret)


_ORIG_POLL = poll


def tick():
    path = STATE / "agent.json"
    cfg = json.loads(path.read_text())
    current_role = role()
    body = dict(role=current_role, revision=git("rev-parse", "HEAD"), approved=approved(),
                report=cfg.get("report"), action_report=cfg.get("action_report"),
                telemetry=collect_telemetry(current_role))
    if "code" in cfg:
        body["key"] = cfg["key"]
        try:
            job, action = _unpack_poll(cfg, body, cfg["code"])
        except ConnectionError as exc:
            if exc.args != (401,):
                raise
            # Enrollment may have committed just before losing its response.
            job, action = _unpack_poll(cfg, body, cfg["key"])
        del cfg["code"]
    else:
        job, action = _unpack_poll(cfg, body, cfg["key"])
    cfg.pop("report", None)
    cfg.pop("action_report", None)
    if job:
        cfg["report"] = {"id": job["id"], "status": "interrupted"}
        store(path, cfg)
        cfg["report"]["status"] = execute(job)
    elif action:
        cfg["action_report"] = {"id": action["id"], "status": "failed", "note": "interrupted"}
        store(path, cfg)
        st, note = execute_action(action)
        cfg["action_report"] = {"id": action["id"], "status": st, "note": note}
    store(path, cfg)
    return bool(job or action)


def main():
    os.umask(0o077)
    STATE.mkdir(mode=0o700, exist_ok=True)
    if STATE.stat().st_mode & 0o077 != 0:
        raise SystemExit("Protect agent state directory with mode 0700")
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if len(sys.argv) == 4 and sys.argv[1] == "enroll":
            path = STATE / "agent.json"
            if path.exists():
                raise SystemExit("Agent already configured")
            store(path, dict(origin=sys.argv[2], id=str(UUID(sys.argv[3])),
                             code=getpass.getpass("Enrollment code: ").strip(), key=secrets.token_hex(32)))
            try:
                tick()
            except Exception:
                path.unlink(missing_ok=True)
                raise
            return
        if len(sys.argv) != 1:
            raise SystemExit("Usage: node_agent.py [enroll HTTPS_ORIGIN HOST_UUID]")
        while True:
            try:
                if tick():
                    continue
            except Exception as exc:
                print("Agent retry:", type(exc).__name__, flush=True)
            time.sleep(15)


if __name__ == "__main__":
    main()
