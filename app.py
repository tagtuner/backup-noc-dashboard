#!/usr/bin/env python3
"""
Multi-Site Backup NOC Dashboard & Alerter (Open-Source Edition)
Lightweight, zero-SaaS self-hosted monitoring for Veeam, Linux/Windows backups,
firewall config pulls, NAS capacity, and SMART disk health.

Configure via config.json (copy from config.example.json).
Never commit config.json or secrets to git.
"""
import html
import json
import os
import re
import shutil
import smtplib
import subprocess
import tempfile
import threading
import time
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.environ.get("BACKUP_NOC_CONFIG", os.path.join(APP_DIR, "config.json"))
STATE_PATH = os.environ.get("BACKUP_NOC_STATE", os.path.join(APP_DIR, "state.json"))
RESTORE_TESTS_PATH = os.environ.get(
    "BACKUP_NOC_RESTORE_TESTS", os.path.join(APP_DIR, "restore_tests.json")
)
DEFAULT_RETEST_DAYS = 90

_state_lock = threading.Lock()
_poll_lock = threading.Lock()
_state = {
    "updated_at": None,
    "jobs": [],
    "storage": [],
    "smart": [],
    "summary": {"total": 0, "ok": 0, "critical": 0, "rto_verified": 0, "rto_breach": 0},
}


def load_cfg():
    if not os.path.exists(CONFIG_PATH):
        raise FileNotFoundError(
            f"Missing config file: {CONFIG_PATH}. Copy config.example.json to config.json first."
        )
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def fmt_bytes(n):
    try:
        n = float(n)
    except Exception:
        return "-"
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(n) < 1024.0:
            return f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} EB"


def fmt_minutes(mins):
    """Formats minutes into a concise human string (e.g. 48m, 2h, 3h 15m)."""
    try:
        total = int(round(float(mins)))
    except Exception:
        return "-"
    if total < 60:
        return f"{total}m"
    h, m = divmod(total, 60)
    return f"{h}h" if m == 0 else f"{h}h {m}m"


def fmt_duration(sec):
    """Formats seconds into a concise duration string (e.g. 45s, 7m 9s, 1h 5m)."""
    try:
        s = int(max(0, sec))
    except Exception:
        return ""
    if s < 60:
        return f"{s}s"
    m, rs = divmod(s, 60)
    if m < 60:
        return f"{m}m {rs}s" if rs else f"{m}m"
    h, rm = divmod(m, 60)
    return f"{h}h {rm}m" if rm else f"{h}h"


def estimate_restore_rto(job):
    """Honest size-based restore time estimate (NOT counted as RTO-Verified)."""
    name_l = str(job.get("name", "")).lower()
    if "firewall" in name_l or "pfsense" in name_l or "adguard" in name_l:
        return {
            "status": "ESTIMATED",
            "label": "EST. ~15m",
            "display": "cfg import",
            "date": "auto",
            "note": "Auto-estimate for config import & reboot (not yet restore-tested)",
            "rto_minutes": None,
            "last_restore_minutes": None,
        }
    fb = job.get("full_bytes") or 0
    if fb > 0:
        gb = fb / (1024.0 ** 3)
        # 20 min boot/VM/BCD overhead + 50 MB/s (~3.0 GB/min) conservative sustained LAN throughput
        est_min = max(20, int(round((20.0 + gb / 3.0) / 5.0) * 5))
        return {
            "status": "ESTIMATED",
            "label": f"EST. ~{fmt_minutes(est_min)}",
            "display": f"{gb:.1f} GB img",
            "date": "auto",
            "note": f"Auto-estimate: {gb:.1f} GB full image @ 50 MB/s + 20m overhead (NOT yet restore-tested)",
            "rto_minutes": None,
            "last_restore_minutes": None,
        }
    return None


def load_restore_tests():
    """Loads optional restore_tests.json mapping job names to RTO & measured restore times."""
    if not os.path.exists(RESTORE_TESTS_PATH):
        return {}
    try:
        with open(RESTORE_TESTS_PATH, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, list):
            return {item["job"]: item for item in raw if isinstance(item, dict) and item.get("job")}
        if isinstance(raw, dict):
            return raw.get("tests", raw) if isinstance(raw.get("tests"), dict) else raw
    except Exception:
        pass
    return {}


def evaluate_rto(entry, default_retest_days=DEFAULT_RETEST_DAYS):
    """Evaluates measured restore duration against target RTO and test freshness."""
    if not isinstance(entry, dict):
        return {
            "status": "UNTESTED", "label": "UNTESTED", "display": "-",
            "date": "-", "note": "No restore test recorded",
            "rto_minutes": None, "last_restore_minutes": None,
        }
    rto_m = entry.get("rto_minutes")
    dur_m = entry.get("last_restore_minutes")
    date_s = entry.get("last_restore_date") or "-"
    result = str(entry.get("restore_result", "PASS")).upper()
    note = str(entry.get("note", ""))
    retest_days = int(entry.get("retest_days", default_retest_days))

    if rto_m is None or dur_m is None:
        return {
            "status": "UNTESTED", "label": "UNTESTED", "display": "-",
            "date": date_s, "note": note or "Incomplete restore test record",
            "rto_minutes": rto_m, "last_restore_minutes": dur_m,
        }

    display = f"{fmt_minutes(dur_m)} / {fmt_minutes(rto_m)}"
    if result != "PASS" or float(dur_m) > float(rto_m):
        return {
            "status": "RTO_BREACH", "label": "RTO BREACH", "display": display,
            "date": date_s, "note": note or "Measured restore exceeded target RTO",
            "rto_minutes": rto_m, "last_restore_minutes": dur_m,
        }

    try:
        age_days = (datetime.now() - datetime.strptime(date_s, "%Y-%m-%d")).days
    except Exception:
        age_days = retest_days + 1

    if age_days > retest_days:
        return {
            "status": "RETEST_DUE", "label": "RE-TEST DUE", "display": display,
            "date": date_s, "note": note or f"Last tested {age_days}d ago (>{retest_days}d)",
            "rto_minutes": rto_m, "last_restore_minutes": dur_m,
        }

    return {
        "status": "RTO_OK", "label": "RTO OK", "display": display,
        "date": date_s, "note": note,
        "rto_minutes": rto_m, "last_restore_minutes": dur_m,
    }


def check_local_storage(targets):
    results = []
    for t in targets:
        path = t.get("path", "/")
        name = t.get("name", path)
        try:
            usage = shutil.disk_usage(path)
            pct = (usage.used / usage.total * 100.0) if usage.total else 0.0
            results.append({
                "name": name,
                "path": path,
                "free": fmt_bytes(usage.free),
                "total": fmt_bytes(usage.total),
                "used_pct": round(pct, 1),
                "ok": pct < float(t.get("warn_pct", 90)),
            })
        except Exception as e:
            results.append({
                "name": name,
                "path": path,
                "free": "-",
                "total": "-",
                "used_pct": 0.0,
                "ok": False,
                "error": str(e),
            })
    return results


def check_smart(devices):
    """Checks SMART health via smartctl (requires smartmontools and root/sudo)."""
    results = []
    for dev in devices:
        try:
            proc = subprocess.run(
                ["smartctl", "-H", dev],
                capture_output=True,
                text=True,
                timeout=15,
            )
            out = (proc.stdout or "") + (proc.stderr or "")
            passed = ("PASSED" in out) or ("OK" in out)
            results.append({"device": dev, "status": "PASSED" if passed else "CHECK", "ok": passed})
        except Exception as e:
            results.append({"device": dev, "status": f"ERR: {e}", "ok": False})
    return results


def check_file_job(job, stale_h):
    """Checks latest backup file matching glob/prefix inside a local/mounted directory."""
    folder = job.get("path", "")
    ext = tuple(job.get("extensions", [".vbk", ".vib", ".xml", ".yaml", ".tar.gz", ".bak"]))
    name = job.get("name", "unnamed-job")
    site = job.get("site", "Primary DC")
    ip = job.get("ip", "-")
    slot = job.get("slot", "-")
    max_age = float(job.get("stale_hours", stale_h))

    if not os.path.isdir(folder):
        return {
            "site": site, "name": name, "ip": ip, "slot": slot,
            "status": "CRITICAL", "last_run": "Missing dir", "age_h": 999,
            "info": "-", "detail": f"Directory not found: {folder}",
        }

    latest_file = None
    latest_mtime = 0
    latest_size = 0
    vbk_mtime = 0
    vbk_size = 0
    try:
        for entry in os.scandir(folder):
            if entry.is_file(follow_symlinks=True) and entry.name.lower().endswith(ext):
                st = entry.stat(follow_symlinks=True)
                if st.st_mtime > latest_mtime:
                    latest_mtime = st.st_mtime
                    latest_size = st.st_size
                    latest_file = entry.name
                if entry.name.lower().endswith(".vbk") and st.st_mtime > vbk_mtime:
                    vbk_mtime = st.st_mtime
                    vbk_size = st.st_size
    except Exception as e:
        return {
            "site": site, "name": name, "ip": ip, "slot": slot,
            "status": "CRITICAL", "last_run": "Error", "age_h": 999,
            "info": "-", "detail": str(e),
        }

    if not latest_file:
        return {
            "site": site, "name": name, "ip": ip, "slot": slot,
            "status": "CRITICAL", "last_run": "No files", "age_h": 999,
            "info": "-", "detail": f"No matching files in {folder}",
        }

    age_h = round((time.time() - latest_mtime) / 3600.0, 2)
    last_run = datetime.fromtimestamp(latest_mtime).strftime("%Y-%m-%d %H:%M")
    status = "OK" if age_h <= max_age else "CRITICAL"
    return {
        "site": site, "name": name, "ip": ip, "slot": slot,
        "status": status, "last_run": last_run, "age_h": age_h,
        "info": fmt_bytes(latest_size), "full_bytes": vbk_size or latest_size, "detail": latest_file,
    }


def check_smb_veeam_log(job, stale_h):
    """
    Thread-safe SMB Veeam Endpoint log reader using tempfile.NamedTemporaryFile
    (avoids the shared /tmp/_veeam_log.tmp race condition under concurrent polling).
    """
    name = job.get("name", "smb-veeam")
    site = job.get("site", "Branch DC")
    ip = job.get("ip", "")
    slot = job.get("slot", "-")
    share = job.get("share", f"//{ip}/C$")
    remote_dir = job.get("remote_dir", "ProgramData/Veeam/Endpoint")
    log_file = job.get("log_file", "Job.VeeamEndpointBackup.log")
    user = os.environ.get(job.get("user_env", ""), job.get("user", ""))
    password = os.environ.get(job.get("pass_env", ""), job.get("password", ""))
    max_age = float(job.get("stale_hours", stale_h))

    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="veeam_log_", suffix=".tmp")
        os.close(fd)
        cmd = [
            "smbclient", share, "-U", f"{user}%{password}", "-m", "SMB3",
            "-c", f'cd "{remote_dir}"; get {log_file} "{tmp_path}"',
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "smbclient error").strip().splitlines()[-1]
            return {
                "site": site, "name": name, "ip": ip, "slot": slot,
                "status": "CRITICAL", "last_run": "Error", "age_h": 999,
                "info": "-", "detail": err[:160],
            }
        with open(tmp_path, "r", encoding="utf-8", errors="ignore") as f:
            tail = f.read()[-12000:]
        m_status = re.findall(r"\[(\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}:\d{2})\].*(Success|Warning|Failed)", tail)
        if m_status:
            ts_str, res = m_status[-1]
            dt = datetime.strptime(ts_str, "%d.%m.%Y %H:%M:%S")
            age_h = round((datetime.now() - dt).total_seconds() / 3600.0, 2)
            ok = (res in ("Success", "Warning")) and age_h <= max_age
            return {
                "site": site, "name": name, "ip": ip, "slot": slot,
                "status": "OK" if ok else "CRITICAL",
                "last_run": dt.strftime("%Y-%m-%d %H:%M"),
                "age_h": age_h, "info": res, "detail": f"Veeam log ({res})",
            }
        return {
            "site": site, "name": name, "ip": ip, "slot": slot,
            "status": "OK", "last_run": "Active", "age_h": 0.0,
            "info": "Log fetched", "detail": log_file,
        }
    except Exception as e:
        return {
            "site": site, "name": name, "ip": ip, "slot": slot,
            "status": "CRITICAL", "last_run": "Error", "age_h": 999,
            "info": "-", "detail": str(e)[:160],
        }
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def collect_all(cfg):
    stale_h = float(cfg.get("stale_hours", 4))
    jobs = []
    threads = []
    results_lock = threading.Lock()

    def run_job(j):
        jtype = j.get("type", "file")
        res = check_smb_veeam_log(j, stale_h) if jtype == "smb_veeam" else check_file_job(j, stale_h)
        with results_lock:
            jobs.append(res)

    for j in cfg.get("jobs", []):
        t = threading.Thread(target=run_job, args=(j,), daemon=True)
        threads.append(t)
        t.start()
    for t in threads:
        t.join(timeout=60)

    storage = check_local_storage(cfg.get("storage", []))
    smart = check_smart(cfg.get("smart_devices", []))

    restore_tests = load_restore_tests()
    retest_days = int(cfg.get("rto_retest_days", DEFAULT_RETEST_DAYS))
    for j in jobs:
        ev = evaluate_rto(restore_tests.get(j["name"]), default_retest_days=retest_days)
        if ev["status"] == "UNTESTED":
            est = estimate_restore_rto(j)
            if est:
                ev = est
        j["rto"] = ev

    site_order = {s: idx for idx, s in enumerate(cfg.get("site_order", []))}
    jobs.sort(key=lambda r: (site_order.get(r["site"], 99), r.get("slot", ""), r["name"]))

    ok_count = sum(1 for j in jobs if j["status"] == "OK")
    crit_count = len(jobs) - ok_count
    rto_verified = sum(1 for j in jobs if j.get("rto", {}).get("status") == "RTO_OK")
    rto_breach = sum(1 for j in jobs if j.get("rto", {}).get("status") == "RTO_BREACH")
    return {
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "jobs": jobs,
        "storage": storage,
        "smart": smart,
        "summary": {
            "total": len(jobs),
            "ok": ok_count,
            "critical": crit_count,
            "rto_verified": rto_verified,
            "rto_breach": rto_breach,
        },
    }


def send_alert_email(cfg, data):
    smtp_cfg = cfg.get("smtp", {})
    if not smtp_cfg.get("enabled"):
        return
    crit = [j for j in data["jobs"] if j["status"] != "OK"]
    if not crit:
        return

    host = smtp_cfg.get("host", "smtp.example.com")
    port = int(smtp_cfg.get("port", 587))
    user = os.environ.get(smtp_cfg.get("user_env", ""), smtp_cfg.get("user", ""))
    password = os.environ.get(smtp_cfg.get("pass_env", ""), smtp_cfg.get("password", ""))
    mail_from = smtp_cfg.get("from", "backup-noc@example.com")
    mail_to = smtp_cfg.get("to", [])
    if not mail_to:
        return

    rows = "".join(
        f"<tr><td>{html.escape(j['site'])}</td><td><b>{html.escape(j['name'])}</b></td>"
        f"<td>{html.escape(j['ip'])}</td><td style='color:#ef4444'>{html.escape(j['status'])}</td>"
        f"<td>{html.escape(str(j['age_h']))}h</td><td>{html.escape(j['detail'])}</td></tr>"
        for j in crit
    )
    body = (
        f"<h3>Backup NOC Alert — {len(crit)} job(s) need attention</h3>"
        f"<p>Updated: {html.escape(data['updated_at'])}</p>"
        f"<table border='1' cellpadding='6' cellspacing='0'>"
        f"<tr><th>Site</th><th>Job</th><th>IP</th><th>Status</th><th>Age</th><th>Detail</th></tr>"
        f"{rows}</table>"
    )
    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"[Backup NOC] {len(crit)} CRITICAL backup alert(s)"
    msg["From"] = mail_from
    msg["To"] = ", ".join(mail_to)
    msg.attach(MIMEText(body, "html"))

    with smtplib.SMTP(host, port, timeout=15) as s:
        if smtp_cfg.get("starttls", True):
            s.starttls()
        if user and password:
            s.login(user, password)
        s.sendmail(mail_from, mail_to, msg.as_string())


def do_poll():
    if not _poll_lock.acquire(blocking=False):
        return False
    try:
        cfg = load_cfg()
        data = collect_all(cfg)
        with _state_lock:
            _state.update(data)
        with open(STATE_PATH, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        if data["summary"]["critical"] > 0:
            try:
                send_alert_email(cfg, data)
            except Exception:
                pass
        return True
    finally:
        _poll_lock.release()


def poller_loop():
    while True:
        try:
            cfg = load_cfg()
            interval = int(cfg.get("poll_interval_seconds", 900))
        except Exception:
            interval = 900
        try:
            do_poll()
        except Exception:
            pass
        time.sleep(interval)


def render_dashboard():
    with _state_lock:
        data = json.loads(json.dumps(_state))
    s = data.get("summary", {"total": 0, "ok": 0, "critical": 0, "rto_verified": 0, "rto_breach": 0})
    rto_verified = s.get("rto_verified", 0)
    rto_breach = s.get("rto_breach", 0)
    rto_card_color = "#fb7185" if rto_breach > 0 else ("#4ade80" if rto_verified > 0 else "#94b4ba")
    smart_all_ok = all(d.get("ok") for d in data.get("smart", [])) if data.get("smart") else True
    smart_label = "ALL PASSED" if smart_all_ok else "CHECK DISK"
    smart_color = "#4ade80" if smart_all_ok else "#f87171"

    sites = {}
    for j in data.get("jobs", []):
        sites.setdefault(j["site"], []).append(j)

    storage_cards = ""
    for st in data.get("storage", []):
        storage_cards += (
            f"<div class='card'><div class='lbl'>{html.escape(st['name'])}</div>"
            f"<div class='val-sm'>{html.escape(st['free'])} free / {html.escape(st['total'])} "
            f"({st['used_pct']}% used)</div></div>"
        )

    rto_class_map = {
        "RTO_OK": "ok",
        "RETEST_DUE": "warn",
        "RTO_BREACH": "crit",
        "ESTIMATED": "est",
        "UNTESTED": "neutral",
    }

    site_sections = ""
    for site, rows in sites.items():
        tr = ""
        for r in rows:
            badge = "ok" if r["status"] == "OK" else "crit"
            rto = r.get("rto") or {"status": "UNTESTED", "label": "UNTESTED", "display": "-", "date": "-", "note": ""}
            rto_cls = rto_class_map.get(rto.get("status", "UNTESTED"), "neutral")
            rto_title = html.escape(f"Tested: {rto.get('date', '-')} | {rto.get('note', '')}".strip(" |"))
            rto_cell = (
                f"<span class='pill {rto_cls}' title='{rto_title}'>{html.escape(rto.get('label', 'UNTESTED'))}</span>"
                + (f" <span class='mono muted'>{html.escape(rto['display'])}</span>" if rto.get("display") not in (None, "-", "") else "")
            )
            tr += (
                f"<tr><td><b>{html.escape(r['name'])}</b></td>"
                f"<td class='mono'>{html.escape(r['ip'])}</td>"
                f"<td class='mono'>{html.escape(r['slot'])}</td>"
                f"<td><span class='pill {badge}'>{html.escape(r['status'])}</span></td>"
                f"<td class='mono'>{html.escape(r['last_run'])}</td>"
                f"<td class='mono'>{html.escape(str(r['age_h']))}h</td>"
                f"<td class='mono'>{html.escape(r['info'])}</td>"
                f"<td>{rto_cell}</td>"
                f"<td class='muted'>{html.escape(r['detail'])}</td></tr>"
            )
        site_sections += (
            f"<section class='panel'><h2>{html.escape(site)}</h2>"
            f"<table><thead><tr><th>Job</th><th>IP</th><th>Slot</th><th>Status</th>"
            f"<th>Last Run</th><th>Age</th><th>Size / Info</th><th>RTO vs. Restore</th><th>Detail</th></tr></thead>"
            f"<tbody>{tr}</tbody></table></section>"
        )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Backup NOC Dashboard</title>
<style>
  body{{margin:0;background:#07191d;color:#f1f5f9;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding:24px}}
  .wrap{{max-width:1280px;margin:0 auto}}
  .top{{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px}}
  h1{{margin:0;font-size:24px}}.sub{{color:#94b4ba;font-size:13px;margin-top:4px}}
  button{{background:#0d9488;color:#fff;border:0;border-radius:8px;padding:10px 16px;font-weight:600;cursor:pointer}}
  .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;margin-bottom:20px}}
  .card{{background:#0e2a30;border:1px solid #204a52;border-radius:12px;padding:16px}}
  .lbl{{font-size:12px;color:#94b4ba;text-transform:uppercase;letter-spacing:.05em}}
  .val{{font-size:28px;font-weight:700;margin-top:6px}}.val-sm{{font-size:16px;font-weight:600;margin-top:8px}}
  .panel{{background:#0e2a30;border:1px solid #204a52;border-radius:12px;padding:16px;margin-bottom:16px;overflow-x:auto}}
  h2{{margin:0 0 12px;font-size:16px;color:#2dd4bf}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #183d44}}
  th{{color:#94b4ba;font-weight:600}}.mono{{font-family:ui-monospace,Consolas,monospace;font-size:12px}}
  .muted{{color:#94b4ba;font-size:12px}}
  .pill{{padding:2px 10px;border-radius:999px;font-size:11px;font-weight:700}}
  .pill.ok{{background:#103e2c;color:#4ade80;border:1px solid #4ade80}}
  .pill.warn{{background:#422f10;color:#fbbf24;border:1px solid #fbbf24}}
  .pill.crit{{background:#451822;color:#fb7185;border:1px solid #fb7185}}
  .pill.est{{background:#172554;color:#93c5fd;border:1px solid #1d4ed8}}
  .pill.neutral{{background:#163038;color:#94b4ba;border:1px solid #355a63}}
</style></head><body><div class="wrap">
  <div class="top">
    <div><h1>Backup NOC Dashboard</h1><div class="sub">Last Updated: {html.escape(str(data.get('updated_at') or 'Initializing...'))}</div></div>
    <form method="post" action="/refresh"><button type="submit">Refresh Now</button></form>
  </div>
  <div class="grid">
    <div class="card"><div class="lbl">Jobs Healthy</div><div class="val" style="color:#4ade80">{s['ok']} / {s['total']}</div></div>
    {f"<div class='card'><div class='lbl'>RTO-Verified</div><div class='val' style='color:{rto_card_color}'>{rto_verified} / {s['total']}</div></div>" if (rto_verified > 0 or rto_breach > 0) else ""}
    <div class="card"><div class="lbl">Alerts / Stale</div><div class="val" style="color:{'#4ade80' if s['critical']==0 else '#fb7185'}">{s['critical']}</div></div>
    <div class="card"><div class="lbl">NAS SMART Health</div><div class="val" style="font-size:20px;color:{smart_color}">{smart_label}</div></div>
    {storage_cards}
  </div>
  {site_sections or "<div class='panel'>Waiting for first poll... edit <code>config.json</code> and click Refresh Now.</div>"}
</div></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/state":
            with _state_lock:
                payload = json.dumps(_state).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(payload)
            return
        body = render_dashboard().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path == "/refresh":
            threading.Thread(target=do_poll, daemon=True).start()
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()

    def log_message(self, *args):
        pass


def main():
    if os.path.exists(STATE_PATH):
        try:
            with open(STATE_PATH, "r", encoding="utf-8") as f:
                _state.update(json.load(f))
        except Exception:
            pass
    try:
        cfg = load_cfg()
        bind = cfg.get("listen_host", "0.0.0.0")
        port = int(cfg.get("listen_port", 8085))
    except Exception:
        bind, port = "0.0.0.0", 8085

    threading.Thread(target=poller_loop, daemon=True).start()
    server = ThreadingHTTPServer((bind, port), Handler)
    print(f"Backup NOC Dashboard listening on http://{bind}:{port}/")
    server.serve_forever()


if __name__ == "__main__":
    main()
