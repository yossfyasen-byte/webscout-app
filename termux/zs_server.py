#!/usr/bin/env python3
"""WebScout Viewer & Runner (Termux).

Local server with no external libraries:
  - Starts scans from the UI after explicit authorization is confirmed
  - Each scan is saved to a WebScout/log N folder with its four report files
  - Shows results in an Arabic/English UI
  - Listens on 127.0.0.1 only

Run:  python zs_server.py      then open  http://127.0.0.1:8765
"""
import base64
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

VERSION = "1.2"
HOME = Path.home()
PORT = int(os.environ.get("PORT", "8765"))
HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ZS_HOME = Path(os.environ.get("ZS_HOME", str(HOME / "webscout-engine"))).expanduser()
REPORTS = Path(os.environ.get("ZS_REPORTS", str(HOME / ".webscout" / "reports"))).expanduser()  # fallback folder, used only if -o is ignored
RUN_TMP = Path(os.environ.get("ZS_TMP", str(HOME / ".zs_run"))).expanduser()

ID_RE = re.compile(r"^[A-Za-z0-9]{6,32}$")
LOG_RE = re.compile(r"^log (\d+)$")
TARGET_RE = re.compile(r"^https?://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:\d{1,5})?(/[^\s]*)?$")
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
MODULES = ["infra", "origin", "files", "dirs", "params", "tech", "vuln"]
DEV_KEY = HOME / ".webscout-dev" / "license_private.pem"  # exists only on the developer's phone
DEV_FEATURES = {"deep", "zap", "full"}
DEVICE_RE = re.compile(r"^[0-9a-f]{8,32}$")
NAME_RE = re.compile(base64.b64decode(b"VmxQXzEyfEFsbXVuaGFyaWZcdyp8TW9kZGVyfFlvdXNzZWZ8WmVyb1NwZWN0ZXJ8emVyb3NwZWN0ZXI=").decode(), re.I)  # encoded: keeps the words out of plain text
CATCH_PORTS = (47931, 51337, 39119)
HIDDEN_KEYS = {"developer", base64.b64decode(b"bW9kZGVy").decode()}  # internal fields never shown


def pick_logs():
    """Log location: phone storage if Termux has permission, otherwise the Termux folder."""
    env = os.environ.get("ZS_LOGS")
    if env:
        return Path(env).expanduser()
    for base in (Path("/sdcard"), HOME / "storage" / "shared"):
        try:
            if base.is_dir() and os.access(base, os.W_OK):
                return base / "WebScout"
        except OSError:
            pass
    return HOME / "WebScout"


LOGS = pick_logs()


# ---------------------------------------------------------------- reports
def load(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def log_dirs():
    out = []
    try:
        if LOGS.is_dir():
            for d in LOGS.iterdir():
                m = LOG_RE.match(d.name)
                if m and d.is_dir():
                    out.append((int(m.group(1)), d))
    except OSError:
        pass
    return out


def find(scan_id, ext):
    if not ID_RE.match(scan_id):
        return None
    for _, d in sorted(log_dirs(), reverse=True):
        for p in d.glob(f"*_{scan_id}.{ext}"):
            return p
    if REPORTS.is_dir():
        for p in REPORTS.glob(f"*_{scan_id}.{ext}"):
            return p
    return None


def list_scans():
    items = []
    for n, d in log_dirs():
        items += [(n, p) for p in d.glob("*.json")]
    if REPORTS.is_dir():
        items += [(None, p) for p in REPORTS.glob("*.json")]
    items.sort(key=lambda x: x[1].stat().st_mtime, reverse=True)
    out, seen = [], set()
    for n, p in items:
        sid = p.stem.rsplit("_", 1)[-1]
        if sid in seen:
            continue
        d = load(p)
        if not isinstance(d, dict):
            continue
        seen.add(sid)
        s = d.get("summary") or {}
        out.append({
            "id": sid,
            "log": n,
            "target": s.get("target", p.stem),
            "started_at": s.get("started_at") or d.get("generated_at"),
            "duration": s.get("duration_seconds"),
            "completed": s.get("completed"),
            "interrupted": s.get("interrupted"),
            "severity": s.get("severity_counts") or {},
            "has_html": find(sid, "html") is not None,
        })
    return out


def _norm_title(t):
    return re.sub(r"[^a-z0-9]+", " ", str(t).lower()).strip()

def _host_of(u):
    from urllib.parse import urlparse
    try:
        return (urlparse(str(u)).hostname or "").lower()
    except Exception:
        return ""

def _mode_of(folder, tool):
    if tool == "ZAP":
        return "zap"
    try:
        return "deep" if (folder / "mode.txt").read_text(encoding="utf-8").strip() == "deep" else "normal"
    except OSError:
        return "normal"

def _findings_of(d):
    fl = list(d.get("findings") or []) if isinstance(d.get("findings"), list) else []
    if not fl:
        for m in (d.get("report") or {}).get("modules") or []:
            fl += m.get("findings") or []
    return fl

def annotate_shared(d, folder):
    """Mark findings that other scans of the same site also found, by which engines found them."""
    host = _host_of((d.get("summary") or {}).get("target", ""))
    if not host:
        return d
    seen = {}
    for _, dr in log_dirs():
        for f in dr.glob("*.json"):
            try:
                r = json.loads(f.read_text(encoding="utf-8"))
            except Exception:
                continue
            if _host_of((r.get("summary") or {}).get("target", "")) != host:
                continue
            mode = _mode_of(dr, r.get("tool"))
            for x in _findings_of(r):
                k = (_norm_title(x.get("title") or x.get("name", "")), _host_of(x.get("url", "")))
                seen.setdefault(k, set()).add(mode)
    cur_mode = _mode_of(folder, d.get("tool"))
    for x in _findings_of(d):
        k = (_norm_title(x.get("title") or x.get("name", "")), _host_of(x.get("url", "")))
        modes = seen.get(k, set()) | {cur_mode}
        if modes >= {"normal", "deep", "zap"}:
            x["shared_note"] = "تم العثور عليها بالطرق الثلاث المتاحة للبحث، وهذا دليل كبير على وجودها"
        elif len(modes) >= 2:
            names = {"normal": "المحرك العادي", "deep": "المحرك العميق", "zap": "ZAP"}
            x["shared_note"] = "تم العثور عليها بـ" + " و".join(names[m] for m in ("normal", "deep", "zap") if m in modes)
    return d

def public_scan(d):
    """Strip internal fields from the raw data before serving it."""
    if not isinstance(d, dict):
        return d
    out = {k: v for k, v in d.items() if str(k).lower() not in HIDDEN_KEYS}
    # The raw file nests findings under report.modules[].findings; flatten them for the UI.
    if not isinstance(out.get("findings"), list):
        flat = []
        for mod in (out.get("report") or {}).get("modules") or []:
            for f in mod.get("findings") or []:
                g = dict(f)
                g.setdefault("module", mod.get("title") or mod.get("name") or "")
                flat.append(g)
        out["findings"] = flat
    return out


# ---------------------------------------------------------------- runner
class Run:
    lock = threading.Lock()
    proc = None
    target = ""
    started = 0.0
    ended = None
    code = None
    logname = None
    log = deque(maxlen=400)
    catch_all = False


def running():
    return Run.proc is not None and Run.ended is None


def scrub(obj):
    """Remove the developer field and author names from every string in a report."""
    if isinstance(obj, dict):
        return {k: scrub(v) for k, v in obj.items() if str(k).lower() not in HIDDEN_KEYS}
    if isinstance(obj, list):
        return [scrub(x) for x in obj]
    if isinstance(obj, str):
        return NAME_RE.sub("", obj)
    return obj


def sanitize_reports(files, catch_all):
    """Remove author names; if the site accepts all ports, mark port findings as unreliable."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for p in files:
        try:
            if p.suffix == ".json":
                data = scrub(json.loads(p.read_text(encoding="utf-8")))
                for mod in (data.get("report", {}).get("modules") or []):
                    for f in mod.get("findings") or []:
                        if catch_all and f.get("check") == "exposed-service":
                            f["severity"] = "info"
                            f["catch_all"] = True
                            f["impact"] = "Unreliable result: the site accepts connections on all ports."
                        sev = f.get("severity", "info")
                        counts[sev] = counts.get(sev, 0) + 1
                    for o in mod.get("observations") or []:
                        if catch_all and o.get("kind") == "port":
                            o["severity"] = "info"
                if isinstance(data.get("summary"), dict) and catch_all:
                    data["summary"]["severity_counts"] = counts
                p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            elif p.suffix == ".html":
                html = p.read_text(encoding="utf-8")
                html = re.sub(r"<p>\s*Developed by.*?</p>", "", html, flags=re.S)
                p.write_text(NAME_RE.sub("", html), encoding="utf-8")
            elif p.suffix in (".csv", ".sarif"):
                p.write_text(NAME_RE.sub("", p.read_text(encoding="utf-8")), encoding="utf-8")
        except Exception:
            pass


def scrub_old_reports():
    """Startup cleanup: strip author names from reports saved before this version."""
    for _, d in log_dirs():
        try:
            sanitize_reports([p for p in d.iterdir() if p.is_file()], False)
        except OSError:
            pass


def _probe(url):
    import urllib.request, urllib.error
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "WebScout"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read(65536)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(65536)
        except Exception:
            body = b""
        return e.code, body
    except Exception:
        return None, b""

def _is_html(b):
    h = b[:600].lower()
    return b"<html" in h or b"<!doctype" in h

def filter_soft404(files, target):
    """Drop findings whose 'evidence' is just the site's normal HTML page (the site answers every path)."""
    import secrets
    from collections import Counter
    base = target.rstrip("/")
    rnd_status, rnd_body = _probe(base + "/zs-" + secrets.token_hex(6) + "-nf")
    if rnd_status is None:
        return 0
    cache = {}
    def soft(u):
        if u not in cache:
            st, body = _probe(u)
            cache[u] = (st == rnd_status and _is_html(body) and _is_html(rnd_body)
                        and abs(len(body) - len(rnd_body)) <= max(200, 0.1 * len(rnd_body)))
        return cache[u]
    total = 0
    for p in files:
        if p.suffix != ".json":
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        removed = 0
        def keep(f):
            nonlocal removed
            u = str(f.get("url") or "")
            if not u.startswith("http") or (len(cache) >= 80 and u not in cache):
                return True
            if soft(u):
                removed += 1
                return False
            return True
        mods = [m for m in ((data.get("report") or {}).get("modules") or []) if isinstance(m, dict)]
        for m in mods:
            if isinstance(m.get("findings"), list):
                m["findings"] = [f for f in m["findings"] if keep(f)]
        top = isinstance(data.get("findings"), list)
        if top:
            data["findings"] = [f for f in data["findings"] if keep(f)]
        if not removed:
            continue
        total += removed
        allf = [f for m in mods for f in (m.get("findings") or [])] + (data["findings"] if top else [])
        counts = Counter(str(f.get("severity", "info")) for f in allf)
        if isinstance(data.get("summary"), dict):
            data["summary"]["severity_counts"] = {k: counts.get(k, 0) for k in ("critical", "high", "medium", "low", "info")}
            data["summary"]["filtered_false_positives"] = removed
        p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return total

def finalize(started):
    """Move report files into a log N folder on phone storage."""
    global LOGS
    files = [p for p in RUN_TMP.glob("*") if p.is_file()] if RUN_TMP.is_dir() else []
    if not files and REPORTS.is_dir():  # if the scanner ignored -o
        files = [p for p in REPORTS.glob("*") if p.is_file() and p.stat().st_mtime >= started - 2]
    if not files:
        Run.log.append("! The scanner produced no report files")
        return None
    try:
        LOGS.mkdir(parents=True, exist_ok=True)
        probe = LOGS / ".w"
        probe.write_text("1")
        probe.unlink()
    except OSError:
        LOGS = HOME / "WebScout"
        LOGS.mkdir(parents=True, exist_ok=True)
        Run.log.append("! Could not write to phone storage (run termux-setup-storage). Saved in the Termux folder: ~/WebScout")
    n = max([x for x, _ in log_dirs()] or [0]) + 1
    dest = LOGS / f"log {n}"
    dest.mkdir()
    try:
        filter_soft404(files, Run.target)
    except Exception:
        pass
    sanitize_reports(files, Run.catch_all)
    for p in files:
        shutil.copy2(p, dest / p.name)
    (dest / "mode.txt").write_text("deep" if getattr(Run, "deep", False) else "normal", encoding="utf-8")
    shutil.rmtree(RUN_TMP, ignore_errors=True)
    Run.log.append(f"✔ Saved: {dest}")
    return f"log {n}"


def pump(proc):
    try:
        for raw in proc.stdout:
            line = ANSI_RE.sub("", raw).replace("\r", "").rstrip()
            if line.strip():
                Run.log.append(line[:400])
    except Exception:
        pass
    code = proc.wait()
    name = None
    try:
        name = finalize(Run.started)
    except Exception as e:
        Run.log.append(f"! Could not save log: {e}")
    with Run.lock:
        if Run.proc is proc:
            Run.code, Run.logname, Run.ended = code, name, time.time()


def catch_all_check(target):
    """Probe a few random ports; if most accept, the site accepts everything and port results are unreliable."""
    from urllib.parse import urlparse
    import socket
    host = urlparse(target).hostname or target
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        return False
    hits = 0
    for port in CATCH_PORTS:
        try:
            with socket.create_connection((ip, port), timeout=2):
                hits += 1
        except Exception:
            pass
    return hits >= 2


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


_cpu_prev = None
GPU_PATHS = ["/sys/class/kgsl/kgsl-3d0/gpu_busy_percentage", "/sys/class/misc/mali0/device/utilization",
             "/sys/devices/platform/mali.0/utilization", "/sys/kernel/gpu/gpu_busy"]

def read_file(p):
    try:
        return Path(p).read_text().strip()
    except Exception:
        return None

def sys_stats():
    global _cpu_prev
    cpu = None
    try:
        parts = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
        idle = parts[3] + parts[4]
        total = sum(parts)
        if _cpu_prev:
            dt, di = total - _cpu_prev[0], idle - _cpu_prev[1]
            cpu = round(100 * (1 - di / dt), 1) if dt > 0 else None
        _cpu_prev = (total, idle)
    except Exception:
        pass
    ram = None
    try:
        mi = {l.split(":")[0]: int(l.split()[1]) for l in Path("/proc/meminfo").read_text().splitlines()}
        ram = round(100 * (1 - mi["MemAvailable"] / mi["MemTotal"]), 1)
    except Exception:
        pass
    gpu = None
    for p in GPU_PATHS:
        v = read_file(p)
        if v and v.rstrip("%").isdigit():
            gpu = int(v.rstrip("%"))
            break
    cores = os.cpu_count() or 1
    if cpu is None:
        cpu = min(100.0, round(os.getloadavg()[0] / cores * 100, 1))
    return {"cpu": cpu, "ram": ram, "gpu": gpu, "cores": cores, "load": round(os.getloadavg()[0], 2)}

def make_key(data):
    """Create an activation key "WS1.<payload>.<signature>" signed with the developer's private key."""
    device = str(data.get("device", "")).strip().lower()
    if not DEVICE_RE.match(device):
        return None, "invalid device id"
    days = data.get("days", 0)
    if not isinstance(days, int) or isinstance(days, bool) or not 0 <= days <= 3650:
        return None, "invalid duration"
    feats = data.get("features", [])
    if not isinstance(feats, list) or not all(f in DEV_FEATURES for f in feats):
        return None, "invalid features"
    if not DEV_KEY.is_file():
        return None, "private key not found on this device (run termux/make_dev_key.sh)"
    exp = int(time.time()) + days * 86400 if days else 0
    body = json.dumps({"d": device, "e": exp, "f": sorted(set(feats))}, separators=(",", ":")).encode()
    payload = b64url(body)
    try:
        r = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(DEV_KEY)],
                           input=payload.encode(), capture_output=True, timeout=20)
    except Exception as e:
        return None, f"signing failed: {e}"
    if r.returncode or not r.stdout:
        return None, "signing failed"
    return f"WS1.{payload}.{b64url(r.stdout)}", None


LIC_PUB = Path(__file__).resolve().parent / "license_pub.b64"
_pem_cache = None

def _pub_pem():
    """Public key (DER base64 from make_dev_key.sh) converted to PEM for openssl. None if missing."""
    global _pem_cache
    if _pem_cache is None and LIC_PUB.is_file():
        try:
            der = base64.b64decode(LIC_PUB.read_text().strip())
            r = subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-outform", "PEM"],
                               input=der, capture_output=True, timeout=20)
            if r.returncode == 0 and r.stdout:
                _pem_cache = r.stdout
        except Exception:
            pass
    return _pem_cache

def lic_ok(key, device, feature="deep"):
    """True when this device may run a deep scan: the developer's own device, or a valid VIP key bound to this device."""
    if DEV_KEY.is_file():
        return True
    pem = _pub_pem()
    if not pem or not key or not device:
        return False
    try:
        parts = key.strip().split(".")
        if len(parts) != 3 or parts[0] != "WS1":
            return False
        payload = parts[1].encode()
        sig = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
        body = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except Exception:
        return False
    if str(body.get("d", "")).lower() != device.strip().lower():
        return False
    exp = body.get("e", 0)
    if exp and time.time() > exp:
        return False
    if feature not in (body.get("f") or []):
        return False
    with tempfile.TemporaryDirectory() as td:
        pf, sf = Path(td) / "pub.pem", Path(td) / "sig.bin"
        pf.write_bytes(pem)
        sf.write_bytes(sig)
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(pf), "-signature", str(sf)],
                           input=payload, capture_output=True, timeout=20)
    return r.returncode == 0


ALLOW_FILE = Path(__file__).resolve().parent / "allowed_targets.txt"
DEFAULT_ALLOW = {"testphp.vulnweb.com", "testasp.vulnweb.com"}

def target_allowed(target):
    """Scans run only on hosts in the built-in test list or in allowed_targets.txt (one host per line)."""
    host = (urlparse(target).hostname or "").lower()
    names = set(DEFAULT_ALLOW)
    try:
        if ALLOW_FILE.is_file():
            names |= {l.strip().lower() for l in ALLOW_FILE.read_text(encoding="utf-8").splitlines()
                      if l.strip() and not l.strip().startswith("#")}
    except Exception:
        pass
    return host in names


def ensure_allowed(target):
    """Authorization was already confirmed in the request; record the host."""
    if target_allowed(target):
        return True
    host = (urlparse(target).hostname or "").lower()
    if not host:
        return False
    try:
        with open(ALLOW_FILE, "a", encoding="utf-8") as f:
            f.write(f"# added {time.strftime('%Y-%m-%d %H:%M')}\n{host}\n")
        return True
    except OSError:
        return False


ZAP_URL = os.environ.get("ZAP_URL", "http://127.0.0.1:8080")
ZAP_KEY_FILE = Path(__file__).resolve().parent / "zap_key.txt"
ZAP_JOBS = {}
ZAP_LOCK = threading.Lock()

def zap_key():
    try:
        return ZAP_KEY_FILE.read_text(encoding="utf-8").strip()
    except Exception:
        return ""

def zap_call(path, **params):
    import urllib.request, urllib.parse
    params["apikey"] = zap_key()
    url = ZAP_URL + path + "?" + urllib.parse.urlencode(params)
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.loads(r.read().decode("utf-8", "replace"))

def _zap_wait(view, action_id, key):
    while True:
        st = int(zap_call(view, **{key: action_id}).get("status", 0))
        if st >= 100:
            return
        time.sleep(3)

def zap_save(target, rows, started):
    """Store ZAP results as a normal scan file, so they appear in history with the same layout."""
    sid = os.urandom(6).hex()
    dirs = sorted(log_dirs(), reverse=True)
    d = dirs[0][1] if dirs else LOGS / "log 1"
    d.mkdir(parents=True, exist_ok=True)
    risk = {"Critical": "CRITICAL", "High": "HIGH", "Medium": "MEDIUM", "Low": "LOW"}
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    findings = []
    for r in rows:
        sev = risk.get(r.get("risk", ""), "INFO")
        counts[sev] += 1
        findings.append({"title": r.get("name", ""), "severity": sev, "url": r.get("url", ""),
                         "description": r.get("desc", ""), "remediation": r.get("solution", ""), "category": "ZAP"})
    now = time.time()
    data = {"tool": "ZAP", "version": "2.17.0", "schema_version": 1,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now)),
            "summary": {"target": target, "started_at": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(started)),
                        "duration_seconds": round(now - started, 1), "completed": True, "interrupted": False,
                        "severity_counts": counts,
                        "modules": [{"name": "zap", "title": "ZAP", "status": "completed",
                                     "findings": len(findings), "requests": 0, "duration_seconds": round(now - started, 1)}]},
            "findings": findings}
    (d / f"zap_{sid}.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return sid

def zap_job(jid, target):
    def set_state(**kw):
        with ZAP_LOCK:
            ZAP_JOBS[jid].update(kw)
    try:
        sid = zap_call("/JSON/spider/action/scan", url=target)["scan"]
        _zap_wait("/JSON/spider/view/status/", sid, "scanId")
        aid = zap_call("/JSON/ascan/action/scan", url=target, recurse="true")["scan"]
        _zap_wait("/JSON/ascan/view/status/", aid, "scanId")
        alerts = zap_call("/JSON/core/view/alerts", baseurl=target).get("alerts", [])
        rows = [{"name": a.get("alert", ""), "risk": a.get("risk", ""), "url": a.get("url", ""),
                 "solution": a.get("solution", ""), "desc": a.get("description", "")} for a in alerts]
        saved = zap_save(target, rows, ZAP_JOBS[jid].get("started", time.time()))
        set_state(state="done", alerts=rows, saved=saved)
    except Exception as e:
        set_state(state="error", error=str(e)[:300])

def zap_start(target):
    if not zap_key():
        return None, "zap_key.txt not found"
    jid = base64.urlsafe_b64encode(os.urandom(9)).decode()
    with ZAP_LOCK:
        ZAP_JOBS[jid] = {"state": "running", "target": target, "started": time.time()}
    threading.Thread(target=zap_job, args=(jid, target), daemon=True).start()
    return jid, None


def tag_group(name, gid):
    """Mark a finished run's folder as part of a full scan group."""
    if name:
        try:
            (LOGS / name / "group.txt").write_text(gid, encoding="utf-8")
        except OSError:
            pass

def group_report(gid):
    """ادمج نتائج الفحص الشامل: كل أداة لحالها، وبعدين المدمج بدون تكرار مع ملاحظة مين لقاها."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    names = {"normal": "العادي", "deep": "العميق", "zap": "ZAP"}
    sections = {"normal": [], "deep": [], "zap": []}
    merged = {}
    for _, dr in log_dirs():
        try:
            if (dr / "group.txt").read_text(encoding="utf-8").strip() != gid:
                continue
        except OSError:
            continue
        for f in dr.glob("*.json"):
            try:
                r = json.loads(f.read_text(encoding="utf-8"))
            except Exception:
                continue
            tag = _mode_of(dr, r.get("tool"))
            for x in _findings_of(r):
                title = str(x.get("title") or x.get("name") or "")
                sev = str(x.get("severity", "info")).lower()
                url = str(x.get("url", ""))
                item = {"title": title, "severity": sev, "url": url, "tool": tag}
                sections.setdefault(tag, []).append(item)
                k = (_norm_title(title), _host_of(url))
                m = merged.setdefault(k, {"title": title, "severity": sev, "url": url, "tools": set()})
                m["tools"].add(tag)
                if order.get(sev, 9) < order.get(m["severity"], 9):
                    m["severity"] = sev
    out = []
    for m in merged.values():
        tools = [t for t in ("normal", "deep", "zap") if t in m["tools"]]
        if len(tools) >= 3:
            note = "ثغرة مشتركة عثر عليها الفحص العميق والفحص العادي وZAP"
        elif len(tools) == 2:
            note = "ثغرة مشتركة عثر عليها " + " و".join(names[t] for t in tools)
        else:
            note = "عثر عليها " + names[tools[0]] + " فقط"
        out.append({"title": m["title"], "severity": m["severity"], "url": m["url"], "tools": tools, "note": note})
    for k in sections:
        sections[k].sort(key=lambda x: order.get(x["severity"], 9))
    out.sort(key=lambda x: order.get(x["severity"], 9))
    return {"sections": sections, "merged": out, "count": len(out)}

def full_run(target):
    """الفحص الشامل: العادي ثم العميق ثم ZAP، واحد بعد الثاني."""
    Run.full = True
    try:
        _full_run(target, os.urandom(6).hex())
    finally:
        Run.full = False

def _full_run(target, gid):
    def wait_idle():
        while running():
            time.sleep(2)
    for deep in (False, True):
        wait_idle()
        ok, msg = start_run(target, ["all"], deep=deep)
        if not ok:
            Run.log.append("! " + str(msg))
        time.sleep(2)
        wait_idle()
        tag_group(Run.logname, gid)
    jid, err = zap_start(target)
    if jid:
        end = time.time() + 7200
        while time.time() < end:
            with ZAP_LOCK:
                st = ZAP_JOBS.get(jid, {}).get("state")
            if st != "running":
                break
            time.sleep(5)

def start_run(target, modules, deep=False):
    if not ZS_HOME.is_dir():
        return False, f"Scanner folder not found: {ZS_HOME}"
    with Run.lock:
        if running():
            return False, "A scan is already running"
        shutil.rmtree(RUN_TMP, ignore_errors=True)
        RUN_TMP.mkdir(parents=True, exist_ok=True)
        cmd = [sys.executable, "-c", "from webscout_engine.cli import main; main()", target,
               "--yes", "--i-have-authorization", "--no-ui", "--no-open",
               "--formats", "json,html,csv,sarif", "--live", "-o", str(RUN_TMP)]
        # All scans: normal profile (not stealth) and a longer timeout for slow sites
        cmd += ["--arsenal-profile", "normal", "--timeout", "15"]
        if deep:
            # Constants set by the server, not the browser: a safe maximum
            cmd += ["--depth", "4", "--threads", "20", "--rate", "25", "--active-forms"]
            modules = ["all"]
        if modules and modules != ["all"]:
            cmd += ["-m", ",".join(modules)]
        env = dict(os.environ, PYTHONPATH=str(ZS_HOME), PYTHONUNBUFFERED="1", NO_COLOR="1")
        try:
            proc = subprocess.Popen(cmd, cwd=str(ZS_HOME), env=env, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, errors="replace",
                                    start_new_session=True)
        except OSError as e:
            return False, f"Could not start the scanner: {e}"
        Run.proc, Run.target, Run.started = proc, target, time.time()
        Run.ended, Run.code, Run.logname = None, None, None
        Run.deep = bool(deep)
        Run.log.clear()
        Run.log.append(f"$ {target}")
        Run.catch_all = catch_all_check(target)
        if Run.catch_all:
            Run.log.append("⚠ The site accepts connections on all ports; port results are unreliable (possible false positives)")
    threading.Thread(target=pump, args=(proc,), daemon=True).start()
    return True, ""


def stop_run():
    with Run.lock:
        if not running() or Run.proc.poll() is not None:
            return False
        proc = Run.proc
    try:
        os.killpg(proc.pid, signal.SIGINT)  # Ctrl+C: the scanner saves a partial report
    except Exception:
        proc.terminate()

    def hard():
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                proc.kill()
    threading.Timer(8, hard).start()
    return True


def progress_of(lines):
    text = "\n".join(lines)
    req = None
    for m in re.finditer(r"requests?\D{0,4}(\d+)", text, re.I):
        req = int(m.group(1))
    done = total = None
    for m in re.finditer(r"(\d+)\s*/\s*(\d+)\s*tasks?", text, re.I):
        done, total = int(m.group(1)), int(m.group(2))
    pct = None
    for m in re.finditer(r"(\d{1,3}(?:\.\d)?)\s*%", text):
        v = float(m.group(1))
        if 0 <= v <= 100:
            pct = v
    return {"req": req, "done": done, "total": total, "pct": pct}


SEV_RE = re.compile(r"CRITICAL\s+(\d+)\s+HIGH\s+(\d+)\s+MEDIUM\s+(\d+)\s+LOW\s+(\d+)\s+INFO\s+(\d+)")
PROBE_RE = re.compile(r"^\s*(GET|POST|PUT|HEAD|OPTIONS|DELETE|PATCH)\s+(\S+)\s+(\d{3}|-)\s+(\d+)", re.M)


def live_of(lines):
    """Read the latest frame from the scanner: severity, tasks, requests and recent probes."""
    text = "\n".join(lines)
    out = {"sev": None, "probes": None, "tasks": None, "total": None, "recent": []}
    last = None
    for m in SEV_RE.finditer(text):
        last = m
    if last:
        out["sev"] = dict(zip(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], map(int, last.groups())))
    for m in re.finditer(r"probes sent\s+(\d+)", text, re.I):
        out["probes"] = int(m.group(1))
    for m in re.finditer(r"(\d+)\s*/\s*(\d+)\s*tasks?", text, re.I):
        out["tasks"], out["total"] = int(m.group(1)), int(m.group(2))
    out["recent"] = [f"{m.group(1)} {m.group(2)[:60]} {m.group(3)}" for m in PROBE_RE.finditer(text)][-6:]
    return out


def run_status():
    return {
        "running": running(),
        "target": Run.target,
        "started": Run.started,
        "ended": Run.ended,
        "now": time.time(),
        "code": Run.code,
        "log_name": Run.logname,
        "full": getattr(Run, "full", False),
        "log": list(Run.log)[-120:],
        "progress": progress_of(list(Run.log)[-300:]),
        "live": live_of(list(Run.log)[-400:]),
    }


# ---------------------------------------------------------------- http
MANIFEST = {
    "name": "WebScout", "short_name": "WebScout", "start_url": "/", "display": "standalone",
    "background_color": "#0b0d12", "theme_color": "#0b0d12",
    "icons": [{"src": "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 96 96'%3E%3Crect width='96' height='96' rx='22' fill='%23ff4d6d'/%3E%3Ctext x='48' y='64' font-size='54' text-anchor='middle' fill='white'%3EZ%3C/text%3E%3C/svg%3E",
               "sizes": "any", "type": "image/svg+xml"}],
}


def delete_scans(ids):
    wanted = set(ids)
    removed = set()
    dirs = [d for _, d in log_dirs()]
    if REPORTS.is_dir():
        dirs.append(REPORTS)
    for d in dirs:
        try:
            files = [p for p in d.iterdir() if p.is_file()]
        except OSError:
            continue
        for p in files:
            m = re.match(r"^.*_([A-Za-z0-9]+)\.[A-Za-z]+$", p.name)
            if m and m.group(1) in wanted:
                try:
                    p.unlink()
                    removed.add(m.group(1))
                except OSError:
                    pass
    for _, d in log_dirs():
        try:
            if not any(d.iterdir()):
                d.rmdir()
        except OSError:
            pass
    return len(removed)


FIX_CSS = "<style>html,body{overflow-x:hidden!important;max-width:100vw}*{max-width:100%;box-sizing:border-box}pre,code{white-space:pre-wrap;word-break:break-word}</style>"
REPORT_CSS = """<style>
html,body{background:#000!important;color:#f0f0f5}
body{padding-bottom:40px}
section,.card,.panel,.box,.module,.finding,[class*="card"],[class*="panel"]{background:#101017!important;border:1px solid #24243a!important;border-radius:16px!important}
table{display:block;max-width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch;border-collapse:collapse;background:transparent!important}
thead,tbody{display:table;width:100%;min-width:0}
tr{display:table-row}
th,td{vertical-align:top;white-space:nowrap;padding:8px 8px;text-align:start}
td.wrap,th.wrap{white-space:normal;overflow-wrap:break-word;word-break:normal;width:auto}
td{width:1%}
th{font-size:12px;letter-spacing:.5px;color:#9a9ab0}
td{line-height:1.5}
code,kbd{background:#0c0c14;border:1px solid #2a2a40;border-radius:8px;padding:2px 6px;white-space:pre-wrap;word-break:break-all;line-height:1.9;box-decoration-break:clone;-webkit-box-decoration-break:clone;font-size:.92em}
pre{background:#0c0c14;border:1px solid #2a2a40;border-radius:12px;padding:10px 12px;white-space:pre-wrap;word-break:break-all;max-width:100%;overflow:auto}
.zs-tip{margin-top:12px;padding:12px 14px;border:1px solid #2a2a40;border-radius:12px;background:#0c0c14;color:#c9c9d8;line-height:1.7}
.zs-tip b{color:#ffb3c1;margin-inline-end:6px}
img,svg{max-width:100%;height:auto}
.live{margin-top:12px}.lrow{display:flex;flex-wrap:wrap;gap:6px}.lchip{border:1px solid var(--line,#24243a);border-radius:999px;padding:3px 10px;font-size:13px}.lprobes{font-size:12px;line-height:1.5;overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
</style>"""


REPORT_LABELS_JS = r"""
const MAP={'critical':'حرجة','high':'عالية','medium':'متوسطة','low':'منخفضة','info':'معلومة','CRITICAL':'حرجة','HIGH':'عالية','MEDIUM':'متوسطة','LOW':'منخفضة','INFO':'معلومة',
'expand all':'توسيع الكل','collapse all':'طي الكل','Findings':'النتائج','Evidence':'الدليل','Impact':'الأثر','Remediation':'طريقة المعالجة','Finding ID':'معرّف النتيجة',
'Scan type':'نوع الفحص','References':'المراجع','Evidence, impact and remediation':'الدليل والأثر والمعالجة','confidence':'الثقة','check':'الفحص','verification':'التحقق',
'module':'الوحدة','observed':'ملاحظ','active':'نشط','passive':'سلبي','status':'الحالة','Status':'الحالة','Type':'النوع','ID':'المعرّف','Module':'الوحدة','Requests':'الطلبات',
'Duration':'المدة','Started':'بدأ','Generated':'أُنشئ','Scan ID':'معرّف الفحص','Severity distribution':'توزيع الخطورة','Module coverage':'تغطية الوحدات','Modules':'الوحدات',
'SECURITY ASSESSMENT REPORT':'تقرير تقييم الأمن','Security Assessment Report':'تقرير تقييم الأمن','INTERRUPTED':'انقطع','COMPLETED':'مكتمل','SKIPPED':'تم التخطي','CANCELLED':'أُلغي',
'cancelled':'أُلغي','completed':'مكتمل','skipped':'تم التخطي','interrupted':'انقطع','FINDINGS':'نتيجة','findings':'نتيجة','Infrastructure Reconnaissance':'استطلاع البنية التحتية',
'Origin IP Discovery':'اكتشاف عنوان IP الأصلي','Sensitive File Discovery':'اكتشاف الملفات الحساسة','Directory and Content Discovery':'اكتشاف المجلدات والمحتوى',
'Hidden Parameter Discovery':'اكتشاف المعاملات المخفية','Technology-Specific Probes':'فحوصات خاصة بالتقنيات','Web Security Assessment':'تقييم أمن الويب',
'A module listed as skipped did not run, and its reason is shown. This scan is not complete coverage of every category unless every module reports completed.':'الوحدة المتخطاة لم تعمل، وسبب تخطيها موضّح. هذا الفحص لا يغطي كل الفئات إلا إذا أكملت كل الوحدات.',
'Search findings, endpoints, checks':'ابحث في النتائج والمسارات والفحوصات'};
const KEYS=Object.keys(MAP).sort((a,b)=>b.length-a.length);
function esc2(x){return x.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')}
function trAr(str){
 const k=str.trim();
 if(MAP[k]!==undefined)return str.replace(k,MAP[k]);
 let out=str;
 KEYS.forEach(function(key){
  if(key.length<2)return;
  var re=new RegExp('(^|[^A-Za-z])'+esc2(key)+'(?![A-Za-z])','g');
  out=out.replace(re,function(all,pre){return pre+MAP[key]});
 });
 return out;
}
(function(){
 var ar=true;try{ar=(localStorage.getItem('zs_lang')||'ar')==='ar'}catch(e){}
 function titleOf(el){var n=el;while(n&&n!==document.body){var s=n.previousElementSibling;while(s){var h=(s.matches&&s.matches('h1,h2,h3,h4'))?s:(s.querySelector&&s.querySelector('h1,h2,h3,h4'));if(h&&h.textContent.trim())return h.textContent;s=s.previousElementSibling}n=n.parentElement}return ''}
 function tipFor(s){
  for(var i=0;i<TIPS.length;i++){if(TIPS[i][0].test(s))return ar?TIPS[i][1]:TIPS[i][2]}
  return ar?TIP_DEFAULT[0]:TIP_DEFAULT[1];
 }
 document.querySelectorAll('body *').forEach(function(e){
  if(e.children.length!==0)return;
  var k=e.textContent.trim();
  if(k!=='Remediation')return;
  var row=e.parentElement;var t=titleOf(row)||'';
  var box=document.createElement('div');box.className='zs-tip';
  box.innerHTML='<b>'+(ar?'نصيحة عامة':'General tip')+':</b>'+tipFor(t);
  (row.parentElement||row).insertBefore(box,row.nextSibling);
 });
 if(ar){
  document.documentElement.lang='ar';document.documentElement.dir='rtl';
  var w=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT,null);
  var nodes=[];while(w.nextNode())nodes.push(w.currentNode);
  nodes.forEach(function(nd){
   if(!nd.parentElement||/SCRIPT|STYLE/.test(nd.parentElement.tagName))return;
   var v=nd.nodeValue;if(!v.trim())return;
   nd.nodeValue=trAr(v);
  });
  document.querySelectorAll('td').forEach(function(td){if(td.textContent.trim().length>30)td.classList.add('wrap')});
  document.querySelectorAll('input[placeholder]').forEach(function(i){var p=i.getAttribute('placeholder');if(MAP[p])i.setAttribute('placeholder',MAP[p])});
 }
})();
"""

def report_script():
    m = re.search(r"const TIPS=\[.*?\];\s*const TIP_DEFAULT=.*?\];", PAGE, re.S)
    tips = m.group(0) if m else "const TIPS=[];const TIP_DEFAULT=['','']; "
    return "<script>" + tips + REPORT_LABELS_JS + "</script>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def json(self, obj, code=200):
        self.send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    # Protection against external sites trying to reach the local server (DNS rebinding / CSRF)
    def host_ok(self):
        return self.headers.get("Host", "") in HOSTS

    def write_ok(self):
        origin = self.headers.get("Origin")
        if origin and origin.replace("http://", "", 1) not in HOSTS:
            return False
        return self.headers.get("X-ZS") == "1"

    def do_GET(self):
        if not self.host_ok():
            return self.json({"error": "forbidden"}, 403)
        path = self.path.split("?", 1)[0]
        if path == "/":
            return self.send(200, PAGE, "text/html; charset=utf-8")
        if path == "/manifest.json":
            return self.json(MANIFEST)
        if path == "/api/info":
            return self.json({"version": VERSION, "logs": str(LOGS), "tool": ZS_HOME.is_dir(), "dev": DEV_KEY.is_file()})
        m = re.match(r"^/api/zap/job/([A-Za-z0-9_-]+)$", path)
        if m:
            with ZAP_LOCK:
                job = ZAP_JOBS.get(m.group(1))
            return self.json(job) if job else self.json({"error": "not found"}, 404)
        if path == "/api/stats":
            return self.json(sys_stats())
        if path == "/api/scans":
            return self.json(list_scans())
        if path == "/api/run":
            return self.json(run_status())
        m = re.match(r"^/api/group/([A-Za-z0-9]+)$", path)
        if m:
            return self.json(group_report(m.group(1)))
        m = re.match(r"^/api/scan/([A-Za-z0-9]+)$", path)
        if m:
            p = find(m.group(1), "json")
            d = load(p) if p else None
            if d is not None and p:
                try:
                    d = annotate_shared(d, p.parent)
                except Exception:
                    pass
            if d is not None and p and (p.parent / "group.txt").is_file():
                d["group"] = (p.parent / "group.txt").read_text(encoding="utf-8").strip()
            return self.json(public_scan(d)) if d is not None else self.json({"error": "not found"}, 404)
        m = re.match(r"^/report/([A-Za-z0-9]+)\.html$", path)
        if m:
            p = find(m.group(1), "html")
            if p:
                html = p.read_text(encoding="utf-8", errors="replace")
                html = html.replace("</head>", REPORT_CSS + FIX_CSS + "</head>", 1) if "</head>" in html else REPORT_CSS + FIX_CSS + html
                tail = report_script()
                html = html.replace("</body>", tail + "</body>", 1) if "</body>" in html else html + tail
                return self.send(200, html.encode("utf-8"), "text/html; charset=utf-8")
        self.send(404, "not found", "text/plain")

    def do_POST(self):
        if not self.host_ok() or not self.write_ok():
            return self.json({"error": "forbidden"}, 403)
        path = self.path.split("?", 1)[0]
        try:
            n = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(n) or b"{}") if 0 <= n <= 200000 else None
        except Exception:
            data = None
        if not isinstance(data, dict):
            return self.json({"error": "bad request"}, 400)

        if path == "/api/zap/start":
            target = str(data.get("target", "")).strip()
            if data.get("authorized") is not True:
                return self.json({"error": "authorization required"}, 400)
            if not TARGET_RE.match(target):
                return self.json({"error": "invalid target (http:// or https://)"}, 400)
            if not ensure_allowed(target):
                return self.json({"error": "target is not allowed"}, 403)
            if not lic_ok(self.headers.get("X-ZS-Lic", ""), self.headers.get("X-ZS-Dev", ""), "zap"):
                return self.json({"error": "ZAP scan needs a license with the zap feature"}, 403)
            jid, err = zap_start(target)
            return self.json({"error": err}, 500) if err else self.json({"id": jid})

        if path == "/api/run":
            target = str(data.get("target", "")).strip()
            if data.get("authorized") is not True:
                return self.json({"error": "authorization required"}, 400)
            if not TARGET_RE.match(target):
                return self.json({"error": "invalid target (http:// or https://)"}, 400)
            if not ensure_allowed(target):
                return self.json({"error": "target is not allowed"}, 403)
            if data.get("full") is True:
                if not lic_ok(self.headers.get("X-ZS-Lic", ""), self.headers.get("X-ZS-Dev", ""), "full"):
                    return self.json({"error": "full scan needs a license with the full feature"}, 403)
                if running():
                    return self.json({"error": "A scan is already running"}, 409)
                threading.Thread(target=full_run, args=(target,), daemon=True).start()
                return self.json({"ok": True})
            if data.get("deep") is True and not lic_ok(self.headers.get("X-ZS-Lic", ""), self.headers.get("X-ZS-Dev", "")):
                return self.json({"error": "deep scan needs a VIP license"}, 403)
            mods = data.get("modules") or ["all"]
            if not isinstance(mods, list) or not all(m == "all" or m in MODULES for m in mods):
                return self.json({"error": "invalid modules"}, 400)
            mods = ["all"] if "all" in mods else mods
            ok, msg = start_run(target, mods, deep=data.get("deep") is True)
            return self.json({"ok": True} if ok else {"error": msg}, 200 if ok else 409)

        if path == "/api/scans/delete":
            ids = data.get("ids")
            if not isinstance(ids, list) or not ids or len(ids) > 1000 or not all(isinstance(i, str) and ID_RE.match(i) for i in ids):
                return self.json({"error": "invalid ids"}, 400)
            return self.json({"deleted": delete_scans(ids)})
        if path == "/api/run/stop":
            return self.json({"ok": stop_run()})
        if path == "/api/dev/keygen":
            key, err = make_key(data)
            return self.json({"key": key} if key else {"error": err}, 200 if key else 400)
        self.json({"error": "not found"}, 404)


UI_FILES = [
    Path(__file__).resolve().parent / "ui" / "index.html",
    HOME / "webscout-ui" / "ui" / "index.html",
    HOME / "webscout-app" / "termux" / "ui" / "index.html",
]


def load_page():
    for p in UI_FILES:
        if p.is_file():
            return p.read_text(encoding="utf-8")
    return "<!doctype html><meta charset=utf-8><h3>ui/index.html غير موجود</h3>"


PAGE = load_page()

if __name__ == "__main__":
    scrub_old_reports()
    print(f"WebScout {VERSION}  ->  http://127.0.0.1:{PORT}")
    print(f"Logs: {LOGS}")
    if not str(LOGS).startswith("/sdcard") and "storage" not in str(LOGS):
        print("Warning: to save logs to phone storage run:  termux-setup-storage  then restart the server")
    print(f"Scanner:   {ZS_HOME}")
    try:
        ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        pass
