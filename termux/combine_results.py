#!/usr/bin/env python3
"""اجمع نتائج الفحص العادي والعميق معاً، ونتيجة ZAP لحالها، واعرض الثغرات شبه المؤكدة.

الاستعمال:  python combine_results.py <الهدف>
مثال:       python combine_results.py https://juice-shop.herokuapp.com
"""
import json, sys, re
from pathlib import Path
from urllib.parse import urlparse

LOGS = next((p for p in (Path("/sdcard/WebScout"), Path.home() / "storage/shared/WebScout", Path.home() / "WebScout") if p.is_dir()), Path.home() / "WebScout")
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

def norm_title(t):
    return re.sub(r"[^a-z0-9]+", " ", str(t).lower()).strip()

def host(u):
    try:
        return (urlparse(str(u)).hostname or "").lower()
    except Exception:
        return ""

def load_run(folder):
    """يرجّع (الأداة, الوضع, الهدف, النتائج) لملف التقرير اللي بالمجلد."""
    mode = (folder / "mode.txt").read_text(encoding="utf-8").strip() if (folder / "mode.txt").exists() else "normal"
    out = []
    for f in folder.glob("*.json"):
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        tool = "zap" if d.get("tool") == "ZAP" else "webscout"
        target = (d.get("summary") or {}).get("target", "")
        findings = list(d.get("findings") or [])
        if not findings:
            for m in (d.get("report") or {}).get("modules", []) or []:
                findings += m.get("findings") or []
        for x in findings:
            x = dict(x)
            x.setdefault("title", x.get("name", ""))
            x["_tool"] = tool
            x["_mode"] = "zap" if tool == "zap" else mode
            x["_target"] = target
            out.append(x)
    return out

def main():
    if len(sys.argv) < 2:
        print(__doc__); return
    want = sys.argv[1].strip().lower()
    want_host = host(want) or want
    runs = []
    for d in LOGS.iterdir() if LOGS.is_dir() else []:
        if d.is_dir() and d.name.startswith("log "):
            try:
                runs.append((int(d.name.split()[1]), d))
            except ValueError:
                pass
    runs.sort(reverse=True)
    rows = []
    for _, folder in runs:
        for x in load_run(folder):
            if want_host and host(x.get("_target")) not in ("", want_host) and want_host not in str(x.get("_target", "")).lower():
                continue
            rows.append(x)
    if not rows:
        print("ما لقيت نتائج لهالهدف بالسجل."); return

    def section(title, items):
        print(f"\n== {title} ({len(items)}) ==")
        for x in sorted(items, key=lambda y: ORDER.get(str(y.get("severity", "info")).lower(), 9)):
            print(f"- [{x.get('severity','info')}] {x.get('title','')}  {x.get('url','')}")
        if not items:
            print("لا شي")

    normal = [x for x in rows if x["_tool"] == "webscout" and x["_mode"] != "deep"]
    deep = [x for x in rows if x["_tool"] == "webscout" and x["_mode"] == "deep"]
    zap = [x for x in rows if x["_tool"] == "zap"]
    section("نتيجة الفحص العادي", normal)
    section("نتيجة الفحص العميق", deep)
    section("نتيجة ZAP", zap)

    # شبه مؤكدة: ZAP ولقيتها أداة webscout (عادي أو عميق) بنفس العنوان ونفس المضيف
    ws_keys = {(norm_title(x.get("title")), host(x.get("url"))) for x in normal + deep}
    confirmed = [x for x in zap if (norm_title(x.get("title")), host(x.get("url"))) in ws_keys]
    section("ثغرات شبه مؤكدة (ZAP + الفحص الداخلي)", confirmed)
    print("\nملاحظة: المطابقة بالعنوان، وأسماء الثغرات بين الأدوات ممكن تختلف، فالقائمة ممكن تكون أقل من الحقيقة.")

if __name__ == "__main__":
    main()
