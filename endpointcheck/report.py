"""Text, CSV, JSON and HTML output."""

from __future__ import annotations

import csv
import html
import io
import json
from collections import Counter, defaultdict
from datetime import datetime

from .checks import FAIL, PASS, WARN, Result

CHECKS = ["Check-in", "Patches", "Antivirus", "Encryption", "OS support", "Reboot"]
CARD_LABELS = [("Check-in", "offline or stale"), ("Patches", "patching problems"), ("Antivirus", "antivirus problems"),
               ("Encryption", "not encrypted"), ("OS support", "OS out of support")]


def site_summary(results: list[Result]) -> list[dict]:
    by_site: dict[str, list[Result]] = defaultdict(list)
    for r in results:
        by_site[r.device.site or "(no site)"].append(r)
    rows = []
    for site, items in sorted(by_site.items(), key=lambda kv: kv[0].lower()):
        issues = Counter(f.check for r in items for f in r.problems)
        compliant = sum(r.status == PASS for r in items)
        rows.append({"site": site, "devices": len(items), "compliant": compliant,
                     "percent": round(100 * compliant / len(items)),
                     "fail": sum(r.status == FAIL for r in items), "warn": sum(r.status == WARN for r in items),
                     **{check: issues.get(check, 0) for check in CHECKS}})
    return rows


def text(results: list[Result], show_all: bool = False) -> str:
    out = io.StringIO()
    total = len(results)
    compliant = sum(r.status == PASS for r in results)
    out.write(f"{total} device(s), {compliant} fully compliant ({round(100 * compliant / total) if total else 0}%)\n\n")
    out.write(f"{'Site':<22} {'Devices':>7} {'OK %':>5} {'Fail':>5} {'Warn':>5}\n")
    for row in site_summary(results):
        out.write(f"{row['site'][:22]:<22} {row['devices']:>7} {row['percent']:>5} {row['fail']:>5} {row['warn']:>5}\n")
    out.write("\n")
    for r in results:
        if r.status == PASS and not show_all:
            continue
        d = r.device
        out.write(f"{d.hostname}  [{r.status}]  {d.site}  {d.os} {d.os_version}".rstrip() + "\n")
        for f in (r.findings if show_all else r.problems):
            out.write(f"  {f.status:<4}  {f.check:<11} {f.detail}\n")
    return out.getvalue()


def rows(results: list[Result]) -> list[dict]:
    out = []
    for r in results:
        d = r.device
        out.append({
            "hostname": d.hostname, "site": d.site, "status": r.status, "os": f"{d.os} {d.os_version}".strip(),
            "user": d.user, "last_seen": d.last_seen.isoformat() if d.last_seen else "",
            "issues": "; ".join(f"{f.check}: {f.detail}" for f in r.problems), "source": d.source,
        })
    return out


def safe_cell(value: str) -> str:
    """Stop a spreadsheet from running a value from the export as a formula (CSV injection)."""
    return "'" + value if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def to_csv(results: list[Result]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["hostname", "site", "status", "os", "user", "last_seen", "issues", "source"])
    writer.writeheader()
    writer.writerows({k: safe_cell(v) for k, v in row.items()} for row in rows(results))
    return buf.getvalue()


def to_json(results: list[Result]) -> str:
    return json.dumps({"sites": site_summary(results), "devices": [
        {**row, "findings": [{"check": f.check, "status": f.status, "detail": f.detail} for f in r.findings]}
        for row, r in zip(rows(results), results)]}, indent=2)


def to_html(results: list[Result], now: datetime, title: str = "Endpoint compliance report") -> str:
    e = html.escape
    total = len(results)
    compliant = sum(r.status == PASS for r in results)
    fails = sum(r.status == FAIL for r in results)
    issues = Counter(f.check for r in results for f in r.problems)
    cards = "".join(f'<div class="card"><b>{v}</b><span>{e(k)}</span></div>' for k, v in [
        ("devices", total), ("fully compliant", f"{round(100 * compliant / total) if total else 0}%"),
        ("with a failing check", fails)] + [(label, issues.get(check, 0)) for check, label in CARD_LABELS])
    site_rows = "".join(
        f"<tr><td>{e(s['site'])}</td><td>{s['devices']}</td><td><div class='bar'><i style='width:{s['percent']}%'></i></div>"
        f"{s['percent']}%</td><td>{s['fail']}</td><td>{s['warn']}</td></tr>" for s in site_summary(results))
    device_rows = "".join(
        f"<tr class='{r.status.lower()}'><td><span class='pill {r.status.lower()}'>{r.status}</span></td>"
        f"<td class='nowrap'>{e(r.device.hostname)}</td><td>{e(r.device.site)}</td><td>{e((r.device.os + ' ' + r.device.os_version).strip())}</td>"
        f"<td>{'<br>'.join(e(f.check + ': ' + f.detail) for f in r.problems) or 'All checks passed'}</td></tr>"
        for r in results)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title>
<style>
:root{{--bg:#0b1220;--panel:#131c2e;--line:#24314a;--text:#e6ecf5;--muted:#93a1b8;--fail:#f87171;--warn:#fbbf24;--pass:#34d399;--accent:#60a5fa}}
@media (prefers-color-scheme: light){{:root{{--bg:#f6f8fb;--panel:#fff;--line:#dde3ec;--text:#111827;--muted:#5b6678;--fail:#dc2626;--warn:#b45309;--pass:#047857;--accent:#2563eb}}}}
body{{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}}
main{{max-width:1100px;margin:0 auto;padding:24px 16px}} h1{{margin:0 0 4px;font-size:22px}} .muted{{color:var(--muted)}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:10px;margin:20px 0}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px}} .card b{{display:block;font-size:22px}} .card span{{color:var(--muted);font-size:12px}}
table{{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden;margin-bottom:24px}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}} th{{font-size:12px;color:var(--muted);font-weight:600}}
.bar{{display:inline-block;width:80px;height:6px;background:var(--line);border-radius:3px;margin-right:8px;vertical-align:middle}} .bar i{{display:block;height:100%;background:var(--pass);border-radius:3px}}
.pill{{font-size:11px;font-weight:700;padding:2px 8px;border-radius:99px;border:1px solid currentColor}} .pill.fail{{color:var(--fail)}} .pill.warn{{color:var(--warn)}} .pill.pass{{color:var(--pass)}}
.filters{{margin:0 0 10px}} .filters label{{margin-right:14px;color:var(--muted)}} .wrap{{overflow-x:auto}} .nowrap{{white-space:nowrap}}
</style></head><body><main>
<h1>{e(title)}</h1><div class="muted">Generated {now.strftime('%Y-%m-%d %H:%M UTC')} from {len({r.device.source for r in results})} export(s)</div>
<div class="cards">{cards}</div>
<h2>By site</h2><div class="wrap"><table><tr><th>Site</th><th>Devices</th><th>Compliant</th><th>Fail</th><th>Warn</th></tr>{site_rows}</table></div>
<h2>Devices</h2>
<div class="filters"><label><input type="checkbox" data-s="fail" checked> Fail</label><label><input type="checkbox" data-s="warn" checked> Warn</label><label><input type="checkbox" data-s="pass"> Pass</label></div>
<div class="wrap"><table id="devices"><tr><th>Status</th><th>Device</th><th>Site</th><th>OS</th><th>Issues</th></tr>{device_rows}</table></div>
<script>
const boxes=document.querySelectorAll('.filters input');
function apply(){{const on=new Set([...boxes].filter(b=>b.checked).map(b=>b.dataset.s));document.querySelectorAll('#devices tr[class]').forEach(tr=>tr.hidden=!on.has(tr.className));}}
boxes.forEach(b=>b.addEventListener('change',apply));apply();
</script>
</main></body></html>
"""
