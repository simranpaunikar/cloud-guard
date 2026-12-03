"""Render cloud-guard results as a single self-contained HTML report with copy-ready fix commands."""
from __future__ import annotations

from collections import defaultdict
from html import escape

SEV = {"CRITICAL": "#ff4d6d", "HIGH": "#ffb84d", "MEDIUM": "#4dd2ff"}
GRADE_COL = {"A": "#3ddc97", "B": "#3ddc97", "C": "#ffb84d", "D": "#ff8a4d", "F": "#ff4d6d"}
AREAS = ["Identity", "Storage", "Logging", "Networking"]
ORDER = ["CRITICAL", "HIGH", "MEDIUM"]


def _gauge(sc: int, g: str) -> str:
    r, c = 52, 2 * 3.14159 * 52
    col = GRADE_COL[g]
    return (f'<svg viewBox="0 0 130 130" class="gauge"><circle cx="65" cy="65" r="{r}" class="track"/>'
            f'<circle cx="65" cy="65" r="{r}" stroke="{col}" stroke-dasharray="{c * sc / 100:.1f} {c:.1f}" class="val"/>'
            f'<text x="65" y="66" class="sc">{sc}</text><text x="65" y="86" class="gr" fill="{col}">GRADE {g}</text></svg>')


def render(snap: dict, results, sc: int, g: str) -> str:
    fails = sorted([r for r in results if not r.passed], key=lambda r: (ORDER.index(r.severity), r.check))
    by_area = defaultdict(lambda: [0, 0])
    for r in results:
        by_area[r.area][0] += r.passed
        by_area[r.area][1] += 1
    areas = "".join(
        f'<div class="area"><div class="an">{a}</div><div class="track2"><i style="width:{by_area[a][0] / by_area[a][1] * 100:.0f}%"></i></div>'
        f'<div class="ac">{by_area[a][0]}/{by_area[a][1]} passed</div></div>' for a in AREAS if by_area[a][1])
    counts = {s: sum(1 for r in fails if r.severity == s) for s in ORDER}
    pills = "".join(f'<span class="pill" style="--c:{SEV[s]}">{n} {s}</span>' for s, n in counts.items() if n)

    cards = "".join(f"""<article class="card" style="--c:{SEV[r.severity]}">
  <div class="row"><span class="sev">{r.severity}</span><span class="id">{r.check}</span><span class="area-tag">{r.area}</span></div>
  <h3>{escape(r.title)}</h3><div class="res"><code>{escape(r.resource)}</code></div>
  <p>{escape(r.detail)}</p><div class="fix"><span>Fix</span><code>{escape(r.fix)}</code></div></article>""" for r in fails)
    passed = "".join(f"<li>✔ {r.check} {escape(r.title)} <code>{escape(r.resource)}</code></li>" for r in results if r.passed)

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>cloud-guard · AWS security report</title>
<style>
:root{{--bg:#0b0f17;--panel:#121826;--line:#1f2a3d;--text:#e6edf7;--mute:#8b98ad;--acc:#ffb84d}}
*{{box-sizing:border-box}} body{{margin:0;background:radial-gradient(1100px 600px at 80% -10%,#2b2110 0,var(--bg) 60%);color:var(--text);
font:15px/1.5 ui-sans-serif,system-ui,Segoe UI,Roboto,sans-serif}} .wrap{{max-width:1080px;margin:0 auto;padding:32px 24px 60px}}
header{{display:flex;justify-content:space-between;align-items:flex-end;flex-wrap:wrap;gap:14px;margin-bottom:22px}}
.brand{{font:700 26px/1 ui-monospace,Consolas,monospace}} .brand span{{color:var(--acc)}} .sub{{color:var(--mute);font-size:13px;margin-top:6px}}
code{{font-family:ui-monospace,Consolas,monospace}}
.pill{{display:inline-block;margin-left:6px;padding:4px 10px;border-radius:999px;font:600 12px ui-monospace,monospace;color:var(--c);border:1px solid var(--c);background:color-mix(in srgb,var(--c) 12%,transparent)}}
.top{{display:grid;grid-template-columns:220px 1fr;gap:16px;margin-bottom:22px}} .panel,.card{{background:var(--panel);border:1px solid var(--line);border-radius:14px}}
.panel{{padding:18px 20px}} h2{{font-size:13px;text-transform:uppercase;letter-spacing:1.5px;color:var(--mute);margin:0 0 14px}}
.gauge{{width:170px;display:block;margin:0 auto}} .track{{fill:none;stroke:#1f2a3d;stroke-width:11}}
.val{{fill:none;stroke-width:11;stroke-linecap:round;transform:rotate(-90deg);transform-origin:50% 50%}}
.sc{{fill:var(--text);font:700 34px ui-monospace,monospace;text-anchor:middle}} .gr{{font:700 11px ui-monospace,monospace;text-anchor:middle;letter-spacing:1.5px}}
.area{{display:grid;grid-template-columns:110px 1fr 100px;gap:12px;align-items:center;margin-bottom:12px}}
.track2{{height:10px;background:#2a1a24;border-radius:5px;overflow:hidden}} .track2 i{{display:block;height:100%;background:#3ddc97;border-radius:5px}}
.ac{{color:var(--mute);font-size:13px;font-family:ui-monospace,monospace}}
.cards{{display:grid;grid-template-columns:repeat(auto-fill,minmax(480px,1fr));gap:14px;margin-bottom:22px}}
.card{{padding:16px 18px;border-left:4px solid var(--c)}} .row{{display:flex;gap:10px;align-items:center}}
.sev{{font:700 11px ui-monospace,monospace;letter-spacing:1px;color:var(--c)}} .id{{font:600 12px ui-monospace,monospace;color:var(--acc)}}
.area-tag{{margin-left:auto;font-size:12px;color:var(--mute)}} .card h3{{margin:6px 0 2px;font-size:16px}} .res code{{color:#c7d2e3;font-size:13px}}
.card p{{margin:6px 0 10px;color:#c7d2e3;font-size:14px}}
.fix{{background:#0a0e16;border:1px solid var(--line);border-radius:9px;padding:8px 10px;font-size:12px;overflow-wrap:anywhere}}
.fix span{{display:block;color:#3ddc97;font:700 10px ui-monospace,monospace;letter-spacing:1.5px;margin-bottom:3px}}
.fix code{{color:#e6edf7;white-space:pre-wrap}} ul.passed{{list-style:none;margin:0;padding:0;columns:2;font-size:13px;color:#9fdcbf}} .passed li{{padding:3px 0;break-inside:avoid}}
.passed code{{color:var(--mute)}} footer{{color:var(--mute);font-size:12px;text-align:center;margin-top:30px}}
@media(max-width:760px){{.top{{grid-template-columns:1fr}}.cards{{grid-template-columns:1fr}}ul.passed{{columns:1}}}}
</style></head><body><div class="wrap">
<header><div><div class="brand">cloud<span>-</span>guard <span>▍</span></div>
<div class="sub">AWS security posture · {escape(str(snap.get('account_alias') or snap.get('account_id')))} · {snap.get('region')} · collected {snap.get('collected_at', '')}</div></div><div>{pills}</div></header>
<div class="top"><section class="panel">{_gauge(sc, g)}</section>
<section class="panel"><h2>{len(results)} checks · {len(results) - len(fails)} passed · {len(fails)} failed</h2>{areas}</section></div>
<h2>Findings · with the command to fix each one</h2><section class="cards">{cards}</section>
<section class="panel"><h2>Passed checks</h2><ul class="passed">{passed}</ul></section>
<footer>Generated by cloud-guard · read-only audit · checks follow the CIS AWS Foundations Benchmark areas</footer>
</div></body></html>"""
