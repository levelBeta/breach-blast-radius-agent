"""Self-contained HTML report. No scripts, no external files; all text is escaped."""
from html import escape as esc
from .engine import apply_fixes, reach

W, H = 176, 56

def paths(reached):
    return {n: v["path"] for kind in ("accounts", "systems", "stores") for n, v in reached[kind].items()}

def draw(model, layout, shown, title):
    """layout fixes node positions (from 'before'); shown is what is still reachable."""
    pos, rows = {}, {}
    for node, path in sorted(layout.items(), key=lambda x: (len(x[1]), x[0])):
        col = len(path) - 1
        pos[node] = (10 + col * W, 10 + rows.get(col, 0) * H)
        rows[col] = rows.get(col, 0) + 1
    width, height = 10 + W * len(rows), 10 + H * max(rows.values(), default=1)
    out = [f'<div class="map"><svg width="{width}" height="{height}" role="img" aria-label="{esc(title)}">']
    for node, path in shown.items():
        if len(path) > 1 and node in pos and path[-2]["node"] in pos:
            (x1, y1), (x2, y2) = pos[path[-2]["node"]], pos[node]
            out.append(f'<line x1="{x1 + 150}" y1="{y1 + 20}" x2="{x2}" y2="{y2 + 20}"/>')
    for node, (x, y) in pos.items():
        store = model["data_stores"].get(node)
        kind = "gone" if node not in shown else "data" if store else "node"
        note = ""
        if node not in shown:
            note = "no longer reachable"
        elif store:
            c = store["record_count"]
            note = "records unknown" if c == "unknown" else f"{c:,} records"
        out.append(f'<g class="{kind}"><rect x="{x}" y="{y}" width="150" height="42" rx="6"/>'
                   f'<text x="{x + 8}" y="{y + 18}">{esc(node)}</text>'
                   f'<text class="s" x="{x + 8}" y="{y + 33}">{esc(note)}</text></g>')
    return "".join(out) + "</svg></div>"

def table(head, rows):
    cells = lambda tag, row: "".join(f"<{tag}>{esc(str(v))}</{tag}>" for v in row)
    body = "".join(f"<tr>{cells('td', r)}</tr>" for r in rows)
    return f'<div class="map"><table><tr>{cells("th", head)}</tr>{body}</table></div>'

CSS = """body{font:16px/1.5 system-ui,sans-serif;max-width:60rem;margin:auto;padding:1rem;color:#17202a;background:#fff}
.map{overflow-x:auto}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd;padding:.4rem;text-align:left}
line{stroke:#667;stroke-width:1.5}rect{stroke-width:1.5}text{font-size:13px}.s{font-size:11px}
.node rect{fill:#eef2f7;stroke:#456}.data rect{fill:#fdecea;stroke:#b03a2e}
.gone rect{fill:#fff;stroke:#999;stroke-dasharray:4}.gone text{fill:#666}
.big{font-size:1.4rem;font-weight:700}"""

def render(model, result, written, label):
    before = paths(result["reach"])
    top = result["top_three"]
    after = paths(reach(apply_fixes(model, top["ids"]), result["start"]))
    e = result["exposure"]
    actions = "".join(f"<li>{esc(a['fix_id'])}: {esc(a['text'])}</li>" for a in written["actions"])
    unknown = ", ".join(f"{u['id']}.{u['field']}" for u in result["unknowns"]) or "none"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Blast radius: {esc(result['start'])}</title><style>{CSS}</style></head><body>
<p>builderAnts reference build. Synthetic data only.</p>
<h1>Blast radius if {esc(result['start'])} is compromised</h1>
<p class="big">{e['personal_records']:,} personal records reachable &rarr; {top['after']['personal_records']:,}
after the top three fixes</p>
<p>The same person may be counted more than once. Stores of unknown size:
{esc(', '.join(e['unknown_size_stores']) or 'none')}.</p>
<h2>{esc(label)}</h2><p>{esc(written['summary'])}</p><ul>{actions}</ul>
<h2>Before</h2>{draw(model, before, before, "Reachable before fixes")}
<h2>After {esc(', '.join(top['ids']))}</h2>{draw(model, before, after, "Reachable after fixes")}
<p>Maps show one shortest path to each item.</p>
<h2>Ranked fixes</h2>
{table(["Rank", "Fix", "What it does", "Effort", "Records removed on its own"],
       [[n, f["id"], f["description"], f["effort"], f"{f['reduction']:,}"] for n, f in enumerate(result["fixes"], 1)])}
<h2>Findings</h2>
{table(["ID", "Rule", "Subject", "Finding"], [[f["id"], f["rule"], f["subject"], f["title"]] for f in result["findings"]])}
<h2>Limits</h2><p>Unknown values treated as risk: {esc(unknown)}. Ruleset {esc(result['ruleset_version'])}.
This is a simplified model and triage evidence only. It is not assurance, compliance certification or a
penetration test.</p></body></html>"""
