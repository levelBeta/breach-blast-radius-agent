import argparse, json, sys
from datetime import datetime, timezone
from pathlib import Path
from . import audit
from .engine import analyse
from .model import InputError, load
from .netsample import Sampler
from .report import render
from .summary import TEMPLATE_LABEL, facts, summarise

def show(model, r):
    e = r["exposure"]
    print(f"Start: {r['start']}\nReachable personal records: {e['personal_records']:,}"
          " (the same person may be counted more than once)")
    print(f"Stores of unknown size: {', '.join(e['unknown_size_stores']) or 'none'}")
    print("\nReachable data stores and shortest paths")
    for i in e["stores"]:
        s = model["data_stores"][i]
        path = " -> ".join(f"{x['node']} [{x['via']}]" for x in r["reach"]["stores"][i]["path"])
        cats = s["data_categories"] if s["data_categories"] == "unknown" else ", ".join(s["data_categories"])
        print(f"  {i}: records {s['record_count']}; {cats}\n    {path}")
    print("\nOnward movement")
    for x in r["reach"]["movement"]:
        print(f"  {x['edge']}: {x['reason']}")
    print("\nFindings")
    for f in r["findings"]:
        print(f"  {f['id']} {f['rule']} {f['subject']}: {f['title']} {json.dumps(f['evidence'])}")
    print("\nFixes, ranked")
    for n, f in enumerate(r["fixes"], 1):
        print(f"  {n}. {f['id']} ({f['effort']}) reduces {f['reduction']:,}: {f['description']}")
    t = r["top_three"]
    print(f"\nTop three together ({', '.join(t['ids'])}): reduces {t['reduction']:,}, "
          f"leaves {t['after']['personal_records']:,}")
    print(f"Unknown values treated as risk: {len(r['unknowns'])}")
    for u in r["unknowns"]:
        print(f"  {u['id']}.{u['field']}")

def main():
    if sys.argv[1:2] == ["verify"]:
        p = argparse.ArgumentParser(prog="blast verify")
        p.add_argument("--log", default="logs/audit.jsonl")
        p.add_argument("--expect", help="latest hash you kept separately")
        a = p.parse_args(sys.argv[2:])
        ok, message = audit.verify(a.log, a.expect)
        print(("OK: " if ok else "FAILED: ") + message)
        sys.exit(0 if ok else 1)
    p = argparse.ArgumentParser(prog="blast", description="Breach Blast Radius Agent (defensive, synthetic data).")
    p.add_argument("--start", required=True, help="compromised account or system ID")
    p.add_argument("--data", default="data")
    p.add_argument("--model", help="local Ollama model, e.g. qwen2.5:7b (off if omitted)")
    p.add_argument("--log", default="logs/audit.jsonl")
    p.add_argument("--report", help="write an HTML report to this file")
    a = p.parse_args()
    try:
        with Sampler() as sampler:
            hashes = audit.file_hashes(a.data)
            model = load(a.data)
            result = analyse(model, a.start)
            data = facts(model, result)
            written = summarise(data, a.model)
        show(model, result)
        label = {"model": f"MODEL SUMMARY ({a.model}, checked by code; review before use)",
                 "fallback": TEMPLATE_LABEL + " - model output not accepted",
                 "off": TEMPLATE_LABEL}[written["source"]]
        print(f"\n{label}\n{written['summary']}")
        for action in written["actions"]:
            print(f"  {action['fix_id']}: {action['text']}")
        for n, reasons in enumerate(written["rejections"], 1):
            print(f"  attempt {n} rejected: {'; '.join(x for x in reasons if not x.startswith('rejected text'))}")
        if a.report:
            out = Path(a.report)
            if out.suffix.lower() != ".html":
                raise ValueError("--report must end in .html")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(render(model, result, written, label), encoding="utf-8")
            print(f"\nReport written: {out}")
        net = sampler.report()
        print("\nTCP sampling")
        if net["supported"]:
            print(f"  {net['samples']} samples, {net['failed_samples']} failed, "
                  f"{len(net['non_local'])} non-local connections observed")
            for row in net["connections"]:
                print("  " + "  ".join(row))
            print("  Sampling can miss short connections and does not cover UDP or DNS.")
        else:
            print("  not supported on this system")
        latest = audit.append(a.log, {
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "input_hashes": hashes, "ruleset_version": result["ruleset_version"],
            "start": a.start, "results": {k: result[k] for k in ("exposure", "findings", "fixes", "top_three")},
            "summary_source": written["source"], "model": a.model, "rejections": written["rejections"],
            "summary": {"summary": written["summary"], "actions": written["actions"]}, "network": net})
        print(f"\nAudit hash (keep a copy somewhere else): {latest}")
    except (InputError, ValueError, OSError) as error:
        sys.exit(f"Error: {error}")
    print("Triage evidence only. Not assurance, certification or a penetration test.")

main()
