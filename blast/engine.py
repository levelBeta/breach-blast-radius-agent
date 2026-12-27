"""Deterministic core: reachability, findings and fix ranking. No model, no network."""
import copy
from collections import deque
from datetime import date

RULESET_VERSION = "1.0.0"
SENSITIVE = {"personal", "financial", "health", "credential"}
EFFORT = {"low": 0, "medium": 1, "high": 2}
UNUSED_DAYS = 90

def personal(store):
    """Unmasked personal data. Unknown counts as risk."""
    return store["contains_personal_information"] is not False and store["masked"] is not True

def mfa_blocks(account, source):
    return (account["type"] in ("person", "supplier") and account["mfa_enabled"] is True
            and source["role"] != "identity_provider")

def reach(m, start):
    """Breadth-first search over controlled nodes, so first path found is shortest. Handles cycles."""
    systems, stores, accounts = m["systems"], m["data_stores"], m["accounts"]
    if start not in systems and start not in accounts:
        raise ValueError("start must be an account or system ID")
    result = {"start": start, "systems": {}, "stores": {}, "accounts": {}, "movement": []}
    if accounts.get(start, {}).get("disabled"):
        return result
    queue, controlled = deque(), set()

    def take(node, path):
        if node not in controlled:
            controlled.add(node)
            queue.append((node, path))
            result["systems" if node in systems else "accounts"][node] = {"controlled": True, "path": path}

    take(start, [{"node": start, "via": "start"}])
    edges = sorted(m["access_edges"].values(), key=lambda e: e["id"])
    while queue:
        node, path = queue.popleft()
        steps = [(e["to"], e["id"], e) for e in edges if e["from"] == node]
        if node in systems:
            steps += [(s, "hosted", None) for s in sorted(stores) if stores[s]["system"] == node]
        for target, via, edge in steps:
            onward = path + [{"node": target, "via": via}]
            if target in stores:
                result["stores"].setdefault(target, {"path": onward})
            elif target in accounts:
                account = accounts[target]
                if not account.get("disabled") and not mfa_blocks(account, systems[node]) and target not in controlled:
                    result["movement"].append({"edge": via, "reason": "account can be taken over"})
                    take(target, onward)
            else:
                reason = None
                if edge["permission"] in ("admin", "unknown"):
                    reason = "admin permission"
                elif edge["path"] in ("network", "unknown") and systems[target]["patch_status"] != "patched":
                    reason = "network path to a system not confirmed patched"
                if reason and target not in controlled:
                    result["movement"].append({"edge": via, "reason": reason})
                    take(target, onward)
                else:
                    result["systems"].setdefault(target, {"controlled": False, "path": onward})
    return result

def exposure(m, reached):
    ids = sorted(reached["stores"])
    risky = [i for i in ids if personal(m["data_stores"][i])]
    cats = set()
    for i in ids:
        c = m["data_stores"][i]["data_categories"]
        cats.update(["unknown"] if c == "unknown" else c)
    counts = [m["data_stores"][i]["record_count"] for i in risky]
    return {"stores": ids, "categories": sorted(cats),
            "personal_records": sum(c for c in counts if c != "unknown"),
            "unknown_size_stores": [i for i in risky if m["data_stores"][i]["record_count"] == "unknown"]}

def r01(m):
    for s in m["data_stores"].values():
        env = m["systems"][s["system"]]["environment"]
        if env != "production" and personal(s):
            yield s["id"], {"system": s["system"], "environment": env, "masked": s["masked"]}

def r02(m):
    for s in m["data_stores"].values():
        age, limit = s["oldest_record_age_days"], s["retention_limit_days"]
        if "unknown" in (age, limit) or age > limit:
            yield s["id"], {"oldest_record_age_days": age, "retention_limit_days": limit}

def r03(m):
    for a in m["accounts"].values():
        if not a.get("disabled") and a["type"] != "service" and a["mfa_enabled"] is not True:
            yield a["id"], {"type": a["type"], "mfa_enabled": a["mfa_enabled"]}

def r04(m):
    for a in m["accounts"].values():
        admin = sorted(e["id"] for e in m["access_edges"].values()
                       if e["from"] == a["id"] and e["permission"] in ("admin", "unknown"))
        if not admin or a.get("disabled"):
            continue
        last = a["last_used"]
        if last == "unknown" or (date.fromisoformat(m["as_of"]) - date.fromisoformat(last)).days > UNUSED_DAYS:
            yield a["id"], {"last_used": last, "admin_edges": admin}

def r05(m):
    for s in m["systems"].values():
        if s["internet_exposed"] is not False and s["patch_status"] != "patched":
            yield s["id"], {"internet_exposed": s["internet_exposed"], "patch_status": s["patch_status"],
                            "advisory_id": s["advisory_id"]}

def r06(m):
    for s in m["data_stores"].values():
        cats = s["data_categories"]
        sensitive = (cats == "unknown" or bool(SENSITIVE & set(cats))
                     or s["contains_personal_information"] is not False)
        if sensitive and s["encrypted"] is not True:
            yield s["id"], {"encrypted": s["encrypted"], "data_categories": cats}

def r07(m):
    for a in m["accounts"].values():
        if a["type"] in ("supplier", "unknown") and not a.get("disabled"):
            for store, hit in sorted(reach(m, a["id"])["stores"].items()):
                if personal(m["data_stores"][store]):
                    yield a["id"], {"data_store": store, "path": [p["node"] for p in hit["path"]]}

RULES = {
    "R01": ("Unmasked personal data in test", r01), "R02": ("Data kept past retention limit", r02),
    "R03": ("Missing MFA", r03), "R04": ("Unused privileged account", r04),
    "R05": ("Internet-facing and unpatched", r05), "R06": ("Unencrypted sensitive data", r06),
    "R07": ("Supplier path to personal data", r07),
}

def findings(m):
    out = []
    for rule, (title, check) in sorted(RULES.items()):
        for subject, evidence in sorted(check(m), key=lambda x: (x[0], str(x[1]))):
            out.append({"id": f"F-{len(out) + 1:03d}", "rule": rule, "title": title,
                        "subject": subject, "evidence": evidence})
    return out

def apply_fixes(m, fix_ids):
    """Return a changed copy. The original model is never altered."""
    new = copy.deepcopy(m)
    for fix_id in fix_ids:
        for c in m["fixes"][fix_id]["changes"]:
            if c["op"] == "set":
                for kind in ("systems", "data_stores", "accounts"):
                    if c["target"] in new[kind]:
                        new[kind][c["target"]][c["field"]] = c["value"]
            elif c["op"] == "disable_account":
                new["accounts"][c["account"]]["disabled"] = True
            elif c["op"] == "remove_edge":
                new["access_edges"].pop(c["edge"], None)
            elif c["edge"] in new["access_edges"]:
                new["access_edges"][c["edge"]]["permission"] = c["value"]
    return new

def analyse(m, start):
    reached = reach(m, start)
    before = exposure(m, reached)

    def outcome(fix_ids):
        changed = apply_fixes(m, fix_ids)
        after = exposure(changed, reach(changed, start))
        return {"after": after, "reduction": before["personal_records"] - after["personal_records"]}

    ranked = [{"id": f["id"], "description": f["description"], "effort": f["effort"], **outcome([f["id"]])}
              for f in m["fixes"].values()]
    ranked.sort(key=lambda r: (len(r["after"]["unknown_size_stores"]), -r["reduction"],
                               EFFORT[r["effort"]], r["id"]))
    top = [r["id"] for r in ranked[:3]]
    return {"ruleset_version": RULESET_VERSION, "start": start, "exposure": before, "reach": reached,
            "findings": findings(m), "fixes": ranked, "top_three": {"ids": top, **outcome(top)},
            "unknowns": m["unknowns"]}
