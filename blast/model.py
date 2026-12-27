"""Load and validate the five input files. Missing values become "unknown" (treated as risk)."""
import json, re
from datetime import date
from pathlib import Path

SCHEMA_VERSION = "1.0"
UNKNOWN = "unknown"
MAX_BYTES = 2_000_000

class InputError(Exception):
    pass

def text(v): return isinstance(v, str) and 0 < len(v) <= 300
def flag(v): return isinstance(v, bool)
def count(v): return type(v) is int and v >= 0
def one_of(*opts): return lambda v: isinstance(v, str) and v in opts
def advisory(v): return v is None or (isinstance(v, str) and bool(re.fullmatch(r"FICT-ADV-\d{4}", v)))
def day(v):
    try:
        return bool(date.fromisoformat(v))
    except (TypeError, ValueError):
        return False
def categories(v): return isinstance(v, list) and all(text(x) for x in v)

FIELDS = {
    "systems": {"name": text, "role": one_of("application", "database", "warehouse", "identity_provider",
                "file_share", "backup", "support_desk"), "environment": one_of("production", "test"),
                "internet_exposed": flag, "patch_status": one_of("patched", "unpatched"),
                "advisory_id": advisory, "owner": text, "supplier_managed": flag},
    "data_stores": {"system": text, "data_categories": categories, "record_count": count,
                    "contains_personal_information": flag, "encrypted": flag, "masked": flag,
                    "retention_limit_days": count, "oldest_record_age_days": count},
    "accounts": {"type": one_of("person", "service", "supplier"), "mfa_enabled": flag, "last_used": day},
    "access_edges": {"from": text, "to": text, "permission": one_of("read", "write", "admin"),
                     "path": one_of("network", "identity")},
    "fixes": {"description": text, "effort": one_of("low", "medium", "high"), "changes": None},
}
REQUIRED = {"data_stores": ["system"], "access_edges": ["from", "to"],
            "fixes": ["description", "effort", "changes"]}
OPS = {"set": {"target", "field", "value"}, "remove_edge": {"edge"},
       "set_permission": {"edge", "value"}, "disable_account": {"account"}}
SETTABLE = {"systems": ["internet_exposed", "patch_status"],
            "data_stores": ["record_count", "encrypted", "masked", "oldest_record_age_days"],
            "accounts": ["mfa_enabled"]}

def need(ok, message):
    if not ok:
        raise InputError(message)

def build(docs):
    """docs: {kind: parsed JSON document}. Returns the validated model."""
    model, seen = {"unknowns": []}, set()
    for kind, fields in FIELDS.items():
        doc = docs.get(kind)
        need(isinstance(doc, dict), f"{kind}: expected a JSON object")
        need(doc.get("schema_version") == SCHEMA_VERSION, f"{kind}: schema_version must be {SCHEMA_VERSION}")
        need(isinstance(doc.get("items"), list), f"{kind}: 'items' must be a list")
        table = model[kind] = {}
        for raw in doc["items"]:
            need(isinstance(raw, dict), f"{kind}: every item must be an object")
            ident = raw.get("id")
            need(isinstance(ident, str) and re.fullmatch(r"[A-Z]{1,6}-[A-Z0-9-]{1,20}", ident),
                 f"{kind}: bad or missing id")
            need(ident not in seen, f"duplicate id {ident}")
            seen.add(ident)
            extra = set(raw) - set(fields) - {"id"}
            need(not extra, f"{ident}: unexpected fields {sorted(extra)}")
            for name in REQUIRED.get(kind, []):
                need(raw.get(name) not in (None, UNKNOWN), f"{ident}: '{name}' is required")
            item = {"id": ident}
            for name, check in fields.items():
                value = raw.get(name, UNKNOWN)
                if value is None and name != "advisory_id":
                    value = UNKNOWN
                if value == UNKNOWN:
                    model["unknowns"].append({"id": ident, "field": name})
                else:
                    need(check is None or check(value), f"{ident}: invalid value for '{name}'")
                item[name] = value
            table[ident] = item
    as_of = docs["systems"].get("as_of")
    need(day(as_of), "systems: 'as_of' must be a date (YYYY-MM-DD)")
    model["as_of"] = as_of
    _references(model)
    return model

def _references(m):
    for s in m["data_stores"].values():
        need(s["system"] in m["systems"], f"{s['id']}: unknown system")
    for e in m["access_edges"].values():
        a, b = e["from"], e["to"]
        ok = (a in m["accounts"] and (b in m["systems"] or b in m["data_stores"])) or (
              a in m["systems"] and (b in m["systems"] or b in m["data_stores"] or b in m["accounts"]))
        need(ok, f"{e['id']}: invalid 'from' or 'to'")
    for fix in m["fixes"].values():
        need(isinstance(fix["changes"], list) and fix["changes"], f"{fix['id']}: changes must be a non-empty list")
        for c in fix["changes"]:
            op = c.get("op") if isinstance(c, dict) else None
            need(op in OPS and set(c) == OPS[op] | {"op"}, f"{fix['id']}: invalid change")
            if op == "set":
                kind = next((k for k in SETTABLE if c["target"] in m[k]), None)
                need(kind and c["field"] in SETTABLE[kind] and FIELDS[kind][c["field"]](c["value"]),
                     f"{fix['id']}: invalid 'set'")
            elif op == "disable_account":
                need(c["account"] in m["accounts"], f"{fix['id']}: unknown account")
            else:
                need(c["edge"] in m["access_edges"], f"{fix['id']}: unknown edge")
                if op == "set_permission":
                    need(c["value"] in ("read", "write", "admin"), f"{fix['id']}: invalid permission")

def load(folder):
    docs = {}
    for kind in FIELDS:
        path = Path(folder) / f"{kind}.json"
        try:
            need(path.stat().st_size <= MAX_BYTES, f"{path.name}: file too large")
            docs[kind] = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError) as error:
            raise InputError(f"{path.name}: cannot read ({type(error).__name__})")
    return build(docs)
