"""Expected answers are worked out by hand from the tiny model below."""
import ast, copy, unittest
from pathlib import Path
from blast import engine
from blast.model import InputError, build, load

ROOT = Path(__file__).resolve().parent.parent

def doc(items, **extra):
    return {"schema_version": "1.0", "items": items, **extra}

def system(i, role="application", env="production", exposed=False, patch="patched"):
    return {"id": i, "name": i, "role": role, "environment": env, "internet_exposed": exposed,
            "patch_status": patch, "advisory_id": None, "owner": "team", "supplier_managed": False}

def store(i, host, count, **changes):
    return {"id": i, "system": host, "data_categories": ["personal"], "record_count": count,
            "contains_personal_information": True, "encrypted": True, "masked": False,
            "retention_limit_days": 100, "oldest_record_age_days": 100, **changes}

def edge(i, a, b, permission="admin", path="identity"):
    return {"id": i, "from": a, "to": b, "permission": permission, "path": path}

def docs():
    """ACC-A -> SYS-A -> SVC-B -> SYS-B (cycle back to SYS-A). SYS-C is read-only."""
    return {
        "systems": doc([system("SYS-A"), system("SYS-B", env="test"), system("SYS-C")], as_of="2026-12-01"),
        "data_stores": doc([store("DS-A", "SYS-A", 10), store("DS-B", "SYS-B", 200),
                            store("DS-C", "SYS-C", 5000)]),
        "accounts": doc([{"id": "ACC-A", "type": "person", "mfa_enabled": True, "last_used": "2026-11-30"},
                         {"id": "SVC-B", "type": "service", "mfa_enabled": False, "last_used": "2026-11-30"}]),
        "access_edges": doc([edge("E-1", "ACC-A", "SYS-A"), edge("E-2", "SYS-A", "SVC-B", "read"),
                             edge("E-3", "SVC-B", "SYS-B"), edge("E-4", "SYS-B", "SYS-A"),
                             edge("E-5", "SYS-A", "SYS-C", "read")]),
        "fixes": doc([
            {"id": "FIX-1", "description": "mask", "effort": "high",
             "changes": [{"op": "set", "target": "DS-B", "field": "masked", "value": True}]},
            {"id": "FIX-2", "description": "cut", "effort": "low",
             "changes": [{"op": "remove_edge", "edge": "E-2"}]},
            {"id": "FIX-3", "description": "nothing", "effort": "low",
             "changes": [{"op": "set", "target": "DS-C", "field": "encrypted", "value": True}]}]),
    }

def subjects(model, rule):
    return [f["subject"] for f in engine.findings(model) if f["rule"] == rule]

class Reachability(unittest.TestCase):
    def test_reach_cycle_and_read_only(self):
        r = engine.reach(build(docs()), "ACC-A")
        self.assertEqual(sorted(r["stores"]), ["DS-A", "DS-B"])
        self.assertFalse(r["systems"]["SYS-C"]["controlled"])
        self.assertEqual([p["node"] for p in r["stores"]["DS-B"]["path"]],
                         ["ACC-A", "SYS-A", "SVC-B", "SYS-B", "DS-B"])

    def test_unpatched_network_path_gives_control(self):
        d = docs()
        d["systems"]["items"][2]["patch_status"] = "unpatched"
        d["access_edges"]["items"][4]["path"] = "network"
        self.assertIn("DS-C", engine.reach(build(d), "ACC-A")["stores"])

    def test_mfa_and_identity_provider(self):
        d = docs()
        d["accounts"]["items"][1].update(type="person", mfa_enabled=True)
        self.assertEqual(sorted(engine.reach(build(d), "ACC-A")["stores"]), ["DS-A"])
        d["systems"]["items"][0]["role"] = "identity_provider"
        self.assertIn("DS-B", engine.reach(build(d), "ACC-A")["stores"])

    def test_bad_start(self):
        with self.assertRaises(ValueError):
            engine.reach(build(docs()), "DS-A")

# rule: (file, item index, field, value that must trigger, expected subject)
CASES = {
    "R01": ("data_stores", 1, "masked", False, "DS-B"),
    "R02": ("data_stores", 0, "oldest_record_age_days", 101, "DS-A"),
    "R03": ("accounts", 0, "mfa_enabled", False, "ACC-A"),
    "R04": ("accounts", 0, "last_used", "2026-09-01", "ACC-A"),
    "R05": ("systems", 0, "patch_status", "unpatched", "SYS-A"),
    "R06": ("data_stores", 0, "encrypted", False, "DS-A"),
    "R07": ("accounts", 0, "type", "supplier", "ACC-A"),
}

def rule_failures():
    failed = []
    for rule, (kind, index, field, bad, subject) in CASES.items():
        positive, negative = docs(), docs()
        positive[kind]["items"][index][field] = bad
        if rule == "R05":
            positive["systems"]["items"][0]["internet_exposed"] = True
        if rule == "R01":  # the base model is already unmasked test data
            negative["data_stores"]["items"][1]["masked"] = True
        if subject not in subjects(build(positive), rule) or subject in subjects(build(negative), rule):
            failed.append(rule)
    return failed

class Rules(unittest.TestCase):
    def test_each_rule_positive_and_negative(self):
        self.assertEqual(rule_failures(), [])

    def test_deliberately_broken_rule_is_caught(self):
        original = engine.RULES["R02"]
        def broken(m):  # wrong on purpose: >= instead of >
            for s in m["data_stores"].values():
                if s["oldest_record_age_days"] >= s["retention_limit_days"]:
                    yield s["id"], {}
        engine.RULES["R02"] = ("broken", broken)
        try:
            self.assertEqual(rule_failures(), ["R02"])
        finally:
            engine.RULES["R02"] = original

class Fixes(unittest.TestCase):
    def test_ranking_and_combined(self):
        m = build(docs())
        untouched = copy.deepcopy(m)
        r = engine.analyse(m, "ACC-A")
        self.assertEqual(r["exposure"]["personal_records"], 210)
        # FIX-1 and FIX-2 both remove 200; lower effort wins.
        self.assertEqual([(f["id"], f["reduction"]) for f in r["fixes"]],
                         [("FIX-2", 200), ("FIX-1", 200), ("FIX-3", 0)])
        self.assertEqual(r["top_three"]["reduction"], 200)  # not 400
        self.assertEqual(m, untouched)

    def test_unknown_count_is_not_zero(self):
        d = docs()
        d["data_stores"]["items"][1]["record_count"] = "unknown"
        r = engine.analyse(build(d), "ACC-A")
        self.assertEqual(r["exposure"]["unknown_size_stores"], ["DS-B"])
        self.assertIn({"id": "DS-B", "field": "record_count"}, r["unknowns"])

class Validation(unittest.TestCase):
    def rejects(self, change):
        d = docs()
        change(d)
        with self.assertRaises(InputError):
            build(d)

    def test_invalid_input(self):
        self.rejects(lambda d: d["systems"].update(schema_version="9"))
        self.rejects(lambda d: d["data_stores"]["items"][0].update(system="SYS-X"))
        self.rejects(lambda d: d["data_stores"]["items"][0].update(record_count=-1))
        self.rejects(lambda d: d["data_stores"]["items"][0].update(masked=1))
        self.rejects(lambda d: d["accounts"]["items"][0].update(mfa_enbaled=True))
        self.rejects(lambda d: d["accounts"]["items"].append(dict(d["accounts"]["items"][0])))
        self.rejects(lambda d: d["fixes"]["items"][0]["changes"][0].update(field="system"))

class Scenario(unittest.TestCase):
    def test_shipped_data_loads_with_planted_weaknesses(self):
        m = load(ROOT / "data")
        self.assertEqual((len(m["systems"]), len(m["accounts"])), (15, 20))
        for rule, subject in [("R01", "DS-TEST"), ("R02", "DS-TEST"), ("R03", "ACC-SUPPLIER"),
                              ("R04", "ACC-OLDADMIN"), ("R05", "SYS-WEB"), ("R07", "ACC-SUPPLIER")]:
            self.assertIn(subject, subjects(m, rule))

class Safety(unittest.TestCase):
    def test_core_imports_only_allowed_modules(self):
        allowed = {"collections", "copy", "datetime", "json", "pathlib", "re"}
        for name in ("model.py", "engine.py"):
            for node in ast.walk(ast.parse((ROOT / "blast" / name).read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    self.assertTrue({a.name for a in node.names} <= allowed, name)
                if isinstance(node, ast.ImportFrom):
                    self.assertIn(node.module, allowed, name)

if __name__ == "__main__":
    unittest.main()
