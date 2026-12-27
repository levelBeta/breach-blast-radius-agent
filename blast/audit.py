"""Append-only JSONL log with a SHA-256 hash chain."""
import hashlib, json
from pathlib import Path

ZERO = "0" * 64

def digest(record):
    return hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def file_hashes(folder):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(Path(folder).glob("*.json"))}

def verify(path, expect=None):
    """Return (ok, message)."""
    previous, count = ZERO, 0
    try:
        for count, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
            record = json.loads(line)
            stored = record.pop("hash")
            if record["prev_hash"] != previous or record["seq"] != count or digest(record) != stored:
                return False, f"chain broken at line {count}"
            previous = stored
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False, f"log unreadable at or after line {count}"
    if expect and expect != previous:
        return False, "latest hash does not match the one you kept"
    note = "" if expect else " (without your saved hash, a rewritten or shortened log can still pass)"
    return True, f"{count} records consistent; latest hash {previous}{note}"

def append(path, entry):
    path = Path(path)
    previous, seq = ZERO, 1
    if path.exists():
        ok, message = verify(path)
        if not ok:
            raise ValueError(f"audit log not appended: {message}")
        lines = path.read_text(encoding="utf-8").splitlines()
        if lines:
            previous, seq = json.loads(lines[-1])["hash"], len(lines) + 1
    record = {**entry, "seq": seq, "prev_hash": previous}
    record["hash"] = digest(record)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
    return record["hash"]
