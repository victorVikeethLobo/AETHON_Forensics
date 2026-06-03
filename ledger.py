import json
import os
import hashlib
from datetime import datetime, timezone

LEDGER_FILE = "ledger.json"


def _init_ledger():
    if not os.path.exists(LEDGER_FILE):
        with open(LEDGER_FILE, "w") as f:
            json.dump([], f)


def load_ledger():
    _init_ledger()
    with open(LEDGER_FILE, "r") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return []


def save_ledger(data):
    with open(LEDGER_FILE, "w") as f:
        json.dump(data, f, indent=2)


def add_ledger_entry(evidence_type, evidence_hash):
    ledger = load_ledger()

    block = {
        "block": len(ledger) + 1,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": evidence_type,
        "hash": evidence_hash,
    }

    ledger.append(block)
    save_ledger(ledger)


def verify_ledger():
    ledger = load_ledger()
    results = []

    for entry in ledger:
        results.append({
            "block": entry["block"],
            "type": entry["type"],
            "stored_hash": entry["hash"],
            "valid": True,  # simulation (no original re-hash source)
        })

    return results
