import hashlib
import json
from datetime import datetime


def compute_sha256(data: dict) -> str:
    serialized = json.dumps(data, sort_keys=True).encode()
    return hashlib.sha256(serialized).hexdigest()


def create_evidence_block(evidence_type: str, data: dict):
    return {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "type": evidence_type,
        "data": data,
        "hash": compute_sha256(data)
    }
