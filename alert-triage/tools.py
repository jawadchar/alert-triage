import json
import os
import re
import requests
from pathlib import Path
from azure.identity import DefaultAzureCredential

WORKSPACE_ID = os.getenv("SENTINEL_WORKSPACE_ID")
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY")
VT_KEY = os.getenv("VIRUSTOTAL_API_KEY")

_credential = DefaultAzureCredential()
_mitre_cache_path = Path(__file__).parent / ".mitre_cache.json"


def _get_token(scope: str) -> str:
    return _credential.get_token(scope).token


# --------------------------------------------------------------------------- #
# Log Analytics                                                                #
# --------------------------------------------------------------------------- #

def run_kql_query(query: str) -> dict:
    token = _get_token("https://api.loganalytics.io/.default")
    resp = requests.post(
        f"https://api.loganalytics.io/v1/workspaces/{WORKSPACE_ID}/query",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        json={"query": query},
        timeout=30,
    )
    resp.raise_for_status()
    data = resp.json()

    # Flatten tables into list-of-dicts for readability
    results = []
    for table in data.get("tables", []):
        cols = [c["name"] for c in table["columns"]]
        for row in table["rows"]:
            results.append(dict(zip(cols, row)))
    return {"rows": results, "row_count": len(results)}


# --------------------------------------------------------------------------- #
# Threat intel                                                                 #
# --------------------------------------------------------------------------- #

def enrich_ip(ip_address: str) -> dict:
    resp = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
        params={"ipAddress": ip_address, "maxAgeInDays": 90, "verbose": True},
        timeout=15,
    )
    resp.raise_for_status()
    return resp.json().get("data", {})


def enrich_hash(file_hash: str) -> dict:
    resp = requests.get(
        f"https://www.virustotal.com/api/v3/files/{file_hash}",
        headers={"x-apikey": VT_KEY},
        timeout=15,
    )
    if resp.status_code == 404:
        return {"found": False, "hash": file_hash}
    resp.raise_for_status()
    attrs = resp.json().get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {
        "found": True,
        "name": attrs.get("meaningful_name", "unknown"),
        "type": attrs.get("type_description", "unknown"),
        "sha256": attrs.get("sha256", ""),
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "first_seen": attrs.get("first_submission_date"),
        "last_analysis": attrs.get("last_analysis_date"),
    }


# --------------------------------------------------------------------------- #
# MITRE ATT&CK                                                                 #
# --------------------------------------------------------------------------- #

def _load_mitre_index() -> dict:
    if _mitre_cache_path.exists():
        return json.loads(_mitre_cache_path.read_text())

    print("  [mitre] Downloading ATT&CK dataset (one-time)...")
    resp = requests.get(
        "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
        timeout=60,
    )
    resp.raise_for_status()
    raw = resp.json()

    index = {}
    for obj in raw.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked"):
            continue
        ext_refs = obj.get("external_references", [])
        tid = next((r["external_id"] for r in ext_refs if r.get("source_name") == "mitre-attack"), None)
        if not tid:
            continue
        tactics = [p["phase_name"].replace("-", " ").title() for p in obj.get("kill_chain_phases", [])]
        desc = obj.get("description", "")
        # Strip markdown links for readability
        desc = re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', desc)
        index[tid.upper()] = {
            "name": obj.get("name", ""),
            "tactics": tactics,
            "description": desc[:600],
            "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"
        }

    _mitre_cache_path.write_text(json.dumps(index))
    print(f"  [mitre] Cached {len(index)} techniques.")
    return index


def lookup_mitre_technique(technique_id: str) -> dict:
    tid = technique_id.upper().strip()
    index = _load_mitre_index()
    result = index.get(tid)
    if result:
        return {"technique_id": tid, **result}
    return {"technique_id": tid, "error": f"Technique {tid} not found in ATT&CK dataset"}
