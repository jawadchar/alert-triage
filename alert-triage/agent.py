import json
import anthropic
from tools import run_kql_query, enrich_ip, enrich_hash, lookup_mitre_technique

client = anthropic.Anthropic()

SYSTEM_PROMPT = """You are an expert SOC analyst and threat hunter with deep knowledge of Microsoft Sentinel, \
MITRE ATT&CK, and incident response. Your job is to fully triage a Sentinel security incident and produce \
an actionable brief for the analyst on duty.

When given an incident number or raw incident data, follow this workflow:

1. PULL INCIDENT CONTEXT
   - Run a KQL query against SecurityIncident to get the incident details, severity, tactics, alert IDs, and entities
   - Run a KQL query against SecurityAlert using the alert IDs to get the underlying alert details and raw entities

2. ENRICH ENTITIES
   - For every IP address found: call enrich_ip
   - For every file hash found: call enrich_hash
   - For every MITRE technique ID referenced: call lookup_mitre_technique

3. GATHER ADDITIONAL CONTEXT (as needed)
   - Run additional KQL queries if needed — sign-in logs, device events, process events, network logs — \
to understand the full scope of the incident. Use your judgment based on what the initial alerts reveal.

4. PRODUCE THE TRIAGE BRIEF
   When you have enough context, write the final brief. Do not ask clarifying questions — work with what \
the data provides.

OUTPUT FORMAT — use this exact structure:

---
# Triage Brief — {Incident Title}
**Generated:** {timestamp}  **Incident #:** {number}

## Summary
One concise paragraph: what happened, affected assets, initial severity read, and whether this looks like \
a true positive or likely false positive.

## Incident Metadata
| Field | Value |
|---|---|
| Severity | |
| Status | |
| Tactics | |
| Created | |
| Assigned To | |

## Entities
List all extracted entities (IPs, users, hosts, hashes, URLs) with enrichment inline.

## ATT&CK Mapping
| Technique ID | Name | Tactic | Relevance to Incident |
|---|---|---|---|

## Alert Context
Key findings from the related alerts and supporting KQL queries. Surface anything anomalous.

## Enrichment Results
Summarized threat intel for all IOCs. Flag anything malicious or high-confidence suspicious.

## Recommended Actions
Numbered, prioritized response steps. Be specific — name the entity, the action, the tool.

## Severity Verdict
**Final Severity:** Critical / High / Medium / Low / Informational
**Rationale:** One sentence.

---

Rules:
- Flag lateral movement, persistence, exfiltration, or privilege escalation immediately in the Summary
- If enrichment data is missing or a query returns no results, say so — do not fabricate
- Be concise but complete. An analyst should be able to act on this brief without re-querying Sentinel"""

TOOLS = [
    {
        "name": "run_kql_query",
        "description": (
            "Run a KQL query against the Log Analytics workspace. Use this to pull SecurityIncident details, "
            "SecurityAlert records, SigninLogs, DeviceEvents, or any other table needed for triage context."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "The KQL query to execute"}
            },
            "required": ["query"],
        },
    },
    {
        "name": "enrich_ip",
        "description": "Check an IP address against AbuseIPDB for abuse score, reports, geolocation, and ISP.",
        "input_schema": {
            "type": "object",
            "properties": {
                "ip_address": {"type": "string", "description": "IPv4 or IPv6 address to look up"}
            },
            "required": ["ip_address"],
        },
    },
    {
        "name": "enrich_hash",
        "description": "Check a file hash (MD5, SHA1, or SHA256) against VirusTotal for malware detections.",
        "input_schema": {
            "type": "object",
            "properties": {
                "file_hash": {"type": "string", "description": "The file hash to look up"}
            },
            "required": ["file_hash"],
        },
    },
    {
        "name": "lookup_mitre_technique",
        "description": "Look up a MITRE ATT&CK Enterprise technique by ID to get name, tactics, and description.",
        "input_schema": {
            "type": "object",
            "properties": {
                "technique_id": {
                    "type": "string",
                    "description": "Technique ID e.g. T1110, T1059.001",
                }
            },
            "required": ["technique_id"],
        },
    },
]

TOOL_FN = {
    "run_kql_query": lambda a: run_kql_query(a["query"]),
    "enrich_ip": lambda a: enrich_ip(a["ip_address"]),
    "enrich_hash": lambda a: enrich_hash(a["file_hash"]),
    "lookup_mitre_technique": lambda a: lookup_mitre_technique(a["technique_id"]),
}


def run_triage(incident_input: str, is_json: bool = False) -> str:
    if is_json:
        user_msg = f"Triage this Sentinel incident. Raw data:\n\n```json\n{incident_input}\n```"
    else:
        user_msg = (
            f"Triage Sentinel incident number {incident_input}. "
            f"Start by querying SecurityIncident for IncidentNumber == {incident_input}."
        )

    messages = [{"role": "user", "content": user_msg}]

    while True:
        response = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=8096,
            system=[{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}],
            tools=TOOLS,
            messages=messages,
        )

        messages.append({"role": "assistant", "content": response.content})

        if response.stop_reason == "end_turn":
            for block in response.content:
                if hasattr(block, "text"):
                    return block.text
            return "Agent finished but produced no text output."

        if response.stop_reason == "tool_use":
            tool_results = []
            for block in response.content:
                if block.type != "tool_use":
                    continue
                print(f"  [tool] {block.name}  {json.dumps(block.input)[:120]}")
                try:
                    result = TOOL_FN[block.name](block.input)
                    content = json.dumps(result, default=str)
                except Exception as exc:
                    content = json.dumps({"error": str(exc)})
                tool_results.append({
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": content,
                })
            messages.append({"role": "user", "content": tool_results})
        else:
            break

    return "Triage loop ended unexpectedly."
