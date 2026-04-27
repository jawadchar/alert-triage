# Alert Triage Agent

**Claude-powered SOC tooling for Microsoft Sentinel and Defender XDR.**

Accepts a Sentinel incident number, autonomously investigates it — querying Log Analytics, enriching IOCs, mapping MITRE techniques — and produces a structured analyst brief. Built to reduce manual triage time and bring consistency to incident documentation.

> Full write-up and live demo walkthrough: [jawad.ch/blog/building-an-ai-alert-triage-agent](https://jawad.ch/blog/building-an-ai-alert-triage-agent)

---

## The Problem

Alert triage in a SOC follows the same loop on every incident: pull the alert, check entities, enrich IPs and hashes in external tools, look up MITRE technique IDs, reconstruct the process chain, write a brief. For a single incident that's 20–45 minutes of manual work. Multiplied across a queue, it's where analyst time goes.

The goal here was to automate that loop — not with static playbooks, but with an agent that can reason about what it's seeing, write its own queries based on what the data reveals, and produce a written output ready for a ticket or handoff.

---

## What It Does

**`main.py` — Deep Triage Agent**

Takes a Sentinel incident number (or exported JSON), runs an agentic investigation loop, and produces a full markdown triage brief.

The agent:
- Queries `SecurityIncident` and `SecurityAlert` tables for incident context
- Writes and executes follow-up KQL queries based on what it finds (`DeviceProcessEvents`, `SigninLogs`, `DeviceNetworkEvents`, etc.)
- Enriches every IP and file hash it discovers
- Maps observed behavior to MITRE ATT&CK, expanding beyond what Sentinel originally tagged
- Flags contextual anomalies (privilege levels, environment naming patterns, MDE AIR noise)
- Writes a structured brief with summary, entities, ATT&CK mapping, process chain, enrichment, prioritized actions, and severity verdict

**`triage_runner.py` — Incident Queue**

Fetches the full Defender XDR incident list via API and displays a color-coded queue table. Used to see what's open before deciding which incident to deep-triage.

---

## Architecture

```
triage_runner.py          ← Defender XDR incident queue (rich table, severity color-coded)
  └── incident_fetcher.py ← OAuth2 client credentials, full pagination, OData filtering

main.py                   ← CLI: --incident <num> | --json <file> | --stdin
  └── agent.py            ← Claude Sonnet 4.6 agentic loop, tool use, prompt caching
        └── tools.py      ← run_kql_query · enrich_ip · enrich_hash · lookup_mitre_technique
```

**Agent tool set:**

| Tool | API | What it does |
|---|---|---|
| `run_kql_query` | Azure Log Analytics | Executes any KQL against the workspace — the primary investigation tool |
| `enrich_ip` | AbuseIPDB | Abuse score, geolocation, ISP, report history |
| `enrich_hash` | VirusTotal | Detection count, file type, first/last seen |
| `lookup_mitre_technique` | MITRE ATT&CK (cached) | Technique name, tactics, full description |

**Auth:**
- `main.py` uses `DefaultAzureCredential` — picks up `az login` session automatically, drops in service principal with zero code changes
- `triage_runner.py` uses OAuth2 client credentials — fully headless, no user login required

---

## Live Run

Against a real incident (Sentinel #357335 — "Malicious PowerShell Execution", severity High):

![Terminal run — agent tool calls](alert-triage/screenshots/triage-agent-terminal-run.png)

13 tool calls: incident pull → related alerts → `DeviceProcessEvents` query on the target host → 5 hash enrichments → IP enrichment → MITRE lookups for T1059, T1059.001, T1059.003, T1105 (the last three self-identified by the agent beyond Sentinel's original tagging).

**Root cause found:**

```powershell
powershell.exe -ExecutionPolicy Bypass -NoProfile -Command
  "Invoke-WebRequest -Uri 'https://sacyberrange00.blob.core.windows.net/vm-applications/7z2408-x64.exe'
   -OutFile C:\ProgramData\7z2408-x64.exe;
   Start-Process 'C:\programdata\7z2408-x64.exe' -ArgumentList '/S' -Wait"
```

Explorer → cmd.exe → PowerShell with execution policy bypass → external download → silent install. Classic T1059.001 + T1105 chain.

---

## Output

### Summary and Incident Metadata
![Summary and metadata](alert-triage/screenshots/triage-agent-brief-summary.png)

### Entities and ATT&CK Mapping
Every entity extracted with enrichment inline. MITRE table built from observed behavior, not just what Sentinel tagged.

![Entities and ATT&CK mapping](alert-triage/screenshots/triage-agent-entities-attack.png)

### Alert Context — Process Chain
Full process chain reconstruction with per-event analyst assessments and anomaly flags.

![Alert context and process chain](alert-triage/screenshots/triage-agent-alert-context.png)

### Enrichment Results and Recommended Actions
All IOC verdicts consolidated. Numbered, prioritized response steps naming the specific entity, action, and tool.

![Enrichment and recommended actions](alert-triage/screenshots/triage-agent-enrichment-actions.png)

Briefs are saved as timestamped markdown files in `output/` — ready to paste into a ticket, attach to a case, or push to a wiki.

---

## Notable Behaviors Observed

Two examples of contextual reasoning from the live run that go beyond lookup:

**RID-500 flag** — The account SID ended in `-500` (built-in Administrator equivalent). The agent surfaced this in the entity table and added a specific recommended action to verify the privilege level — the kind of detail easy to miss in a raw entity list.

**Environment context detection** — The storage account was named `sacyberrange00` and the workspace `law-cyber-range`. The agent identified this naming pattern and flagged the incident as likely a training environment, making "confirm environment context before escalating" its first recommended action. This was correct.

---

## Tech Stack

| Component | Technology |
|---|---|
| AI reasoning engine | Claude Sonnet 4.6 (Anthropic) |
| Agentic loop / tool use | Anthropic Python SDK |
| Azure authentication | `azure-identity` DefaultAzureCredential |
| Log Analytics queries | Azure Log Analytics REST API |
| IP enrichment | AbuseIPDB API |
| Hash enrichment | VirusTotal API v3 |
| MITRE ATT&CK data | MITRE CTI GitHub (cached locally) |
| Defender XDR incidents | Microsoft Security API |
| CLI output | `rich` |
| Runtime | Python 3.10+ |

---

## Setup

```bash
git clone https://github.com/jawadchar/alert-triage.git
cd alert-triage
python -m venv .venv && .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env   # fill in credentials
az login               # for main.py (Sentinel access)
```

Required credentials in `.env`:

| Variable | Used by | Where to get it |
|---|---|---|
| `ANTHROPIC_API_KEY` | both | console.anthropic.com |
| `AZURE_TENANT_ID` | both | Azure portal → Entra ID |
| `AZURE_SUBSCRIPTION_ID` | `main.py` | Azure portal |
| `AZURE_RESOURCE_GROUP` | `main.py` | LAW resource group name |
| `SENTINEL_WORKSPACE_NAME` | `main.py` | Log Analytics workspace name |
| `SENTINEL_WORKSPACE_ID` | `main.py` | Log Analytics workspace overview |
| `CLIENT_ID` | `triage_runner.py` | Entra app registration |
| `CLIENT_SECRET` | `triage_runner.py` | Entra app registration secret |
| `ABUSEIPDB_API_KEY` | `main.py` | abuseipdb.com (free tier) |
| `VIRUSTOTAL_API_KEY` | `main.py` | virustotal.com (free tier) |

See the [full setup guide](README.md#credential-setup) for App Registration steps and permission requirements.

---

## Usage

```bash
# Deep-triage a Sentinel incident
python main.py --incident 357335 --print

# Triage from exported JSON (no az login needed)
python main.py --json sample_alerts/sample_brute_force.json --print

# View Defender XDR incident queue
python triage_runner.py --severity High Critical --status Active

# Last 24 hours only
python triage_runner.py --hours 24
```

---

## Roadmap

- [ ] Teams webhook — post triage brief to SOC channel on High/Critical
- [ ] Service principal auth — headless, scheduled operation
- [ ] Defender XDR admin consent — connect `triage_runner.py` to live incident data
- [ ] Batch triage mode — run against all Active incidents in one pass

---

## Author

**Jawad Charafeddine** — Cybersecurity Analyst, blue team / SOC  
[jawad.ch](https://jawad.ch) · [LinkedIn](https://linkedin.com/in/jawadchar) · [GitHub](https://github.com/jawadchar)
