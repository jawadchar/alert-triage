# Alert Triage Agent

Claude-powered SOC tooling for Microsoft Sentinel and Defender XDR.

## Tools

| Script | Purpose |
|---|---|
| `triage_runner.py` | Fetch and display the Defender XDR incident queue |
| `main.py` | Deep-triage a single Sentinel incident with AI analysis |

Typical workflow: run `triage_runner.py` to see what's open, pick an incident ID, run `main.py` to get the full AI triage brief.

---

## Setup

### 1. Install dependencies

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -r requirements.txt
```

### 2. Configure credentials

Copy `.env.example` to `.env` and fill in the values.

```bash
cp .env.example .env
```

---

## Credential Setup

### Anthropic API Key
Get one at [console.anthropic.com](https://console.anthropic.com) → API Keys.

### Azure / Sentinel (for `main.py`)
Used for Log Analytics KQL queries and Sentinel incident data. Authenticates via `az login` (your personal session).

1. Install Azure CLI: `choco install azure-cli -y`
2. Run `az login` before using `main.py`

Required `.env` vars: `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `AZURE_RESOURCE_GROUP`, `SENTINEL_WORKSPACE_NAME`, `SENTINEL_WORKSPACE_ID`

### Defender XDR App Registration (for `triage_runner.py`)
Uses client credentials (headless — no `az login` required).

**Step 1 — Create App Registration**
1. Go to [portal.azure.com](https://portal.azure.com) → search **App registrations** → **New registration**
2. Name: `defender-triage-fetcher`, Supported account types: **Single tenant**
3. Click **Register**
4. Copy **Application (client) ID** and **Directory (tenant) ID** from the Overview page

**Step 2 — Add API Permission**
1. **API permissions** → **Add a permission** → **APIs my organization uses**
2. Search **Microsoft Threat Protection** → **Application permissions**
3. Check `Incident.Read.All` → **Add permissions**
4. Click **Grant admin consent** (requires Global Admin or Security Admin role)

**Step 3 — Create Client Secret**
1. **Certificates & secrets** → **New client secret**
2. Description: `triage-fetcher`, Expires: **24 months**
3. Copy the **Value** immediately (shown only once)

**Step 4 — Populate `.env`**
```
CLIENT_ID=<Application (client) ID>
CLIENT_SECRET=<secret value>
AZURE_TENANT_ID=<Directory (tenant) ID>
```

### Threat Intel APIs
- **AbuseIPDB**: [abuseipdb.com](https://www.abuseipdb.com) → Account → API → Create Key (free tier: 1000 checks/day)
- **VirusTotal**: [virustotal.com](https://www.virustotal.com) → Join → API Key (free tier: 4 lookups/min)

---

## Usage

### Incident Queue (Defender XDR)

```bash
# All open incidents
python triage_runner.py

# High and Critical, active only
python triage_runner.py --severity High Critical --status Active

# Last 24 hours
python triage_runner.py --hours 24

# Last 7 days, debug logging
python triage_runner.py --days 7 --debug
```

### Deep Triage (Sentinel + AI)

Requires `az login` first.

```bash
az login

# Triage by incident number (pulls from Sentinel)
python main.py --incident 42

# Triage and print brief to terminal
python main.py --incident 42 --print

# Triage from exported JSON
python main.py --json sample_alerts/sample_brute_force.json --print

# Read from stdin
cat incident.json | python main.py --stdin
```

Triage briefs are saved to `output/` as timestamped markdown files.

---

## Architecture

```
triage_runner.py        ← Defender XDR incident queue (rich table output)
  └── incident_fetcher.py   ← OAuth2 client credentials, pagination, filtering

main.py                 ← CLI for single-incident deep triage
  └── agent.py              ← Claude agentic loop (tool use + prompt caching)
        └── tools.py        ← run_kql_query, enrich_ip, enrich_hash, lookup_mitre_technique
```

**Planned pipeline extensions:**
- AI triage scoring module (feeds from `incident_fetcher.py` output)
- Teams webhook posting module

---

## Auth Reference

| Component | Auth Method | Credentials Needed |
|---|---|---|
| `main.py` (Sentinel/LAW) | `az login` (DefaultAzureCredential) | Azure CLI session |
| `triage_runner.py` (Defender XDR) | OAuth2 client credentials | CLIENT_ID + CLIENT_SECRET |
| Upgrade path (Sentinel) | Service principal | Admin grants Log Analytics Reader RBAC |
