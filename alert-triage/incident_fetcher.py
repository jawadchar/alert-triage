"""
Microsoft Defender XDR incident fetcher.
Authenticates via OAuth2 client credentials and retrieves incidents from the XDR API.
Designed to be imported as a library by the broader triage pipeline.
"""

import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

import requests
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

_BASE_URL = "https://api.security.microsoft.com/api/incidents"
_TOKEN_URL = "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
_SCOPE = "https://security.microsoft.com/.default"
_INCIDENT_PORTAL_URL = "https://security.microsoft.com/incidents/{incident_id}"

# Lower number = higher priority for sort ordering
_SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}


# --------------------------------------------------------------------------- #
# Auth                                                                         #
# --------------------------------------------------------------------------- #

def _get_credentials() -> tuple[str, str, str]:
    """Load and validate Defender XDR credentials from environment."""
    # Accept TENANT_ID or AZURE_TENANT_ID so this works alongside existing .env
    tenant_id = os.getenv("TENANT_ID") or os.getenv("AZURE_TENANT_ID")
    client_id = os.getenv("CLIENT_ID")
    client_secret = os.getenv("CLIENT_SECRET")

    missing = []
    if not tenant_id:
        missing.append("TENANT_ID (or AZURE_TENANT_ID)")
    if not client_id:
        missing.append("CLIENT_ID")
    if not client_secret:
        missing.append("CLIENT_SECRET")

    if missing:
        raise EnvironmentError(f"Missing required environment variables: {', '.join(missing)}")

    return tenant_id, client_id, client_secret


def get_access_token() -> str:
    """
    Acquire an OAuth2 access token using client credentials flow.
    Raises RuntimeError on token acquisition failure.
    """
    tenant_id, client_id, client_secret = _get_credentials()
    token_url = _TOKEN_URL.format(tenant_id=tenant_id)

    logger.debug("Requesting access token from %s", token_url)

    try:
        resp = requests.post(
            token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
                "scope": _SCOPE,
            },
            timeout=30,
        )
        resp.raise_for_status()
    except requests.HTTPError:
        raise RuntimeError(f"Token acquisition failed ({resp.status_code}): {resp.text}")
    except requests.Timeout:
        raise RuntimeError("Token acquisition timed out after 30 seconds")

    data = resp.json()
    if "access_token" not in data:
        raise RuntimeError(f"Token response missing access_token: {data}")

    logger.info("Access token acquired (expires in %ds)", data.get("expires_in", 0))
    return data["access_token"]


# --------------------------------------------------------------------------- #
# Filtering                                                                    #
# --------------------------------------------------------------------------- #

def _build_odata_filter(
    severity: list[str] | None,
    status: list[str] | None,
    since: datetime | None,
) -> str | None:
    """Build an OData $filter string from the provided filter parameters."""
    clauses: list[str] = []

    if severity:
        clauses.append("(" + " or ".join(f"severity eq '{s}'" for s in severity) + ")")

    if status:
        clauses.append("(" + " or ".join(f"status eq '{s}'" for s in status) + ")")

    if since:
        clauses.append(f"createdTime ge {since.strftime('%Y-%m-%dT%H:%M:%SZ')}")

    return " and ".join(clauses) if clauses else None


# --------------------------------------------------------------------------- #
# HTTP                                                                         #
# --------------------------------------------------------------------------- #

def _get_with_backoff(
    session: requests.Session,
    url: str,
    headers: dict,
    params: dict,
    max_retries: int = 5,
) -> requests.Response:
    """
    GET request with exponential backoff on 429 rate-limit responses.
    Respects the Retry-After header when present.
    """
    delay = 1.0
    for attempt in range(max_retries):
        resp = session.get(url, headers=headers, params=params, timeout=30)

        if resp.status_code == 429:
            retry_after = int(resp.headers.get("Retry-After", delay))
            wait = max(retry_after, delay)
            logger.warning(
                "Rate limited (429). Waiting %ds before retry %d/%d.",
                wait, attempt + 1, max_retries,
            )
            time.sleep(wait)
            delay = min(delay * 2, 60)
            continue

        resp.raise_for_status()
        return resp

    raise RuntimeError(f"Request failed after {max_retries} retries due to rate limiting.")


# --------------------------------------------------------------------------- #
# Normalization                                                                #
# --------------------------------------------------------------------------- #

def _normalize_incident(raw: dict) -> dict:
    """
    Normalize a raw Defender XDR API incident into a consistent structure.
    Adds computed fields used by downstream triage and reporting modules.
    Preserves the original payload under '_raw' for pipeline consumers.
    """
    incident_id = raw.get("incidentId", "")
    alerts = raw.get("alerts", [])

    return {
        # Core identity
        "incidentId": incident_id,
        "displayName": raw.get("displayName") or raw.get("incidentName", "Unnamed"),
        "incidentUrl": _INCIDENT_PORTAL_URL.format(incident_id=incident_id),

        # Classification
        "severity": raw.get("severity", "Unknown"),
        "status": raw.get("status", "Unknown"),
        "classification": raw.get("classification"),
        "determination": raw.get("determination"),

        # Timing
        "createdTime": raw.get("createdTime"),
        "lastUpdateTime": raw.get("lastUpdateTime"),

        # Assignment
        "assignedTo": raw.get("assignedTo"),
        "tags": raw.get("tags", []),

        # Alerts — summary for display, full count for routing
        "alertCount": len(alerts),
        "alertSummary": [
            {
                "alertId": a.get("alertId"),
                "title": a.get("title"),
                "severity": a.get("severity"),
                "category": a.get("category"),
                "detectionSource": a.get("detectionSource"),
            }
            for a in alerts[:5]
        ],

        # Pipeline metadata — consumed by future AI triage and Teams modules
        "_raw": raw,
        "_fetchedAt": datetime.now(timezone.utc).isoformat(),
    }


# --------------------------------------------------------------------------- #
# Public API                                                                   #
# --------------------------------------------------------------------------- #

def fetch_incidents(
    severity: list[str] | None = None,
    status: list[str] | None = None,
    lookback_hours: int | None = None,
    lookback_days: int | None = None,
) -> list[dict]:
    """
    Fetch all incidents from the Microsoft Defender XDR API.

    Args:
        severity:       Filter to specific severities, e.g. ["High", "Critical"].
                        Valid values: Critical, High, Medium, Low, Informational.
        status:         Filter to specific statuses, e.g. ["Active", "InProgress"].
                        Valid values: Active, InProgress, Resolved, Redirected.
        lookback_hours: Return only incidents created in the last N hours.
        lookback_days:  Return only incidents created in the last N days.
                        (Mutually exclusive with lookback_hours.)

    Returns:
        List of normalized incident dicts, sorted by severity (critical first)
        then by createdTime descending. Empty list if no incidents match.

    Raises:
        EnvironmentError: Missing required credentials in environment.
        RuntimeError:     Token acquisition failure or unrecoverable API error.
    """
    if lookback_hours and lookback_days:
        raise ValueError("Specify only one of lookback_hours or lookback_days, not both.")

    token = get_access_token()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    since: datetime | None = None
    if lookback_hours:
        since = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)
    elif lookback_days:
        since = datetime.now(timezone.utc) - timedelta(days=lookback_days)

    odata_filter = _build_odata_filter(severity, status, since)
    first_page_params: dict = {}
    if odata_filter:
        first_page_params["$filter"] = odata_filter
        logger.info("Applying filter: %s", odata_filter)

    incidents: list[dict] = []
    url: str | None = _BASE_URL
    page = 1

    with requests.Session() as session:
        while url:
            # Only send $filter on the first request — nextLink already encodes it
            params = first_page_params if page == 1 else {}
            logger.debug("Fetching page %d from %s", page, url)

            resp = _get_with_backoff(session, url, headers, params)
            data = resp.json()

            page_items = data.get("value", [])
            incidents.extend(_normalize_incident(i) for i in page_items)
            logger.info("Page %d: %d incidents (running total: %d)", page, len(page_items), len(incidents))

            url = data.get("@odata.nextLink")
            page += 1

    if not incidents:
        logger.warning("No incidents returned for the applied filters.")
        return []

    incidents.sort(key=lambda i: (
        _SEVERITY_ORDER.get(i["severity"], 99),
        -(datetime.fromisoformat(i["createdTime"].replace("Z", "+00:00")).timestamp()
          if i.get("createdTime") else 0),
    ))

    logger.info("Fetch complete. Total incidents: %d", len(incidents))
    return incidents
