from mcp.server.fastmcp import FastMCP
import json
import os
import base64
import urllib.request

mcp = FastMCP("context-enrichment-server")

ES_URL = os.environ.get("ES_URL", "http://localhost:9200")
ES_USER = os.environ.get("ES_USER", "elastic")
ES_PASS = os.environ.get("ES_PASS", "")  # set in .env (see .env.example)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


@mcp.tool()
def get_user_context(username: str) -> str:
    """Get role and privilege level for a given username"""
    with open(f"{BASE_DIR}/user_context.json") as f:
        users = json.load(f)
    user = users.get(username, {
        "role": "unknown", "department": "unknown",
        "admin": False, "privileged_access": False,
        "account_type": "unknown"
    })
    return json.dumps(user)


@mcp.tool()
def get_asset_context(hostname: str) -> str:
    """Get criticality and details for a given hostname"""
    with open(f"{BASE_DIR}/asset_context.json") as f:
        assets = json.load(f)
    asset = assets.get(hostname, {
        "criticality": "unknown", "type": "unknown",
        "production": False, "contains_sensitive_data": False
    })
    return json.dumps(asset)


@mcp.tool()
def get_mitre_context(technique_id: str) -> str:
    """Get MITRE ATT&CK technique details for a given technique ID"""
    with open(f"{BASE_DIR}/mitre_context.json") as f:
        mitre = json.load(f)
    technique = mitre.get(technique_id, {
        "name": "Unknown", "tactic": "Unknown",
        "description": "Technique not found in local database.",
        "typical_next_steps": [], "severity_indicator": "unknown"
    })
    return json.dumps(technique)


@mcp.tool()
def get_historical_events(hostname: str, hours: int = 24) -> str:
    """Get recent security events for a hostname.
    Checks synthetic history first (for evaluation scenarios),
    falls back to live Elasticsearch (for real-time alerts)."""

    # Check synthetic history first
    try:
        with open(f"{BASE_DIR}/synthetic_history.json") as f:
            synth = json.load(f)
        if hostname in synth:
            entry = synth[hostname]
            return json.dumps({
                "hostname": hostname,
                "source": "synthetic_history",
                "event_count": entry["event_count"],
                "recent_events": entry["recent_events"],
                "notes": entry.get("notes", "")
            })
    except Exception:
        pass  # Fall through to live query

    # Fall back to live Elasticsearch query
    query = {
        "query": {
            "bool": {
                "must": [{"match": {"host.name": hostname}}],
                "filter": {"range": {"@timestamp": {"gte": f"now-{hours}h"}}}
            }
        },
        "sort": [{"@timestamp": "desc"}],
        "size": 5,
        "_source": ["@timestamp", "message"]
    }
    try:
        data = json.dumps(query).encode()
        credentials = base64.b64encode(f"{ES_USER}:{ES_PASS}".encode()).decode()
        req = urllib.request.Request(
            f"{ES_URL}/filebeat-*/_search",
            data=data,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Basic {credentials}"
            }
        )
        with urllib.request.urlopen(req) as resp:
            result = json.loads(resp.read())
        hits = result.get("hits", {}).get("hits", [])
        events = [h["_source"] for h in hits]
        return json.dumps({
            "hostname": hostname,
            "source": "live_elasticsearch",
            "event_count": len(events),
            "recent_events": events
        })
    except Exception as e:
        return json.dumps({
            "hostname": hostname,
            "source": "error",
            "error": str(e),
            "event_count": 0,
            "recent_events": []
        })


if __name__ == "__main__":
    mcp.run()
