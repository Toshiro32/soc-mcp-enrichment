import asyncio
import argparse
import json
import os
import urllib.request
import base64
from datetime import datetime
from anthropic import Anthropic
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY")
ES_URL = os.environ.get("ES_URL", "http://localhost:9200")
ES_USER = os.environ.get("ES_USER", "elastic")
ES_PASS = os.environ.get("ES_PASS", "")  # set in .env (see .env.example)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONTEXT_SERVER = f"{BASE_DIR}/context_server.py"
SCENARIOS_FILE = f"{BASE_DIR}/scenarios.json"
RESULTS_DIR = os.path.join(os.path.dirname(BASE_DIR), "results")


# ────────────────────────────────────────────────
# LIVE MODE — fetch real alerts from Kibana
# ────────────────────────────────────────────────

def fetch_live_alerts(hours=24):
    """Pull real alerts from Kibana's alerts index"""
    query = {
        "query": {"bool": {"filter": {
            "range": {"@timestamp": {"gte": f"now-{hours}h"}}
        }}},
        "sort": [{"@timestamp": "desc"}],
        "size": 20,
        "_source": [
            "kibana.alert.rule.name", "kibana.alert.severity",
            "kibana.alert.risk_score", "kibana.alert.reason",
            "kibana.alert.rule.threat", "kibana.alert.threshold_result",
            "host.name", "@timestamp"
        ]
    }
    data = json.dumps(query).encode()
    credentials = base64.b64encode(f"{ES_USER}:{ES_PASS}".encode()).decode()
    req = urllib.request.Request(
        f"{ES_URL}/.internal.alerts-security.alerts-default-000001/_search",
        data=data,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Basic {credentials}"
        }
    )
    with urllib.request.urlopen(req) as resp:
        result = json.loads(resp.read())

    alerts = []
    seen_rules = set()
    for hit in result.get("hits", {}).get("hits", []):
        src = hit["_source"]
        rule_name = src.get("kibana.alert.rule.name", "")
        if rule_name in seen_rules:
            continue
        seen_rules.add(rule_name)

        technique_id = ""
        subtechnique_id = ""
        threat = src.get("kibana.alert.rule.threat", [])
        if threat and isinstance(threat, list):
            techniques = threat[0].get("technique", [])
            if techniques:
                technique_id = techniques[0].get("id", "")
                subs = techniques[0].get("subtechnique", [])
                if subs:
                    subtechnique_id = subs[0].get("id", "")

        alerts.append({
            "alert_id": hit["_id"],
            "rule_name": rule_name,
            "severity": src.get("kibana.alert.severity", ""),
            "risk_score": src.get("kibana.alert.risk_score", 0),
            "host_name": src.get("host.name", "unknown"),
            "reason": src.get("kibana.alert.reason", ""),
            "mitre_technique": technique_id,
            "mitre_subtechnique": subtechnique_id,
            "threshold_count": src.get(
                "kibana.alert.threshold_result", {}).get("count", 1),
            "timestamp": src.get("@timestamp", "")
        })
    return alerts


# ────────────────────────────────────────────────
# SCENARIO MODE — load synthetic scenarios
# ────────────────────────────────────────────────

def load_scenarios():
    with open(SCENARIOS_FILE) as f:
        data = json.load(f)
    return data["scenarios"]


# ────────────────────────────────────────────────
# ENRICHMENT — shared between both modes
# ────────────────────────────────────────────────

async def run_enrichment(mode: str):
    client = Anthropic(api_key=ANTHROPIC_API_KEY)

    # Load work based on mode
    if mode == "live":
        print("Mode: LIVE — fetching alerts from Kibana...")
        alerts = fetch_live_alerts(hours=24)
        if not alerts:
            print("No live alerts found. Run the attack simulations first.")
            return
        items = [(i, a["rule_name"], a, None) for i, a in enumerate(alerts)]
        output_subdir = f"{RESULTS_DIR}/live"
    elif mode == "scenarios":
        print("Mode: SCENARIOS — loading synthetic evaluation dataset...")
        scenarios = load_scenarios()
        items = [
            (i, sc["id"], sc["alert"], sc.get("expected_priority"))
            for i, sc in enumerate(scenarios)
        ]
        output_subdir = f"{RESULTS_DIR}/scenarios"
    else:
        print(f"Unknown mode: {mode}")
        return

    os.makedirs(output_subdir, exist_ok=True)
    print(f"Processing {len(items)} item(s)")
    print(f"Output directory: {output_subdir}\n")

    # Start MCP server and open a single long-lived session
    server_params = StdioServerParameters(
        command="python",
        args=[CONTEXT_SERVER],
        env=dict(os.environ)  # pass ES_PASS etc. to the context server subprocess
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools_result = await session.list_tools()
            print(f"Connected to MCP server: {len(tools_result.tools)} tools\n")

            anthropic_tools = [
                {
                    "name": tool.name,
                    "description": tool.description or "",
                    "input_schema": tool.inputSchema
                }
                for tool in tools_result.tools
            ]

            system_prompt = """You are a SOC alert enrichment agent operating in a corporate SOC environment.

For every alert, you MUST call all four available tools before producing your summary:
- get_user_context with the target_user or the user in the reason field
- get_asset_context with the host_name
- get_historical_events with the host_name
- get_mitre_context with the mitre_technique OR mitre_subtechnique ID

Then produce a structured enriched investigation summary:
- WHAT happened
- WHO is affected (user role, privilege level, account type)
- WHERE it happened (asset criticality, sensitive data, production status)
- HISTORICAL CONTEXT (related recent events; note if no events found)
- MITRE ATT&CK CONTEXT (technique name, tactic, typical next steps)
- PRIORITY RECOMMENDATION: exactly one of CRITICAL / HIGH / MEDIUM / LOW, with clear justification tied to the context you retrieved.

Do not assume the environment is a personal lab. Treat the assets and users as belonging to a real corporate SOC environment."""

            for i, name, alert, expected in items:
                print(f"\n{'='*60}")
                print(f"ITEM {i+1}: {name}")
                if expected:
                    print(f"Expected priority: {expected}")
                print(f"Host: {alert.get('host_name')} | Rule: {alert.get('rule_name')}")
                print(f"{'='*60}")

                alert_text = json.dumps(alert, indent=2)
                messages = [{
                    "role": "user",
                    "content": f"Analyse and enrich this SIEM alert:\n\n{alert_text}"
                }]

                while True:
                    response = client.messages.create(
                        model="claude-haiku-4-5",
                        max_tokens=2000,
                        system=system_prompt,
                        tools=anthropic_tools,
                        messages=messages
                    )

                    if response.stop_reason == "end_turn":
                        final_text = "".join(
                            block.text for block in response.content
                            if hasattr(block, "text")
                        )
                        break

                    if response.stop_reason == "tool_use":
                        messages.append({
                            "role": "assistant",
                            "content": response.content
                        })
                        tool_results = []
                        for block in response.content:
                            if block.type == "tool_use":
                                print(f"  → MCP call: {block.name}({block.input})")
                                result = await session.call_tool(
                                    block.name, block.input
                                )
                                tool_results.append({
                                    "type": "tool_result",
                                    "tool_use_id": block.id,
                                    "content": result.content[0].text
                                    if result.content else ""
                                })
                        messages.append({
                            "role": "user",
                            "content": tool_results
                        })

                print(final_text)

                # Save
                if mode == "live":
                    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                    safe = alert.get("rule_name", "unknown").replace(" ", "_")[:40]
                    filename = f"{output_subdir}/{timestamp}_{i+1}_{safe}.txt"
                else:
                    filename = f"{output_subdir}/{name}.txt"

                with open(filename, "w") as f:
                    f.write(f"=== MODE: {mode.upper()} ===\n")
                    if expected:
                        f.write(f"=== EXPECTED PRIORITY: {expected} ===\n")
                    f.write(f"\n=== RAW ALERT ===\n{json.dumps(alert, indent=2)}\n\n")
                    f.write(f"=== ENRICHED SUMMARY ===\n{final_text}\n")
                print(f"\nSaved to {filename}")


# ────────────────────────────────────────────────
# CLI
# ────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Agent 1 — SOC Alert Enrichment via MCP"
    )
    parser.add_argument(
        "--mode",
        choices=["live", "scenarios"],
        default="scenarios",
        help="live = fetch from Kibana; scenarios = synthetic dataset"
    )
    args = parser.parse_args()
    asyncio.run(run_enrichment(args.mode))
