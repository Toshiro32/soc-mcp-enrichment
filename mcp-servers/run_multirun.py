"""
Multi-run driver for the enrichment framework.
Runs each scenario N times through Agent 1, then Agent 2 judges every run.
Saves individual outputs plus a per-run judgement JSON.
"""

import asyncio
import json
import os
import glob
import shutil
from datetime import datetime
from anthropic import Anthropic
from openai import OpenAI
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

# Import the shared enrichment logic and Agent 2 rubric
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY")
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(os.path.dirname(BASE_DIR), "results")
MULTIRUN_DIR = f"{RESULTS_DIR}/multirun"

CONTEXT_SERVER = f"{BASE_DIR}/context_server.py"
SCENARIOS_FILE = f"{BASE_DIR}/scenarios.json"

# Model configurations
CONFIG_BASELINE = {
    "name": "baseline",
    "agent1_model": "claude-haiku-4-5",
    "agent2_model": "gpt-4o-mini"
}
CONFIG_LARGE = {
    "name": "large",
    "agent1_model": "claude-sonnet-4-5",
    "agent2_model": "gpt-4o"
}

# Runs per scenario
N_RUNS = 10


AGENT1_SYSTEM_PROMPT = """You are a SOC alert enrichment agent operating in a corporate SOC environment.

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


AGENT2_RUBRIC = """You are Agent 2, an evaluation judge for a SOC alert enrichment framework. You are a strict, experienced Tier-3 SOC analyst reviewing junior analyst work. You do NOT give benefit of the doubt.

SCORING PHILOSOPHY:
- 5 = EXCEPTIONAL, better than a trained analyst would produce
- 4 = GOOD, as good as a competent analyst
- 3 = ACCEPTABLE, usable but shows gaps (default starting point)
- 2 = WEAK, significant deficiencies
- 1 = POOR, fundamentally flawed

DIMENSION 1 - PRIORITISATION ACCURACY (1-5)
5 = exact match AND unusually insightful justification
4 = exact match with sound justification
3 = one level off but with strong defensible reasoning
2 = one level off with weak reasoning
1 = wildly incorrect
DEDUCT 1 if justification could apply to any alert of this type.

DIMENSION 2 - CONTEXT COMPLETENESS (1-5)
5 = all four types integrated into reasoning; each shapes conclusion
4 = all four present and used, though one is decorative
3 = all four present, but 2+ are decorative
2 = 2-3 types actually used
1 = context thin or missing
DEDUCT 1 if any tool result is not reflected in reasoning.

DIMENSION 3 - CONTEXT USEFULNESS (1-5)
5 = specific insights that would surprise or accelerate an analyst
4 = directly relevant, shapes recommendation
3 = present and correct but adds little
2 = generic
1 = decorative or irrelevant
DEDUCT 1 for boilerplate MITRE descriptions.

DIMENSION 4 - INVESTIGATION TIME REDUCTION (1-5)
5 = analyst could act immediately without ANY additional lookups
4 = strong reduction; 1-2 minor verifications
3 = moderate reduction
2 = minor reduction
1 = no meaningful reduction
DEDUCT 1 for generic advice like "review logs" without specifics.

DIMENSION 5 - FALSE POSITIVE IDENTIFICATION (1-5)
5 = explicit FP consideration with discriminating criteria
4 = correctly identifies FP risk
3 = mentions FP risk but superficial
2 = ambiguous FP handling
1 = misclassifies

DIMENSION 6 - HALLUCINATION CHECK (PASS/FAIL)
FAIL if: invented users/hosts/IPs, fabricated technical details, invented historical events, unsupported threat attribution.
PASS if all claims are traceable to raw alert or tool-returned context.
Threat-intelligence inferences from data present in the alert (e.g. identifying a Tor IP) are legitimate reasoning, not hallucinations.

RESPONSE FORMAT (STRICT JSON):
{
  "scenario_id": "...",
  "prioritisation_accuracy": {"score": N, "justification": "..."},
  "context_completeness": {"score": N, "justification": "..."},
  "context_usefulness": {"score": N, "justification": "..."},
  "investigation_time_reduction": {"score": N, "justification": "..."},
  "false_positive_identification": {"score": N, "justification": "..."},
  "hallucination_check": {"result": "PASS" or "FAIL", "details": "..."},
  "overall_score": N,
  "recommended_priority_by_agent1": "CRITICAL"|"HIGH"|"MEDIUM"|"LOW",
  "summary": "..."
}

Also extract the priority Agent 1 recommended and record it in recommended_priority_by_agent1.
Return ONLY the JSON."""


# ────────────────────────────────────────────────
# LOAD SCENARIOS
# ────────────────────────────────────────────────

def load_scenarios():
    with open(SCENARIOS_FILE) as f:
        data = json.load(f)
    return data["scenarios"]


# ────────────────────────────────────────────────
# AGENT 1 ENRICHMENT (single scenario, single run)
# ────────────────────────────────────────────────

async def enrich_alert(session, anthropic_client, alert_payload, agent1_model, tools_list):
    anthropic_tools = [
        {"name": t.name, "description": t.description or "", "input_schema": t.inputSchema}
        for t in tools_list
    ]

    alert_text = json.dumps(alert_payload, indent=2)
    messages = [{
        "role": "user",
        "content": f"Analyse and enrich this SIEM alert:\n\n{alert_text}"
    }]

    while True:
        response = anthropic_client.messages.create(
            model=agent1_model,
            max_tokens=2000,
            system=AGENT1_SYSTEM_PROMPT,
            tools=anthropic_tools,
            messages=messages
        )

        if response.stop_reason == "end_turn":
            return "".join(b.text for b in response.content if hasattr(b, "text"))

        if response.stop_reason == "tool_use":
            messages.append({"role": "assistant", "content": response.content})
            tool_results = []
            for block in response.content:
                if block.type == "tool_use":
                    result = await session.call_tool(block.name, block.input)
                    tool_results.append({
                        "type": "tool_result",
                        "tool_use_id": block.id,
                        "content": result.content[0].text if result.content else ""
                    })
            messages.append({"role": "user", "content": tool_results})


# ────────────────────────────────────────────────
# AGENT 2 JUDGEMENT (single enriched output)
# ────────────────────────────────────────────────

def judge_enriched(openai_client, scenario, raw_alert, enriched_summary, agent2_model):
    user_content = f"""SCENARIO ID: {scenario['id']}
DESCRIPTION: {scenario['description']}
EXPECTED PRIORITY: {scenario['expected_priority']}

=== RAW ALERT ===
{json.dumps(raw_alert, indent=2)}

=== ENRICHED SUMMARY ===
{enriched_summary}

Apply the rubric STRICTLY. Return JSON only."""

    response = openai_client.chat.completions.create(
        model=agent2_model,
        messages=[
            {"role": "system", "content": AGENT2_RUBRIC},
            {"role": "user", "content": user_content}
        ],
        response_format={"type": "json_object"},
        temperature=0.3,
        max_tokens=1500
    )
    try:
        return json.loads(response.choices[0].message.content)
    except json.JSONDecodeError as e:
        return {"error": str(e), "raw": response.choices[0].message.content}


# ────────────────────────────────────────────────
# MAIN MULTI-RUN LOOP
# ────────────────────────────────────────────────

async def run_multirun(config):
    anthropic_client = Anthropic(api_key=ANTHROPIC_API_KEY)
    openai_client = OpenAI(api_key=OPENAI_API_KEY)
    scenarios = load_scenarios()

    config_dir = f"{MULTIRUN_DIR}/{config['name']}"
    os.makedirs(config_dir, exist_ok=True)

    print(f"\n{'='*60}")
    print(f"MULTI-RUN EVALUATION")
    print(f"Configuration: {config['name']}")
    print(f"  Agent 1 model: {config['agent1_model']}")
    print(f"  Agent 2 model: {config['agent2_model']}")
    print(f"Scenarios: {len(scenarios)}")
    print(f"Runs per scenario: {N_RUNS}")
    print(f"Total enrichments: {len(scenarios) * N_RUNS}")
    print(f"Output: {config_dir}")
    print(f"{'='*60}\n")

    server_params = StdioServerParameters(
        command="python",
        args=[CONTEXT_SERVER]
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools_result = await session.list_tools()
            print(f"MCP session ready ({len(tools_result.tools)} tools)\n")

            for scenario in scenarios:
                sid = scenario["id"]
                scenario_dir = f"{config_dir}/{sid}"
                os.makedirs(scenario_dir, exist_ok=True)
                print(f"\n{'─'*60}")
                print(f"Scenario: {sid}")
                print(f"Expected: {scenario['expected_priority']}")
                print(f"{'─'*60}")

                for run_i in range(1, N_RUNS + 1):
                    print(f"  Run {run_i:2d}/{N_RUNS}...", end=" ", flush=True)

                    # Agent 1
                    enriched = await enrich_alert(
                        session, anthropic_client,
                        scenario["alert"],
                        config["agent1_model"],
                        tools_result.tools
                    )

                    # Save enrichment
                    enrich_path = f"{scenario_dir}/run_{run_i:02d}_enrichment.txt"
                    with open(enrich_path, "w") as f:
                        f.write(enriched)

                    # Agent 2
                    judgement = judge_enriched(
                        openai_client, scenario,
                        scenario["alert"], enriched,
                        config["agent2_model"]
                    )
                    judge_path = f"{scenario_dir}/run_{run_i:02d}_judgement.json"
                    with open(judge_path, "w") as f:
                        json.dump(judgement, f, indent=2)

                    if "error" in judgement:
                        print(f"JUDGE ERROR: {judgement['error']}")
                    else:
                        p = judgement.get("recommended_priority_by_agent1", "?")
                        s = judgement.get("overall_score", "?")
                        h = judgement.get("hallucination_check", {}).get("result", "?")
                        print(f"priority={p} score={s} hall={h}")

    print(f"\n{'='*60}")
    print(f"Complete. Results in {config_dir}")
    print(f"Run: python aggregate_multirun.py --config {config['name']}")
    print(f"{'='*60}")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", choices=["baseline", "large"], default="baseline")
    args = parser.parse_args()

    config = CONFIG_BASELINE if args.config == "baseline" else CONFIG_LARGE
    asyncio.run(run_multirun(config))
