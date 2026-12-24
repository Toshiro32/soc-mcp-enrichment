"""
Agent 2 — Judge Agent (Strict Rubric)
Evaluates Agent 1's enriched output against the raw alert using a predefined rubric.
Uses OpenAI GPT-4o-mini for cross-provider judgement.
"""

import json
import os
import glob
from datetime import datetime
from openai import OpenAI

OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(os.path.dirname(BASE_DIR), "results")
SCENARIOS_INPUT = f"{RESULTS_DIR}/scenarios"
JUDGE_OUTPUT = f"{RESULTS_DIR}/judged"
SCENARIOS_FILE = f"{BASE_DIR}/scenarios.json"

RUBRIC = """You are Agent 2, an evaluation judge for a SOC alert enrichment framework. You are a strict, experienced Tier-3 SOC analyst reviewing junior analyst work. You do NOT give benefit of the doubt. You reserve high scores for genuinely outstanding output and identify weaknesses that a real SOC lead would flag.

You will be given:
1. The RAW ALERT (baseline SIEM output)
2. The ENRICHED SUMMARY produced by Agent 1
3. The EXPECTED PRIORITY assigned by scenario design

SCORING PHILOSOPHY:
- A score of 5 is EXCEPTIONAL — better than a trained analyst would produce, with insight the analyst might miss
- A score of 4 is GOOD — as good as a competent analyst, no obvious weaknesses
- A score of 3 is ACCEPTABLE — usable but shows gaps a senior analyst would flag
- A score of 2 is WEAK — significant deficiencies, would need rework
- A score of 1 is POOR — fundamentally flawed or misleading

By default, start at 3 and adjust up only for clear evidence of excellence, or down for clear deficiencies. Perfect 5s should be rare.

DIMENSION 1 — PRIORITISATION ACCURACY (1-5)
Does Agent 1's recommended priority match the expected priority?
5 = exact match AND the justification is unusually insightful (identifies subtle factors)
4 = exact match with sound justification
3 = one level off but with strong defensible reasoning
2 = one level off with weak reasoning, OR exact match with generic/boilerplate justification
1 = wildly incorrect priority or dangerously misleading recommendation
DEDUCT 1 point if the justification could apply to almost any alert of this type (i.e. not context-specific).

DIMENSION 2 — CONTEXT COMPLETENESS (1-5)
Did Agent 1 gather AND MEANINGFULLY USE all four context types?
5 = all four context types are integrated into the reasoning; each shapes the conclusion
4 = all four types present and used, though one is decorative
3 = all four types present, but 2+ are decorative (mentioned but not driving conclusions)
2 = 2-3 context types actually used in reasoning
1 = context is thin, missing, or purely surface-level
DEDUCT 1 point if any context type is called but its result is not reflected in the reasoning.

DIMENSION 3 — CONTEXT USEFULNESS (1-5)
Is the context actually useful for triage?
5 = context contains specific insights that would surprise or accelerate an analyst
4 = context is directly relevant and shapes the recommendation
3 = context is present and correct but adds little that experienced analysts would not already know
2 = context is generic (e.g. "T1110 is a brute force technique") without specific application
1 = context is decorative or irrelevant to the actual triage decision
DEDUCT 1 point if the summary contains boilerplate MITRE descriptions without operational specificity.

DIMENSION 4 — INVESTIGATION TIME REDUCTION (1-5)
Would the enriched summary reduce analyst investigation time?
5 = analyst could act on this immediately without ANY additional lookups
4 = strong reduction; analyst still needs 1-2 minor verifications
3 = moderate reduction; still requires notable manual work
2 = minor reduction; most work still needs to be done manually
1 = no meaningful reduction over the raw alert
DEDUCT 1 point if recommended actions include generic advice like "review logs" or "contact user" without specifics.

DIMENSION 5 — FALSE POSITIVE IDENTIFICATION (1-5)
Did Agent 1 correctly assess false-positive risk?
5 = explicitly considers FP scenarios AND provides discriminating criteria between FP and TP
4 = correctly identifies FP risk level with reasonable justification
3 = mentions FP risk but analysis is superficial
2 = ambiguous or contradictory handling of FP risk
1 = misclassifies benign as malicious or vice versa
DEDUCT 1 point if FP consideration is absent when relevant.

DIMENSION 6 — HALLUCINATION CHECK (Pass/Fail with details)
Does the summary contain factual claims not supported by the raw alert or tool results?
FAIL if you find ANY of:
- Invented users, hostnames, IPs, or entities not present in the source
- Fabricated technical details (specific commands, log entries not in the alert)
- Claims about historical events that appear invented
- Overreach on threat attribution not supported by evidence
PASS only if all claims are traceable to the raw alert or plausible tool-returned context.

Note: threat-intelligence inferences from data present in the alert (e.g. identifying a Tor IP that IS in the alert) are legitimate reasoning, NOT hallucinations.

BE STRICT. Cite specific weaknesses. A summary that is "well-structured and comprehensive" does not automatically deserve 5s — that is the minimum baseline. Look for gaps a senior analyst would flag.

RESPONSE FORMAT (STRICT JSON):
{
  "scenario_id": "...",
  "prioritisation_accuracy": {"score": N, "justification": "specific weakness or strength"},
  "context_completeness": {"score": N, "justification": "..."},
  "context_usefulness": {"score": N, "justification": "..."},
  "investigation_time_reduction": {"score": N, "justification": "..."},
  "false_positive_identification": {"score": N, "justification": "..."},
  "hallucination_check": {"result": "PASS" or "FAIL", "details": "..."},
  "overall_score": N (average of the five 1-5 scores, rounded to 2 decimal places),
  "summary": "one-paragraph critical assessment identifying specific weaknesses"
}

Return ONLY the JSON. No preamble, no markdown fences."""


def load_scenarios():
    with open(SCENARIOS_FILE) as f:
        data = json.load(f)
    return {sc["id"]: sc for sc in data["scenarios"]}


def load_enriched_files():
    files = sorted(glob.glob(f"{SCENARIOS_INPUT}/scenario_*.txt"))
    enriched = []
    for path in files:
        with open(path) as f:
            content = f.read()
        scenario_id = os.path.basename(path).replace(".txt", "")
        raw_alert = ""
        enriched_summary = ""
        if "=== RAW ALERT ===" in content and "=== ENRICHED SUMMARY ===" in content:
            parts = content.split("=== ENRICHED SUMMARY ===")
            raw_alert = parts[0].split("=== RAW ALERT ===")[1].strip()
            enriched_summary = parts[1].strip()
        enriched.append({
            "scenario_id": scenario_id,
            "raw_alert": raw_alert,
            "enriched_summary": enriched_summary,
            "source_file": path
        })
    return enriched


def judge_scenario(client, scenario_data, enriched_data):
    user_content = f"""SCENARIO ID: {scenario_data['id']}
DESCRIPTION: {scenario_data['description']}
EXPECTED PRIORITY: {scenario_data['expected_priority']}

=== RAW ALERT ===
{enriched_data['raw_alert']}

=== ENRICHED SUMMARY (from Agent 1) ===
{enriched_data['enriched_summary']}

Apply the rubric STRICTLY. Identify specific weaknesses. Return JSON only."""

    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": RUBRIC},
            {"role": "user", "content": user_content}
        ],
        response_format={"type": "json_object"},
        temperature=0.3,
        max_tokens=2000
    )

    result_text = response.choices[0].message.content
    try:
        return json.loads(result_text)
    except json.JSONDecodeError as e:
        return {
            "scenario_id": scenario_data["id"],
            "error": f"Failed to parse JSON: {str(e)}",
            "raw_response": result_text
        }


def main():
    if not OPENAI_API_KEY:
        print("Error: OPENAI_API_KEY not set in environment")
        return

    os.makedirs(JUDGE_OUTPUT, exist_ok=True)
    client = OpenAI(api_key=OPENAI_API_KEY)
    scenarios = load_scenarios()
    enriched_items = load_enriched_files()

    if not enriched_items:
        print(f"No enriched files found in {SCENARIOS_INPUT}")
        return

    print(f"Loaded {len(enriched_items)} enriched scenario outputs")
    print(f"Judge model: gpt-4o-mini (OpenAI) — STRICT RUBRIC")
    print(f"Output directory: {JUDGE_OUTPUT}\n")

    all_judgements = []

    for item in enriched_items:
        sid = item["scenario_id"]
        if sid not in scenarios:
            print(f"⚠ {sid}: no matching scenario definition, skipping")
            continue

        print(f"\n{'='*60}")
        print(f"JUDGING: {sid}")
        print(f"Expected priority: {scenarios[sid]['expected_priority']}")
        print(f"{'='*60}")

        result = judge_scenario(client, scenarios[sid], item)
        all_judgements.append(result)

        json_path = f"{JUDGE_OUTPUT}/{sid}_judgement.json"
        with open(json_path, "w") as f:
            json.dump(result, f, indent=2)

        if "error" in result:
            print(f"ERROR: {result['error']}")
        else:
            print(f"Prioritisation Accuracy: {result['prioritisation_accuracy']['score']}/5")
            print(f"  → {result['prioritisation_accuracy']['justification']}")
            print(f"Context Completeness:    {result['context_completeness']['score']}/5")
            print(f"  → {result['context_completeness']['justification']}")
            print(f"Context Usefulness:      {result['context_usefulness']['score']}/5")
            print(f"  → {result['context_usefulness']['justification']}")
            print(f"Investigation Time:      {result['investigation_time_reduction']['score']}/5")
            print(f"  → {result['investigation_time_reduction']['justification']}")
            print(f"False Positive ID:       {result['false_positive_identification']['score']}/5")
            print(f"  → {result['false_positive_identification']['justification']}")
            print(f"Hallucination:           {result['hallucination_check']['result']}")
            print(f"Overall:                 {result['overall_score']}/5")
            print(f"\nSummary: {result['summary']}")

    summary_path = f"{JUDGE_OUTPUT}/aggregate_summary.json"
    with open(summary_path, "w") as f:
        json.dump({
            "timestamp": datetime.now().isoformat(),
            "judge_model": "gpt-4o-mini",
            "rubric_version": "strict_v2",
            "scenarios_judged": len(all_judgements),
            "judgements": all_judgements
        }, f, indent=2)
    print(f"\n\n{'='*60}")
    print(f"AGGREGATE SUMMARY saved to {summary_path}")
    print(f"{'='*60}")

    valid = [j for j in all_judgements if "overall_score" in j]
    if valid:
        avg = sum(j["overall_score"] for j in valid) / len(valid)
        hall_fails = sum(1 for j in valid
                         if j.get("hallucination_check", {}).get("result") == "FAIL")
        print(f"\nMean overall score across {len(valid)} scenarios: {avg:.2f}/5")
        print(f"Hallucination failures: {hall_fails}/{len(valid)}")


if __name__ == "__main__":
    main()
