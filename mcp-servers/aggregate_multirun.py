"""
Aggregate multi-run results into summary statistics per scenario.
Computes overall score from the five dimension scores rather than
trusting the judge's overall_score field, which is inconsistent.
"""

import json
import os
import glob
import statistics
from collections import Counter

RESULTS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results")
MULTIRUN_DIR = f"{RESULTS_DIR}/multirun"

DIMENSIONS = [
    "prioritisation_accuracy",
    "context_completeness",
    "context_usefulness",
    "investigation_time_reduction",
    "false_positive_identification"
]


def compute_overall(judgement):
    """Compute overall score as mean of the 5 dimension scores"""
    scores = []
    for d in DIMENSIONS:
        v = judgement.get(d, {}).get("score")
        if isinstance(v, (int, float)) and 1 <= v <= 5:
            scores.append(v)
    if not scores or len(scores) < 5:
        return None
    return round(sum(scores) / len(scores), 2)


def aggregate_scenario(scenario_dir):
    judgements = []
    for path in sorted(glob.glob(f"{scenario_dir}/run_*_judgement.json")):
        with open(path) as f:
            j = json.load(f)
        if "error" not in j:
            judgements.append(j)

    if not judgements:
        return {"error": "no valid judgements", "n": 0}

    n = len(judgements)

    # Priority stability
    priorities = [j.get("recommended_priority_by_agent1", "UNKNOWN") for j in judgements]
    priority_counter = Counter(priorities)
    mode_priority, mode_count = priority_counter.most_common(1)[0]
    priority_stability = mode_count / n

    # Dimension score stats — reject values outside 1-5 as invalid
    dims = {d: [] for d in DIMENSIONS}
    for j in judgements:
        for d in DIMENSIONS:
            v = j.get(d, {}).get("score")
            if isinstance(v, (int, float)) and 1 <= v <= 5:
                dims[d].append(v)

    dim_stats = {}
    for d, values in dims.items():
        if values:
            dim_stats[d] = {
                "n": len(values),
                "mean": round(statistics.mean(values), 2),
                "stdev": round(statistics.stdev(values), 2) if len(values) > 1 else 0,
                "min": min(values),
                "max": max(values)
            }

    # Overall score — compute ourselves from dimension scores
    overall_scores = [compute_overall(j) for j in judgements]
    overall_scores = [s for s in overall_scores if s is not None]
    overall_stats = {}
    if overall_scores:
        overall_stats = {
            "n": len(overall_scores),
            "mean": round(statistics.mean(overall_scores), 2),
            "stdev": round(statistics.stdev(overall_scores), 2) if len(overall_scores) > 1 else 0,
            "min": min(overall_scores),
            "max": max(overall_scores)
        }

    # Hallucination rate
    halls = [j.get("hallucination_check", {}).get("result", "PASS") for j in judgements]
    hall_fails = sum(1 for h in halls if h == "FAIL")
    hall_rate = hall_fails / n

    return {
        "n_runs": n,
        "priority_stability": round(priority_stability, 3),
        "priority_distribution": dict(priority_counter),
        "modal_priority": mode_priority,
        "overall_score": overall_stats,
        "dimensions": dim_stats,
        "hallucination_fails": hall_fails,
        "hallucination_rate": round(hall_rate, 3)
    }


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", choices=["baseline", "large"], default="baseline")
    args = parser.parse_args()

    config_dir = f"{MULTIRUN_DIR}/{args.config}"
    if not os.path.isdir(config_dir):
        print(f"No results directory found for config '{args.config}'")
        return

    scenario_dirs = sorted([d for d in glob.glob(f"{config_dir}/scenario_*") if os.path.isdir(d)])

    summary = {
        "config": args.config,
        "scenarios": {}
    }

    print(f"\n{'='*72}")
    print(f"MULTI-RUN AGGREGATE — {args.config}")
    print(f"Overall score computed as mean of 5 dimensions (1-5 scale)")
    print(f"{'='*72}\n")

    for d in scenario_dirs:
        sid = os.path.basename(d)
        stats = aggregate_scenario(d)
        summary["scenarios"][sid] = stats

        print(f"── {sid}")
        print(f"   n = {stats.get('n_runs', 0)}")
        if "priority_stability" in stats:
            print(f"   Modal priority:      {stats['modal_priority']}")
            print(f"   Priority stability:  {stats['priority_stability']*100:.0f}%")
            print(f"   Distribution:        {stats['priority_distribution']}")
        if stats.get("overall_score"):
            o = stats["overall_score"]
            print(f"   Overall score (1-5): {o['mean']} ± {o['stdev']} (min {o['min']}, max {o['max']})")
        if stats.get("dimensions"):
            print(f"   Per-dimension means:")
            for d_name, ds in stats["dimensions"].items():
                short = d_name.replace("_", " ").title()[:32]
                print(f"     {short:<34} {ds['mean']} ± {ds['stdev']}")
        print(f"   Hallucination fails: {stats.get('hallucination_fails', 0)}/{stats.get('n_runs', 0)}")
        print()

    all_scores = []
    all_hall = 0
    total_runs = 0
    for sid, stats in summary["scenarios"].items():
        if stats.get("overall_score"):
            all_scores.append(stats["overall_score"]["mean"])
        all_hall += stats.get("hallucination_fails", 0)
        total_runs += stats.get("n_runs", 0)

    print(f"{'='*72}")
    if all_scores:
        print(f"Mean of scenario means:     {round(statistics.mean(all_scores), 2)}/5")
    print(f"Total runs:                 {total_runs}")
    if total_runs:
        print(f"Total hallucination fails:  {all_hall} ({round(all_hall/total_runs*100, 1)}%)")
    print(f"{'='*72}\n")

    out_path = f"{config_dir}/aggregate_stats.json"
    with open(out_path, "w") as f:
        json.dump(summary, f, indent=2)
    print(f"Saved to {out_path}")


if __name__ == "__main__":
    main()
