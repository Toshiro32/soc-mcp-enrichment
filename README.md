# SOC MCP Enrichment Framework

MSc Cybersecurity dissertation project Coventry University, Module 7005SCN.

**Title:** *Design and Evaluation of an MCP-Based Contextual Enrichment Framework for SOC Alert Investigation*

**Author:** Youssef Moumsik (SID: 16485877)

---

## Overview

This project designs and evaluates a Model Context Protocol (MCP) based framework
for automating the context-gathering stage of SOC alert triage. The framework
combines an Elastic Stack SIEM with a consolidated MCP context server, an
MCP-client enrichment agent (Agent 1, Claude-based), and a cross-provider
judge agent (Agent 2, OpenAI-based).

---

## Repository Structure

- `mcp-servers/` Python source code for the MCP server, both agents, and the
  multi-run driver, plus the JSON reference datasets used in scenarios mode.
- `results/` Evaluation outputs from single-run and multi-run experiments
  under two model configurations (baseline and large).
- `docker-compose.yml` Elastic Stack lab environment (Elasticsearch, Kibana,
  Filebeat).
- `start-siem.sh` Startup script for the lab environment.
- `.env.example` Template for lab credentials (copy to `.env`, which is gitignored).

Elasticsearch and Kibana are bound to `127.0.0.1` only. Credentials are never
committed; API keys are read from environment variables.

---

## Key Files

| File | Purpose |
|------|---------|
| `mcp-servers/context_server.py` | MCP server exposing four context tools |
| `mcp-servers/agent1_mcp.py` | Enrichment agent (Agent 1) with dual live/scenarios mode |
| `mcp-servers/agent2_judge.py` | Judge agent (Agent 2), cross-provider scoring |
| `mcp-servers/run_multirun.py` | Multi-run driver (10 runs per scenario per config) |
| `mcp-servers/aggregate_multirun.py` | Statistics aggregator |
| `mcp-servers/scenarios.json` | Six evaluation scenarios |
| `mcp-servers/user_context.json` | Fictional user directory |
| `mcp-servers/asset_context.json` | Fictional asset register |
| `mcp-servers/mitre_context.json` | MITRE ATT&CK reference data |
| `mcp-servers/synthetic_history.json` | Synthetic historical events |

---

## Prerequisites

- Ubuntu 22.04 LTS (VirtualBox VM)
- Docker and Docker Compose
- Python 3.12 (isolated venv required due to a Python 3.10 asyncio/anyio
  incompatibility with the MCP client)
- Anthropic API key (`ANTHROPIC_API_KEY`)
- OpenAI API key (`OPENAI_API_KEY`)

---

## How to Run

1. Create your config and start the ELK stack:
```bash
   cp .env.example .env      # then edit the passwords (openssl rand -hex 16)
   ./start-siem.sh
```

2. Activate the Python virtual environment:
```bash
   source venv/bin/activate
```

3. Set API keys:
```bash
   export ANTHROPIC_API_KEY="Key here"
   export OPENAI_API_KEY="Key here"
   export ES_PASS="<same as ELASTIC_PASSWORD in .env>"
```

4. Run Agent 1 in scenarios mode:
```bash
   python mcp-servers/agent1_mcp.py --mode scenarios
```

5. Run Agent 2 to score the enriched outputs:
```bash
   python mcp-servers/agent2_judge.py
```

6. Run the full multi-run evaluation:
```bash
   python mcp-servers/run_multirun.py --config baseline
   python mcp-servers/run_multirun.py --config large
   python mcp-servers/aggregate_multirun.py --config baseline
   python mcp-servers/aggregate_multirun.py --config large
```

---

## Evaluation Results

- **Baseline configuration** (`claude-haiku-4-5` + `gpt-4o-mini`): mean 4.01/5
- **Large configuration** (`claude-sonnet-4-5` + `gpt-4o`): mean 4.04/5
- **120 total runs** across two configurations
- **Zero hallucinations** detected across all runs
- **Mean priority stability** improved from 78.3% (baseline) to 90% (large)

Full statistics: `results/multirun/{baseline,large}/aggregate_stats.json`

---



