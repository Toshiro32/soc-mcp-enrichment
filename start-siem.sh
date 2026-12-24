#!/bin/bash
# Starts the Elastic lab. Requires a .env file (cp .env.example .env).
set -euo pipefail
cd "$(dirname "$0")"
set -a; source .env; set +a

docker compose up -d

echo "Waiting for Elasticsearch..."
until curl -s -u "elastic:${ELASTIC_PASSWORD}" http://localhost:9200 > /dev/null 2>&1; do
  echo "  ...still waiting"
  sleep 5
done
echo "Elasticsearch is up."

# Kibana connects as kibana_system; set its password to match .env
curl -s -X POST -u "elastic:${ELASTIC_PASSWORD}" \
  "http://localhost:9200/_security/user/kibana_system/_password" \
  -H "Content-Type: application/json" \
  -d "{\"password\":\"${KIBANA_PASSWORD}\"}" > /dev/null

docker restart kibana

echo "Waiting for Kibana..."
until curl -s -u "elastic:${ELASTIC_PASSWORD}" http://localhost:5601/api/status 2>/dev/null | grep -q '"level":"available"'; do
  echo "  ...still waiting"
  sleep 5
done
echo "Kibana is up and available."
