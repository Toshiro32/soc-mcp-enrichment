#!/bin/bash
cd ~/siem-project
docker-compose up -d

echo "Waiting for Elasticsearch..."
until curl -s -u elastic:elastic123 http://localhost:9200 > /dev/null 2>&1; do
  echo "  ...still waiting"
  sleep 5
done
echo "Elasticsearch is up."

curl -s -X POST -u elastic:elastic123 \
  "http://localhost:9200/_security/user/kibana_system/_password" \
  -H "Content-Type: application/json" \
  -d '{"password":"kibana123"}' > /dev/null

docker restart kibana

echo "Waiting for Kibana..."
until curl -s -u elastic:elastic123 http://localhost:5601/api/status 2>/dev/null | grep -q '"level":"available"'; do
  echo "  ...still waiting"
  sleep 5
done
echo "Kibana is up and available."
