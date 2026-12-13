#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
kind get clusters | grep -qx agentgate || kind create cluster --name agentgate
kubectl config use-context kind-agentgate
docker build -t agentgate:dev .
kind load docker-image agentgate:dev --name agentgate
kubectl apply -f deploy/agentgate.yaml -f deploy/agent.yaml
kubectl -n agentgate rollout status deploy/agentgate
kubectl -n agentgate wait --for=condition=Ready pod/my-agent --timeout=180s
agent() { kubectl -n agentgate exec my-agent -- curl -sS -o /dev/null -w '%{http_code}\n' --max-time 10 "$@" || true; }

echo "== 1. learn";   ./agentgate.sh learn
agent https://api.github.com
echo "== 2. draft";   ./agentgate.sh draft
echo "== 3. enforce"; ./agentgate.sh enforce
echo "allowed:";          agent https://api.github.com
echo "unknown site:";     agent https://example.com
echo "bypassing proxy:";  agent --noproxy '*' https://1.1.1.1
echo "== 4. why";     ./agentgate.sh why example.com
