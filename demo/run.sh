#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
kind get clusters | grep -qx agentgate || kind create cluster --name agentgate
kubectl config use-context kind-agentgate
docker build -t agentgate:dev .
kind load docker-image agentgate:dev --name agentgate
kubectl apply -f deploy/agentgate.yaml -f deploy/agent.yaml
kubectl -n agentgate rollout restart deploy/agentgate   # pick up a rebuilt image
kubectl -n agentgate rollout status deploy/agentgate
kubectl -n agentgate wait --for=condition=Ready pod/my-agent --timeout=180s
# Prints "<proxy CONNECT status> <final status>"; 000 means no response.
agent() { kubectl -n agentgate exec my-agent -- curl -s -o /dev/null -w '%{http_connect} %{http_code}' --max-time 10 "$@" 2>/dev/null || true; }
expect() { # name, wanted, got
  if [ "$2" = "$3" ]; then echo "PASS $1 ($3)"; else echo "FAIL $1: wanted '$2', got '$3'"; exit 1; fi
}

echo "== 1. learn";   ./agentgate.sh learn
out=$(agent https://api.github.com); expect "learn: github" 200 "${out%% *}"
echo "== 2. draft";   ./agentgate.sh draft
echo "== 3. enforce"; ./agentgate.sh enforce
out=$(agent https://api.github.com); expect "allowed site" 200 "${out%% *}"
expect "unknown site"    "403 000" "$(agent https://example.com)"
expect "bypassing proxy" "000 000" "$(agent --noproxy '*' https://1.1.1.1)"
echo "== 4. why";     ./agentgate.sh why example.com
