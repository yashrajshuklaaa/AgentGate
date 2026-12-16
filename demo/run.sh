#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
POLICY=$(mktemp); export POLICY   # throwaway, not your policy.txt
trap 'rm -f "$POLICY"' EXIT
kind get clusters | grep -qx agentgate || kind create cluster --name agentgate
kubectl config use-context kind-agentgate
docker build -t agentgate:dev .
kind load docker-image agentgate:dev --name agentgate
kubectl apply -f deploy/agentgate.yaml
# A new namespace gets its default service account a moment later; creating
# the agent pod before that fails (seen once in CI).
for _ in $(seq 30); do kubectl -n agentgate get serviceaccount default >/dev/null 2>&1 && break; sleep 1; done
kubectl apply -f deploy/agent.yaml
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
echo "== 2. draft";   ./agentgate.sh draft -yes
echo "== 3. audit";   ./agentgate.sh audit
out=$(agent https://example.com); expect "audit: unknown site still works" 200 "${out%% *}"
expect "audit: metadata IP blocked" "000 403" "$(agent http://169.254.169.254/)"
./agentgate.sh why example.com
echo "== 4. enforce"; ./agentgate.sh enforce
out=$(agent https://api.github.com); expect "allowed site" 200 "${out%% *}"
expect "unknown site"    "403 000" "$(agent https://example.com)"
expect "bypassing proxy" "000 000" "$(agent --noproxy '*' https://1.1.1.1)"
echo "== 5. proxy down"
kubectl -n agentgate scale deploy/agentgate --replicas=0
kubectl -n agentgate wait --for=delete pod -l app=agentgate --timeout=60s
expect "down: via proxy"    "000 000" "$(agent https://api.github.com)"
expect "down: direct"       "000 000" "$(agent --noproxy '*' https://1.1.1.1)"
echo "== 6. restart"
kubectl -n agentgate scale deploy/agentgate --replicas=1
kubectl -n agentgate rollout status deploy/agentgate
# The new pod needs a moment to receive traffic.
for _ in $(seq 15); do out=$(agent https://api.github.com); [ "${out%% *}" = 200 ] && break; sleep 2; done
expect "restart: allowed site" 200 "${out%% *}"
expect "restart: still enforcing" "403 000" "$(agent https://example.com)"
echo "== 7. why";     ./agentgate.sh why example.com
echo "== 8. keys stay outside the agent"
echo not-a-real-token | ./agentgate.sh key demo api.github.com Authorization "Bearer "
# GitHub answers 401 to a bad token, which shows the proxy added it.
expect "key added by the proxy" "000 401" "$(agent http://demo.agentgate/rate_limit)"
./agentgate.sh unkey demo
for _ in $(seq 60); do out=$(agent http://demo.agentgate/rate_limit); [ "$out" = "000 403" ] && break; sleep 2; done
expect "key removed" "000 403" "$out"
echo "== 9. TLS server name must match the approved host"
# CONNECT goes to the approved host, but the TLS hello asks for another name.
expect "server name mismatch cut off" "200 000" "$(agent --connect-to evil.test:443:api.github.com:443 https://evil.test)"
out=$(agent https://api.github.com); expect "matching server name works" 200 "${out%% *}"
