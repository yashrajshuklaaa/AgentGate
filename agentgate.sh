#!/usr/bin/env bash
# Helper: learn | draft | audit | enforce | why HOST | logs
set -euo pipefail
cd "$(dirname "$0")"
NS=agentgate
POLICY=${POLICY:-policy.txt}
k() { kubectl -n "$NS" "$@"; }
logs() { k logs deploy/agentgate; }
build() { go build -o agentgate . ; }
cluster_policy() { k get configmap agentgate-config --ignore-not-found -o 'jsonpath={.data.policy\.txt}'; }

# apply MODE POLICYFILE: update the config and wait until the proxy sees it.
apply() {
  local dir want
  dir=$(mktemp -d)
  echo "$1" > "$dir/mode"
  cp "$2" "$dir/policy.txt"
  want=$(./agentgate status -config "$dir")
  k create configmap agentgate-config --from-file="$dir/mode" --from-file="$dir/policy.txt" \
    --dry-run=client -o yaml | kubectl apply -f -
  rm -rf "$dir"
  # Touching the pod makes the kubelet refresh the mounted files quickly.
  k annotate pod -l app=agentgate "agentgate/refresh=$(date +%s%N)" --overwrite >/dev/null
  echo "waiting for the proxy to load the change..."
  for _ in $(seq 60); do
    if [ "$(k exec deploy/agentgate -- /agentgate status -config /etc/agentgate)" = "$want" ]; then
      echo "now in $1 mode"; return
    fi
    sleep 2
  done
  echo "timed out waiting for the proxy" >&2; exit 1
}

# Start from the cluster's policy if there is no local copy, so rules are not lost.
local_policy() {
  [ -f "$POLICY" ] && return
  cluster_policy > "$POLICY".tmp && mv "$POLICY".tmp "$POLICY"
}

case "${1:-}" in
  learn)   build; local_policy; apply learn "$POLICY" ;;
  draft)   build; local_policy; logs | ./agentgate draft -policy "$POLICY" "${@:2}"
           echo "Review "$POLICY" before enforcing." ;;
  audit)   build; local_policy; apply audit "$POLICY" ;;
  enforce) build
           [ -f "$POLICY" ] || { echo "no "$POLICY": run draft first" >&2; exit 1; }
           apply enforce "$POLICY" ;;
  why)     build; logs | ./agentgate why "${2:?host}" ;;
  logs)    logs ;;
  *)       echo "usage: $0 learn|draft|audit|enforce|why HOST|logs"; exit 2 ;;
esac
