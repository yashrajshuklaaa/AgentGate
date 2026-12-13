#!/usr/bin/env bash
# Helper: learn | draft | audit | enforce | why HOST | logs
set -euo pipefail
cd "$(dirname "$0")"
NS=agentgate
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
  [ -f policy.txt ] && return
  cluster_policy > policy.txt.tmp && mv policy.txt.tmp policy.txt
}

case "${1:-}" in
  learn)   build; local_policy; apply learn policy.txt ;;
  draft)   build; local_policy; logs | ./agentgate draft -policy policy.txt
           echo "Review policy.txt before enforcing." ;;
  audit)   build; local_policy; apply audit policy.txt ;;
  enforce) build
           [ -f policy.txt ] || { echo "no policy.txt: run draft first" >&2; exit 1; }
           apply enforce policy.txt ;;
  why)     build; logs | ./agentgate why "${2:?host}" ;;
  logs)    logs ;;
  *)       echo "usage: $0 learn|draft|audit|enforce|why HOST|logs"; exit 2 ;;
esac
