#!/usr/bin/env bash
# Helper: learn | draft | enforce | why HOST | logs
set -euo pipefail
cd "$(dirname "$0")"
NS=agentgate
k() { kubectl -n "$NS" "$@"; }
logs() { k logs deploy/agentgate; }
mode() {
  k patch deploy agentgate --type=json -p "[{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/args\",\"value\":$1}]"
  k rollout status deploy/agentgate
}
bin() { [ -x ./agentgate ] || go build -o agentgate . ; ./agentgate "$@"; }

case "${1:-}" in
  learn)   mode '["serve","-learn","-policy=/etc/agentgate/policy.txt"]' ;;
  draft)   logs | bin draft > policy.txt; echo "Review policy.txt before enforcing:"; cat policy.txt ;;
  enforce) k create configmap agentgate-policy --from-file=policy.txt --dry-run=client -o yaml | kubectl apply -f -
           mode '["serve","-policy=/etc/agentgate/policy.txt"]'
           k rollout restart deploy/agentgate; k rollout status deploy/agentgate ;;
  why)     logs | bin why "${2:?host}" ;;
  logs)    logs ;;
  *)       echo "usage: $0 learn|draft|enforce|why HOST|logs"; exit 2 ;;
esac
