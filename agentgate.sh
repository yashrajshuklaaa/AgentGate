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

refresh() { k annotate pod -l app=agentgate "agentgate/refresh=$(date +%s%N)" --overwrite >/dev/null; }

# key NAME [UPSTREAM HEADER [PREFIX]]: agents then call http://NAME.agentgate
set_key() {
  local name=${1:?name} host header prefix key line want
  case "$name" in
    groq)      host=api.groq.com      header=Authorization prefix="Bearer " ;;
    openai)    host=api.openai.com    header=Authorization prefix="Bearer " ;;
    anthropic) host=api.anthropic.com header=x-api-key     prefix="" ;;
    *)         host=${2:?upstream host} header=${3:?header name} prefix=${4:-} ;;
  esac
  [[ $name =~ ^[a-z0-9-]+$ ]] || { echo "name: a-z, 0-9 and - only" >&2; exit 1; }
  if [ -t 0 ]; then read -rsp "API key for $name (hidden): " key; echo; else read -r key; fi
  [[ $key =~ ^[A-Za-z0-9._~+/=-]+$ ]] || { echo "that does not look like an API key" >&2; exit 1; }
  line="$host $header $prefix$key"
  k get secret agentgate-keys >/dev/null 2>&1 || k create secret generic agentgate-keys >/dev/null
  # Sent on stdin so the key does not show up in the process list.
  printf '{"data":{"%s":"%s"}}' "$name" "$(printf '%s' "$line" | base64 | tr -d '\n')" |
    k patch secret agentgate-keys --type merge --patch-file /dev/stdin >/dev/null
  want="$name.agentgate -> $host ($header) $(printf '%s' "$line" | sha256sum | cut -c1-12)"
  refresh
  echo "waiting for the proxy to load the key..."
  for _ in $(seq 90); do
    if k exec deploy/agentgate -- /agentgate keys | grep -qxF "$want"; then
      echo "ready: agents can call http://$name.agentgate"; return
    fi
    sleep 2
  done
  echo "timed out waiting for the proxy" >&2; exit 1
}

case "${1:-}" in
  learn)   build; local_policy; apply learn "$POLICY" ;;
  draft)   build; local_policy; logs | ./agentgate draft -policy "$POLICY" "${@:2}"
           echo "Review $POLICY before enforcing." ;;
  audit)   build; local_policy; apply audit "$POLICY" ;;
  enforce) build
           [ -f "$POLICY" ] || { echo "no $POLICY: run draft first" >&2; exit 1; }
           apply enforce "$POLICY" ;;
  key)     set_key "${@:2}" ;;
  unkey)   k patch secret agentgate-keys --type merge -p "{\"data\":{\"${2:?name}\":null}}" >/dev/null
           refresh; echo "removed $2 (the proxy drops it shortly)" ;;
  status)  k exec deploy/agentgate -- /agentgate status -config /etc/agentgate
           k exec deploy/agentgate -- /agentgate keys ;;
  keys)    k exec deploy/agentgate -- /agentgate keys ;;
  why)     build; logs | ./agentgate why "${2:?host}" ;;
  logs)    logs ;;
  *)       echo "usage: $0 learn|draft|audit|enforce|why HOST|logs|status|key NAME|unkey NAME|keys"; exit 2 ;;
esac
