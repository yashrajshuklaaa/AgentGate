#!/usr/bin/env bash
# Run real tools through AgentGate and report what works.
# Usage: ./test/compat.sh        (run "./agentgate.sh key groq" first to test an LLM API)
#        ./test/compat.sh clean  (delete the test pods)
set -uo pipefail
cd "$(dirname "$0")/.."
NS=agentgate
PROXY=http://10.96.200.200:8080
k() { kubectl -n "$NS" "$@"; }

if [ "${1:-}" = clean ]; then k delete pod t-python t-node t-go t-git --ignore-not-found; exit; fi

# Avoids the large-packet timeout seen on Codespaces (see README, Troubleshooting).
MSS=(FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360)
node=agentgate-control-plane
docker exec $node iptables -t mangle -C "${MSS[@]}" 2>/dev/null || docker exec $node iptables -t mangle -A "${MSS[@]}"

pod() { # name image
  k get pod "$1" >/dev/null 2>&1 || k run "$1" --image="$2" --labels=role=agent \
    --env=HTTPS_PROXY=$PROXY --env=HTTP_PROXY=$PROXY \
    --env=https_proxy=$PROXY --env=http_proxy=$PROXY \
    --overrides='{"spec":{"automountServiceAccountToken":false}}' --command -- sleep infinity
}
pod t-python python:3.13-slim
pod t-node node:24-slim
pod t-go golang:1.27-alpine
pod t-git alpine/git
k wait --for=condition=Ready pod t-python t-node t-go t-git my-agent --timeout=300s || exit 1

mkdir -p compat-logs
results=()
try() { # name pod command
  if timeout 150 kubectl -n "$NS" exec "$2" -- sh -c "$3" >"compat-logs/$1.log" 2>&1
  then results+=("PASS  $1"); else results+=("FAIL  $1   (compat-logs/$1.log)"); fi
  echo "${results[-1]}"
}

tryx() { # like try, but the tool is known to fail: name pod command reason
  if timeout 150 kubectl -n "$NS" exec "$2" -- sh -c "$3" >"compat-logs/$1.log" 2>&1
  then results+=("PASS  $1   (unexpected: it now works without a flag)")
  else results+=("EXPECTED-FAIL  $1   ($4)"); fi
  echo "${results[-1]}"
}

try curl        my-agent 'curl -sSf -o /dev/null https://api.github.com'
try huggingface my-agent 'curl -sSfL -o /dev/null https://huggingface.co/openai-community/gpt2/resolve/main/config.json'
try pip         t-python 'pip install --no-cache-dir --retries 1 --target /tmp/p$$ flask'
try npm         t-node   'mkdir -p /tmp/n$$ && cd /tmp/n$$ && npm install --no-audit --no-fund --fetch-retries=1 express'
tryx node-fetch t-node   'node -e "fetch(\"https://api.github.com\").then(r=>process.exit(r.ok?0:1))"' 'plain Node ignores proxy variables; set NODE_USE_ENV_PROXY=1'
try node-fetch-with-env-flag t-node 'NODE_USE_ENV_PROXY=1 node -e "fetch(\"https://api.github.com\").then(r=>process.exit(r.ok?0:1))"'
try go-get      t-go     'mkdir -p /tmp/g$$ && cd /tmp/g$$ && go mod init t && GOFLAGS=-modcacherw GOMODCACHE=/tmp/m$$ go get golang.org/x/text@latest'
try git-clone   t-git    'git clone --depth 1 https://github.com/octocat/Hello-World /tmp/r$$'
if k exec deploy/agentgate -- /agentgate keys | grep -q '^groq\.agentgate '; then
  try llm-groq my-agent 'curl -sSf -o /dev/null http://groq.agentgate/openai/v1/models'
fi
echo
echo "=== mode: $(k exec deploy/agentgate -- /agentgate status -config /etc/agentgate | cut -d' ' -f1)"
printf '%s\n' "${results[@]}"
if printf '%s\n' "${results[@]}" | grep -q '^FAIL'; then
  echo
  echo "A FAIL in enforce mode usually means the host is not in your policy."
  echo "Check with: ./agentgate.sh logs | grep deny    or    ./agentgate.sh why HOST"
fi
