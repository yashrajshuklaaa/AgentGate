<p align="center"><img src="docs/assets/agentgate-logo.png" alt="AgentGate logo" width="360"></p>

# AgentGate

Learn what an AI agent talks to, then block everything else.

Inspired by "Kubernetes Networking for the Agentic Era".
This is a small learning project, not an implementation of that design.

## Run the demo
Needs Docker, kind (v0.24+, so NetworkPolicy is enforced), kubectl and Go 1.22+.

    ./demo/run.sh

## Daily use
    ./agentgate.sh learn            # record destinations (allows public ones)
    ./agentgate.sh draft            # asks before adding each new destination
    ./agentgate.sh audit            # allow, but log what WOULD be blocked
    ./agentgate.sh enforce          # apply it
    ./agentgate.sh why example.com  # explain a decision

Switching modes does not restart the proxy, so its logs are kept. `draft` asks
before adding each new destination (the default answer is no) and never removes
lines; remove them yourself to revoke access. `-yes` adds without asking.

## Keep API keys out of the agent
    ./agentgate.sh key groq     # asks for the key; also: openai, anthropic
    ./agentgate.sh keys         # list routes (keys are never shown)
    ./agentgate.sh unkey groq

The agent uses `http://groq.agentgate/openai/v1` as its base URL, with any dummy
key. AgentGate adds the real key and calls `api.groq.com` over HTTPS. For other
APIs: `./agentgate.sh key NAME HOST HEADER [PREFIX]`.
Check which models your key can use with
`curl http://groq.agentgate/openai/v1/models`. Reasoning models spend part of
`max_tokens` on thinking, so a small limit can return an empty answer.

## Use a model running in the cluster
Private addresses are blocked by default. To let agents reach one in-cluster
service (for example Ollama), add one line to `policy.txt`:

    internal ollama.models.svc.cluster.local:11434

The agent then uses `http://ollama.models.svc.cluster.local:11434`. Only that
exact name and port may resolve to a private address. Wildcards, other names,
loopback and cloud metadata addresses stay blocked. It works in audit and
enforce modes, not in learn mode (add the line by hand). Try it with
`./test/internal.sh`.

## What maps to the doc
| Doc idea | Here |
|---|---|
| Fail-closed confinement | NetworkPolicy: agent reaches only the proxy |
| Address by name, not IP | `host:port` allowlist |
| Policy before DNS lookup | unknown names are never resolved |
| Anti-SSRF / rebinding | non-public IPs blocked; dials the checked IP |
| No TLS MITM | CONNECT passthrough |

## Tested tools
Run `./test/compat.sh` to check them in your cluster. Tested in kind on GitHub
Codespaces with the MSS setting from Troubleshooting.

| Tool | Result |
|---|---|
| curl, pip, npm, go get, git over HTTPS | works |
| OpenAI Python SDK (normal and streaming) | works, key added by AgentGate |
| OpenAI Node SDK (Node 24, `NODE_USE_ENV_PROXY=1`) | works, key added by AgentGate |
| LangChain + LangGraph agent with a tool call (Groq) | works, key added by AgentGate |
| Ollama local model (qwen2.5:0.5b) via an `internal` rule | works; direct access still blocked |
| Aider 0.86 (coding agent) | works; its extra call to `raw.githubusercontent.com` can stay blocked |
| Node.js `fetch` and OpenAI Node SDK | only with `NODE_USE_ENV_PROXY=1` (Node 24); key routes work over CONNECT since v0.5.1 |

## Limits
- One agent and one policy. No Pod or Actor identity, no mTLS.
- Only tools that honor the proxy variables work. Others are blocked.
- In enforce mode the TLS server name (SNI) must equal the CONNECT host. Traffic
  is not decrypted, so the HTTP `Host` header inside TLS is not checked.
  Clients that send no server name, split the hello over several records or use
  Encrypted Client Hello are refused. Server-first ports (21, 22, 25, 110, 143,
  587, 3306) are not checked.
- Learn and audit modes are permissive. Run only trusted tasks in them.
- Logs live in the proxy pod: run `draft` before anything replaces the pod.
- At most 256 concurrent connections (`-max-conns`). No idle timeout yet.
- IPv4 kind defaults assumed (Service IP 10.96.200.200).

## Troubleshooting
**A client times out although AgentGate logs `allow`** (seen with `pip` in kind
on GitHub Codespaces). A large TLS hello failed while a small one worked, which
points to large packets being lost on the network path. Limiting the TCP segment
size on the kind node fixed it (the setting is lost when the node restarts):

    docker exec agentgate-control-plane iptables -t mangle -A FORWARD -p tcp \
      --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360

## Security
See [SECURITY.md](SECURITY.md) for the threat model and how to report a problem.
