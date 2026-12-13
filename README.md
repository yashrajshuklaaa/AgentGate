<p align="center"><img src="docs/assets/agentgate-logo.png" alt="AgentGate logo" width="360"></p>

# AgentGate

Learn what an AI agent talks to, then block everything else.

Inspired by Antonio Ojea's "Kubernetes Networking for the Agentic Era".
This is a small learning project, not an implementation of that design.

## Run the demo
Needs Docker, kind (v0.24+, so NetworkPolicy is enforced), kubectl and Go 1.22+.

    ./demo/run.sh

## Daily use
    ./agentgate.sh learn            # record destinations (allows public ones)
    ./agentgate.sh draft            # add new destinations to policy.txt - REVIEW IT
    ./agentgate.sh audit            # allow, but log what WOULD be blocked
    ./agentgate.sh enforce          # apply it
    ./agentgate.sh why example.com  # explain a decision

Switching modes does not restart the proxy, so its logs are kept. `draft` only
adds to `policy.txt`; remove lines yourself to revoke access. It will add a
removed destination again if the logs still show it from learn mode.

## What maps to the doc
| Doc idea | Here |
|---|---|
| Fail-closed confinement | NetworkPolicy: agent reaches only the proxy |
| Address by name, not IP | `host:port` allowlist |
| Policy before DNS lookup | unknown names are never resolved |
| Anti-SSRF / rebinding | non-public IPs blocked; dials the checked IP |
| No TLS MITM | CONNECT passthrough |

## Limits
- One agent and one policy. No Pod or Actor identity, no mTLS.
- Only tools that honor the proxy variables work. Others are blocked.
- Hostname is checked from the CONNECT request, not TLS SNI, so another site
  on the same CDN could be reached through an allowed tunnel.
- Learn and audit modes are permissive. Run only trusted tasks in them.
- Logs live in the proxy pod: run `draft` before anything replaces the pod.
- At most 256 concurrent connections (`-max-conns`). No idle timeout yet.
- IPv4 kind defaults assumed (Service IP 10.96.200.200).

## Security
See [SECURITY.md](SECURITY.md) for the threat model and how to report a problem.
