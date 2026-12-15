# Security

AgentGate is an early prototype. Do not rely on it as your only control.

## What it assumes
The agent's code is untrusted. The cluster, its nodes, the proxy, the policy and
a CNI that enforces NetworkPolicy are trusted.

## What it protects against (in enforce mode)
| Threat | Control | Checked by |
|---|---|---|
| Connecting around the proxy, or using DNS | NetworkPolicy | demo |
| Unapproved hostname or port | allowlist, checked before DNS | tests, demo |
| Reaching private or metadata IPs, DNS rebinding | every resolved IP is checked, then dialed | tests |
| Reaching other in-cluster services | private IPs blocked unless an exact `internal` rule names the service | tests, `test/internal.sh` |
| The agent reading API keys | the proxy adds them to requests | tests, demo |
| Proxy down or restarted | agent has no other route | demo |

## What it does not protect against
- Data sent to an approved destination.
- Another site on a shared CDN, reached through an approved tunnel (TLS SNI and
  content are not inspected).
- Anything allowed while in learn or audit mode.
- Another workload labelled `role: agent` in the namespace: there is one shared
  policy and no workload identity.
- **Use** of a configured API key: every agent pod can call every key route, in
  any mode, and do anything that key allows. Use keys with low limits.
- Eavesdropping inside the cluster: agent to proxy is plain HTTP on key routes.
- An API that echoes request headers back to the caller.
- A compromised node, proxy or cluster administrator.

## Reporting a problem
Please use **Security > Report a vulnerability** on GitHub rather than a public
issue.
