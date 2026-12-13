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
| Proxy down or restarted | agent has no other route | demo |

## What it does not protect against
- Data sent to an approved destination.
- Another site on a shared CDN, reached through an approved tunnel (TLS SNI and
  content are not inspected).
- Anything allowed while in learn or audit mode.
- Another workload labelled `role: agent` in the namespace: there is one shared
  policy and no workload identity.
- A compromised node, proxy or cluster administrator.

## Reporting a problem
Please use **Security > Report a vulnerability** on GitHub rather than a public
issue.
