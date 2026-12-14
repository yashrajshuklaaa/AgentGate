# Roadmap

Goal: name-based egress control for untrusted AI agents on Kubernetes.
NetworkPolicy confines the agent; AgentGate is the policy point outside it.
This is a plan, not a promise. Ideas and bug reports are welcome as issues.

## Next
1. **Keys stay out of the agent.** The agent calls a local name; AgentGate adds
   the API key and connects to the real API over HTTPS.
2. **Check TLS SNI** against the CONNECT host, without decrypting traffic.
3. **Policy fingerprint in every log line**, to tell which policy decided.
4. **Named in-cluster services** (for example a local LLM), without opening
   other private addresses.
5. **One policy per agent**, based on an identity the agent cannot fake.

## Later, only if users need it
SPIFFE identity, Kubernetes custom resources, Gateway API integration,
OpenTelemetry.

## Not planned for now
Node-level confinement, per-Actor identity inside one Pod, TLS interception.
