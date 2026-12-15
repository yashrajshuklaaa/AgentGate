#!/bin/bash
# Checks the "internal" policy rule with a stand-in model server in the cluster.
cd "$(dirname "$0")/.." || exit 1
NS=agentgate
SVC=llm.models.svc.cluster.local
P=http://10.96.200.200:8080
# Make sure the cluster runs this checkout, not an older image.
docker build -q -t agentgate:dev . >/dev/null
kind load docker-image agentgate:dev --name agentgate >/dev/null
kubectl -n $NS rollout restart deploy/agentgate >/dev/null
kubectl -n $NS rollout status deploy/agentgate --timeout=120s >/dev/null

tmp=$(mktemp)
echo "internal $SVC:8000" > "$tmp"

kubectl create namespace models --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n models apply -f - >/dev/null <<'EOF'
apiVersion: apps/v1
kind: Deployment
metadata: {name: llm}
spec:
  replicas: 1
  selector: {matchLabels: {app: llm}}
  template:
    metadata: {labels: {app: llm}}
    spec:
      automountServiceAccountToken: false
      containers:
      - name: llm
        image: python:3.12-slim
        command: ["sh", "-c", "mkdir -p /srv/v1 && echo '{\"data\":[{\"id\":\"stand-in-llm\"}]}' > /srv/v1/models && cd /srv && exec python -m http.server 8000"]
---
apiVersion: v1
kind: Service
metadata: {name: llm}
spec:
  selector: {app: llm}
  ports: [{port: 8000}]
EOF
kubectl -n models rollout status deploy/llm --timeout=180s || exit 1

kubectl -n $NS delete pod int-agent --ignore-not-found >/dev/null
kubectl -n $NS run int-agent --image=python:3.12-slim --labels=role=agent \
  --env=HTTP_PROXY=$P --env=http_proxy=$P --env=HTTPS_PROXY=$P --env=https_proxy=$P \
  --overrides='{"spec":{"automountServiceAccountToken":false}}' --command -- sleep infinity >/dev/null
kubectl -n $NS wait --for=condition=Ready pod/int-agent --timeout=180s >/dev/null

POLICY="$tmp" ./agentgate.sh enforce

kubectl -n $NS exec -i int-agent -- python - <<EOF
import urllib.request, urllib.error
def code(url, proxy=True):
    h = urllib.request.ProxyHandler(None if proxy else {})
    try:
        r = urllib.request.build_opener(h).open(url, timeout=8)
        return r.status, r.read().decode()[:80]
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception as e:
        return 0, type(e).__name__
def check(name, ok, got):
    print(("PASS " if ok else "FAIL ") + name, got)
c, b = code("http://$SVC:8000/v1/models")
check("named service works through the proxy", c == 200 and "stand-in-llm" in b, (c, b))
c, _ = code("http://kube-dns.kube-system.svc.cluster.local:9153/")
check("other cluster service refused", c == 403, c)
c, _ = code("http://169.254.169.254/")
check("metadata address refused", c == 403, c)
c, _ = code("http://$SVC:8000/v1/models", proxy=False)
check("bypassing the proxy fails", c == 0, c)
EOF

kubectl -n $NS delete pod int-agent --wait=false >/dev/null
kubectl delete namespace models --wait=false >/dev/null
rm -f "$tmp"
echo "Now restore your own policy: unset POLICY; ./agentgate.sh enforce"
