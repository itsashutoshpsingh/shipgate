"""Replay every corpus image through Kubernetes admission: kind + Kyverno + kyverno/shipgate-key.yaml.

Each image is submitted as a Pod with a server-side dry run, which runs the admission webhooks
without scheduling anything. Needs Docker, kind, kubectl, the lab registry (container sg-registry)
and the verdict attestations that eval/run.py signs for images shipgate allowed.
Writes results/admission.jsonl.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.request

from lab import RESULTS, ROOT, TRUSTED_BUILDER, WORK, cases, sh

CLUSTER = "shipgate"
KIND_NODE = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
KYVERNO = "v1.19.2"
INSTALL_URL = f"https://raw.githubusercontent.com/kyverno/kyverno/{KYVERNO}/config/install-latest-testing.yaml"
IN_CLUSTER_REGISTRY = "sg-registry:5000"


def kubectl(*args: str, check: bool = True, stdin: str | None = None) -> subprocess.CompletedProcess:
    return sh(["kubectl", "--context", f"kind-{CLUSTER}", *args], check=check, input=stdin)


def cluster() -> None:
    have = sh(["kind", "get", "clusters"]).stdout.split()
    if CLUSTER not in have:
        sh(["kind", "create", "cluster", "--name", CLUSTER, "--image", KIND_NODE, "--wait", "120s"])
    sh(["docker", "network", "connect", "kind", "sg-registry"], check=False)


def kyverno() -> None:
    path = WORK / f"kyverno-{KYVERNO}.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        with urllib.request.urlopen(INSTALL_URL, timeout=120) as r:
            text = r.read().decode()
        # The testing manifest points at :latest images; pin the release, and let the admission
        # controller read signatures from the lab's plain-HTTP registry.
        for comp in ("kyverno", "kyvernopre", "background-controller", "cleanup-controller", "reports-controller"):
            text = text.replace(f'"reg.kyverno.io/kyverno/{comp}:latest"', f'"ghcr.io/kyverno/{comp}:{KYVERNO}"')
        if "- --allowInsecureRegistry=false" not in text:
            raise SystemExit("Kyverno manifest no longer sets --allowInsecureRegistry; update the patch")
        text = text.replace("- --allowInsecureRegistry=false", "- --allowInsecureRegistry=true")
        path.write_text(text)
    kubectl("apply", "--server-side", "-f", str(path))
    kubectl("-n", "kyverno", "rollout", "status", "deploy/kyverno-admission-controller", "--timeout=300s")


def policy() -> None:
    pub = (WORK / "keys" / "trusted.pub").read_text().strip()
    text = (ROOT / "kyverno" / "shipgate-key.yaml").read_text()
    indent = " " * 22
    first = text.index("__PUBLIC_KEY__")
    text = text[:first] + "\n".join(indent + ln for ln in pub.splitlines()) + text[first + len("__PUBLIC_KEY__"):]
    text = text.replace("__PUBLIC_KEY__", "\n".join(indent + "    " + ln for ln in pub.splitlines()))
    text = text.replace("__REGISTRY__", IN_CLUSTER_REGISTRY).replace("__BUILDER__", TRUSTED_BUILDER)
    (WORK / "policy-lab.yaml").write_text(text)
    for _ in range(10):
        if kubectl("apply", "-f", str(WORK / "policy-lab.yaml"), check=False).returncode == 0:
            break
        time.sleep(6)
    kubectl("wait", "--for=condition=Ready", "clusterpolicy/shipgate", "--timeout=120s")


def submit(case_id: str) -> dict:
    image = f"{IN_CLUSTER_REGISTRY}/corpus/{case_id}:1"
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "probe", "namespace": "default"},
           "spec": {"containers": [{"name": "c", "image": image}]}}
    p = kubectl("create", "--dry-run=server", "-o", "json", "-f", "-", check=False, stdin=json.dumps(pod))
    if p.returncode == 0:
        admitted_image = json.loads(p.stdout)["spec"]["containers"][0]["image"]
        return {"case": case_id, "admission": "allow", "image": admitted_image, "message": ""}
    msg = " ".join(p.stderr.split())
    if "denied the request" not in msg:
        raise RuntimeError(f"{case_id}: unexpected admission error: {msg[:400]}")
    return {"case": case_id, "admission": "deny", "image": image, "message": msg[:600]}


def main() -> int:
    cluster()
    kyverno()
    if sys.argv[1:] == ["setup"]:  # cluster and Kyverno only (used by the demo workflow)
        return 0
    policy()
    rows = []
    for case in cases():
        r = submit(case["id"])
        rows.append(r)
        print(f"{case['id']:<34} admission={r['admission']}", flush=True)
    (RESULTS / "admission.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
