#!/usr/bin/env python3
"""Helm chart and rendered-manifest policy for Platform-all-the-things.

Two checks, both run by the reusable chart workflow:

  helm_policy.py charts <root>         Chart.yaml metadata for every chart under <root>/charts
  helm_policy.py manifests <file>...   rendered manifests (output of helm template)

The rules come from the showcase plan: names follow the grammar, images are pinned by
digest, workloads carry the org labels and run under a restricted security context, and
nothing is exposed to the internet without an allowlist. Needs PyYAML.
"""
import os
import re
import sys

import yaml

PROFILES = {"release", "foundation", "tooling", "governance", "sandbox"}
ORG_LABELS = ("org.profile", "org.owner", "org.repo")
KEBAB = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
SEMVER = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$")
NAMESPACE = re.compile(r"^(release|foundation|tooling|governance|sandbox)-[a-z0-9]+(-[a-z0-9]+){0,2}$")
DIGEST = re.compile(r"@sha256:[a-f0-9]{64}$")
WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod", "ReplicaSet"}
INTERNAL_LB = {
    "networking.gke.io/load-balancer-type": "Internal",
    "service.beta.kubernetes.io/azure-load-balancer-internal": "true",
    "service.beta.kubernetes.io/aws-load-balancer-scheme": "internal",
}
SYSTEM_NAMESPACES = {"default", "kube-system", "kube-public", "kube-node-lease"}


# ---------- Chart metadata ----------

def check_chart(chart_dir):
    problems = []
    rel = os.path.basename(os.path.normpath(chart_dir))
    path = os.path.join(chart_dir, "Chart.yaml")
    try:
        with open(path, encoding="utf-8") as fh:
            meta = yaml.safe_load(fh) or {}
    except (OSError, yaml.YAMLError) as exc:
        return [f"{rel}: cannot read Chart.yaml ({exc})"]
    if meta.get("apiVersion") != "v2":
        problems.append(f"{rel}: apiVersion must be v2")
    name = str(meta.get("name", ""))
    if not KEBAB.match(name):
        problems.append(f"{rel}: chart name {name!r} is not lowercase kebab-case")
    if name != rel:
        problems.append(f"{rel}: chart name {name!r} must match its directory")
    if not SEMVER.match(str(meta.get("version", ""))):
        problems.append(f"{rel}: version {meta.get('version')!r} is not semantic")
    if not meta.get("description"):
        problems.append(f"{rel}: description is required")
    ann = meta.get("annotations") or {}
    if ann.get("org.profile") not in PROFILES:
        problems.append(f"{rel}: annotation org.profile must be one of {sorted(PROFILES)}")
    if not ann.get("org.owner"):
        problems.append(f"{rel}: annotation org.owner (owning team) is required")
    ctype = meta.get("type", "application")
    if ctype == "application" and not os.path.isfile(os.path.join(chart_dir, "values.schema.json")):
        problems.append(f"{rel}: application charts need values.schema.json")
    for dep in meta.get("dependencies") or []:
        ver = str(dep.get("version", ""))
        if not SEMVER.match(ver):
            problems.append(f"{rel}: dependency {dep.get('name')!r} must pin an exact version, got {ver!r}")
        repo = str(dep.get("repository", ""))
        if repo.startswith("http://"):
            problems.append(f"{rel}: dependency {dep.get('name')!r} uses plain http")
    return problems


def check_charts(root):
    charts_root = os.path.join(root, "charts")
    if not os.path.isdir(charts_root):
        return [f"no charts directory under {root}"]
    problems = []
    for entry in sorted(os.listdir(charts_root)):
        d = os.path.join(charts_root, entry)
        if os.path.isfile(os.path.join(d, "Chart.yaml")):
            problems.extend(check_chart(d))
    return problems


# ---------- Rendered manifests ----------

def _pod_spec(doc):
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec, doc.get("metadata") or {}
    if kind == "CronJob":
        tmpl = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
    else:
        tmpl = spec.get("template") or {}
    return tmpl.get("spec") or {}, tmpl.get("metadata") or {}


def _labels_problems(where, labels):
    out = []
    labels = labels or {}
    for key in ORG_LABELS:
        if not labels.get(key):
            out.append(f"{where}: label {key} is missing")
    if labels.get("org.profile") and labels["org.profile"] not in PROFILES:
        out.append(f"{where}: label org.profile {labels['org.profile']!r} is not a profile")
    return out


def check_workload(doc):
    kind = doc.get("kind")
    meta = doc.get("metadata") or {}
    where = f"{kind}/{meta.get('name')}"
    problems = _labels_problems(where, meta.get("labels"))
    spec, pod_meta = _pod_spec(doc)
    if kind != "Pod":
        problems += _labels_problems(f"{where} pod template", pod_meta.get("labels"))
    for flag in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(flag):
            problems.append(f"{where}: {flag} is not allowed")
    for vol in spec.get("volumes") or []:
        if "hostPath" in vol:
            problems.append(f"{where}: hostPath volume {vol.get('name')!r} is not allowed")
    pod_sc = spec.get("securityContext") or {}
    containers = list(spec.get("initContainers") or []) + list(spec.get("containers") or [])
    if not containers:
        problems.append(f"{where}: no containers")
    for c in containers:
        cw = f"{where} container {c.get('name')}"
        image = str(c.get("image", ""))
        if not DIGEST.search(image):
            problems.append(f"{cw}: image {image!r} is not pinned by sha256 digest")
        if re.search(r":latest(@|$)", image):
            problems.append(f"{cw}: image tag latest is not allowed")
        res = c.get("resources") or {}
        for part in ("requests", "limits"):
            if not res.get(part):
                problems.append(f"{cw}: resources.{part} is required")
        sc = c.get("securityContext") or {}
        if sc.get("allowPrivilegeEscalation") is not False:
            problems.append(f"{cw}: allowPrivilegeEscalation must be false")
        if sc.get("readOnlyRootFilesystem") is not True:
            problems.append(f"{cw}: readOnlyRootFilesystem must be true")
        if sc.get("privileged"):
            problems.append(f"{cw}: privileged is not allowed")
        drops = [str(x).upper() for x in ((sc.get("capabilities") or {}).get("drop") or [])]
        if "ALL" not in drops:
            problems.append(f"{cw}: capabilities must drop ALL")
        if not (sc.get("runAsNonRoot") or pod_sc.get("runAsNonRoot")):
            problems.append(f"{cw}: runAsNonRoot must be true")
    return problems


def check_service(doc):
    meta = doc.get("metadata") or {}
    spec = doc.get("spec") or {}
    where = f"Service/{meta.get('name')}"
    problems = _labels_problems(where, meta.get("labels"))
    if spec.get("type") == "LoadBalancer":
        ann = meta.get("annotations") or {}
        internal = any(ann.get(k) == v for k, v in INTERNAL_LB.items())
        if not internal and not spec.get("loadBalancerSourceRanges"):
            problems.append(f"{where}: internet-facing LoadBalancer needs loadBalancerSourceRanges")
    if spec.get("type") == "NodePort":
        problems.append(f"{where}: NodePort services are not allowed")
    return problems


def check_namespace(doc):
    name = (doc.get("metadata") or {}).get("name", "")
    if name in SYSTEM_NAMESPACES or NAMESPACE.match(name):
        return []
    return [f"Namespace/{name}: name does not follow <profile>-<subject>"]


def check_documents(docs):
    problems = []
    for doc in docs:
        if not isinstance(doc, dict) or not doc.get("kind"):
            continue
        kind = doc["kind"]
        if kind in WORKLOADS:
            problems += check_workload(doc)
        elif kind == "Service":
            problems += check_service(doc)
        elif kind == "Namespace":
            problems += check_namespace(doc)
        ns = (doc.get("metadata") or {}).get("namespace")
        if ns and ns not in SYSTEM_NAMESPACES and not NAMESPACE.match(ns):
            problems.append(f"{kind}/{doc['metadata'].get('name')}: namespace {ns!r} does not follow <profile>-<subject>")
    return problems


def check_manifest_text(text):
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        return [f"invalid YAML: {exc}"]
    return check_documents(docs)


def main(argv):
    if len(argv) < 3 or argv[1] not in ("charts", "manifests"):
        print(__doc__)
        return 2
    if argv[1] == "charts":
        problems = check_charts(argv[2])
    else:
        problems = []
        for path in argv[2:]:
            with open(path, encoding="utf-8") as fh:
                problems += [f"{path}: {p}" for p in check_manifest_text(fh.read())]
    for p in problems:
        print(f"helm-policy: {p}")
    print("helm-policy: FAIL" if problems else "helm-policy: ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
