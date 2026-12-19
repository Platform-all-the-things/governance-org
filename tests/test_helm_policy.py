import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lint"))
import helm_policy  # noqa: E402

DIGEST = "sha256:" + "a" * 64

GOOD_DEPLOYMENT = f"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  labels: {{org.profile: release, org.owner: backend, org.repo: release-app-triage}}
spec:
  template:
    metadata:
      labels: {{org.profile: release, org.owner: backend, org.repo: release-app-triage}}
    spec:
      securityContext: {{runAsNonRoot: true}}
      containers:
        - name: web
          image: ghcr.io/example/web:1.0.0@{DIGEST}
          resources: {{requests: {{cpu: 10m}}, limits: {{cpu: 100m}}}}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {{drop: [ALL]}}
"""


def problems(text):
    return helm_policy.check_manifest_text(text)


class ManifestPolicyTests(unittest.TestCase):
    def test_good_deployment_passes(self):
        self.assertEqual(problems(GOOD_DEPLOYMENT), [])

    def test_unpinned_and_latest_image(self):
        bad = GOOD_DEPLOYMENT.replace(f"1.0.0@{DIGEST}", "latest")
        found = " ".join(problems(bad))
        self.assertIn("not pinned by sha256 digest", found)
        self.assertIn("latest", found)

    def test_missing_org_label(self):
        bad = GOOD_DEPLOYMENT.replace("org.owner: backend, ", "", 1)
        self.assertTrue(any("org.owner" in p for p in problems(bad)))

    def test_security_context_required(self):
        bad = GOOD_DEPLOYMENT.replace("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false")
        bad = bad.replace("securityContext: {runAsNonRoot: true}", "securityContext: {}")
        found = " ".join(problems(bad))
        self.assertIn("readOnlyRootFilesystem", found)
        self.assertIn("runAsNonRoot", found)

    def test_host_path_refused(self):
        bad = GOOD_DEPLOYMENT + "      volumes:\n        - name: h\n          hostPath: {path: /}\n"
        self.assertTrue(any("hostPath" in p for p in problems(bad)))

    def test_public_load_balancer_needs_allowlist(self):
        svc = """
apiVersion: v1
kind: Service
metadata:
  name: web
  labels: {org.profile: release, org.owner: backend, org.repo: release-app-triage}
spec:
  type: LoadBalancer
"""
        self.assertTrue(problems(svc))
        internal = svc.replace("  name: web\n", "  name: web\n  annotations: {service.beta.kubernetes.io/azure-load-balancer-internal: 'true'}\n")
        self.assertEqual(problems(internal), [])
        allowlisted = svc + "  loadBalancerSourceRanges: [203.0.113.0/24]\n"
        self.assertEqual(problems(allowlisted), [])

    def test_namespace_grammar(self):
        self.assertEqual(problems("kind: Namespace\nmetadata: {name: release-app-triage}\n"), [])
        self.assertTrue(problems("kind: Namespace\nmetadata: {name: myteam}\n"))


class ChartPolicyTests(unittest.TestCase):
    def make_chart(self, root, name, body, schema=True):
        d = os.path.join(root, "charts", name)
        os.makedirs(d)
        with open(os.path.join(d, "Chart.yaml"), "w", encoding="utf-8") as fh:
            fh.write(body)
        if schema:
            with open(os.path.join(d, "values.schema.json"), "w", encoding="utf-8") as fh:
                fh.write("{}")

    def test_good_chart(self):
        with tempfile.TemporaryDirectory() as root:
            self.make_chart(root, "web", "apiVersion: v2\nname: web\nversion: 1.2.3\ndescription: d\n"
                            "annotations: {org.profile: release, org.owner: backend}\n")
            self.assertEqual(helm_policy.check_charts(root), [])

    def test_bad_chart(self):
        with tempfile.TemporaryDirectory() as root:
            self.make_chart(root, "web", "apiVersion: v1\nname: Web\nversion: '1.2'\n"
                            "dependencies: [{name: x, version: '^1.0.0', repository: 'http://x'}]\n",
                            schema=False)
            found = " ".join(helm_policy.check_charts(root))
            for expected in ("apiVersion", "kebab-case", "semantic", "org.profile", "values.schema.json",
                             "exact version", "plain http"):
                self.assertIn(expected, found)


if __name__ == "__main__":
    unittest.main()
