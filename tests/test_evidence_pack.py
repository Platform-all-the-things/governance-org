"""Unit and negative integrity tests for tools/evidence_pack.py (capability 8.3 / S6.2)."""
import gzip
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import evidence_pack  # noqa: E402


def _sample_evidence():
    return {
        "schema_version": 1,
        "repo": "release-hold-desk-backend",
        "profile": "release",
        "version": "1.2.0",
        "rc_tag": "rc-1.2.0-1",
        "commit": "a" * 40,
        "image_digest": "sha256:" + "b" * 64,
        "sbom": {"path": "sbom/sbom-placeholder.cdx.json", "sha256": "c" * 64},
        "ai_bom": {"path": "ai-bom.json", "sha256": "d" * 64},
        "provenance": {"attestation_id": "att-1001", "subject_digest": "sha256:" + "b" * 64},
        "ai_provenance": {"declared": True, "model": "demo-model", "scope": "tests", "review": "qa-reviewer"},
        "eval_results": {"suite": "golden-v1", "pass_rate": 1.0, "threshold": 0.95, "passed": True},
        "signoffs": {
            "test": {"by": "qa-reviewer", "at": "2026-12-20T06:00:00Z"},
            "qa": {"by": "release-qa", "at": "2026-12-20T06:10:00Z"},
            "compliance": {"by": "compliance-officer", "at": "2026-12-20T06:20:00Z"},
        },
        "staging": {"passed": True, "digest": "sha256:" + "b" * 64, "run_id": "run-42"},
    }


def _rewrite_archive(src_archive, dst_archive, transform):
    """Read tar.gz members, apply transform(dict[name, bytes]), write new tar.gz."""
    members = {}
    with tarfile.open(src_archive, "r:gz") as tar:
        for ti in tar.getmembers():
            if ti.isfile():
                members[ti.name] = tar.extractfile(ti).read()
    transform(members)
    with open(dst_archive, "wb") as raw_fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for name in sorted(members):
                    data = members[name]
                    ti = tarfile.TarInfo(name=name)
                    ti.size = len(data)
                    ti.mtime = 0
                    ti.mode = 0o644
                    tar.addfile(ti, io.BytesIO(data))


class TestEvidencePack(unittest.TestCase):
    def _create_inputs(self, tmpdir):
        ev_path = os.path.join(tmpdir, "evidence-manifest.json")
        with open(ev_path, "w", encoding="utf-8") as fh:
            json.dump(_sample_evidence(), fh, indent=2)
        test_path = os.path.join(tmpdir, "eval-results.json")
        with open(test_path, "w", encoding="utf-8") as fh:
            json.dump({"suite": "golden-v1", "passed": 8, "failed": 0}, fh, indent=2)
        return ev_path, test_path

    def test_schema_is_valid_json(self):
        schema_path = os.path.join(ROOT, "schemas", "evidence-pack-manifest.schema.json")
        with open(schema_path, encoding="utf-8") as fh:
            schema = json.load(fh)
        self.assertEqual(schema["properties"]["schema_version"]["const"], 1)

    def test_build_and_verify_with_sbom_placeholder_and_reproducible_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev_path, test_path = self._create_inputs(tmp)
            pack1 = os.path.join(tmp, "pack1.tar.gz")
            pack2 = os.path.join(tmp, "pack2.tar.gz")
            ts = "2026-12-20T07:00:00Z"

            s1 = evidence_pack.build_pack(
                output_path=pack1,
                evidence_paths=[ev_path],
                test_result_paths=[test_path],
                sbom_placeholder=True,
                created_at=ts,
            )
            s2 = evidence_pack.build_pack(
                output_path=pack2,
                evidence_paths=[ev_path],
                test_result_paths=[test_path],
                sbom_placeholder=True,
                created_at=ts,
            )

            self.assertTrue(s1["signing_ready"])
            self.assertEqual(s1["archive_sha256"], s2["archive_sha256"])
            self.assertEqual(s1["manifest_sha256"], s2["manifest_sha256"])
            self.assertEqual(s1["file_count"], 4)

            errs = evidence_pack.verify_pack(pack1, sha256_file_path=s1["sha256_file"])
            self.assertEqual(errs, [])

            with tarfile.open(pack1, "r:gz") as tar:
                manifest = json.loads(tar.extractfile("manifest.json").read().decode("utf-8"))
                sbom = json.loads(tar.extractfile("sbom/sbom-placeholder.cdx.json").read().decode("utf-8"))
                approvals = json.loads(tar.extractfile("approvals/approvals.json").read().decode("utf-8"))
            self.assertTrue(manifest["signing"]["ready"])
            self.assertTrue(sbom["placeholder"])
            self.assertEqual(len(approvals["approvals"]), 3)

    def test_negative_refuses_pack_with_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev_path, test_path = self._create_inputs(tmp)
            good = os.path.join(tmp, "good.tar.gz")
            missing = os.path.join(tmp, "missing-file.tar.gz")
            evidence_pack.build_pack(
                output_path=good,
                evidence_paths=[ev_path],
                test_result_paths=[test_path],
                sbom_placeholder=True,
                created_at="2026-12-20T07:00:00Z",
            )

            _rewrite_archive(good, missing, lambda m: m.pop("tests/eval-results.json"))
            errs = evidence_pack.verify_pack(missing)
            self.assertTrue(any("missing file in archive: tests/eval-results.json" in e for e in errs), errs)

            proc = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "evidence_pack.py"), "verify", missing],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("missing file", proc.stdout)

    def test_negative_refuses_pack_with_altered_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev_path, test_path = self._create_inputs(tmp)
            good = os.path.join(tmp, "good.tar.gz")
            altered = os.path.join(tmp, "altered-file.tar.gz")
            evidence_pack.build_pack(
                output_path=good,
                evidence_paths=[ev_path],
                test_result_paths=[test_path],
                sbom_placeholder=True,
                created_at="2026-12-20T07:00:00Z",
            )

            def tamper(members):
                members["approvals/approvals.json"] = members["approvals/approvals.json"].replace(
                    b"compliance-officer", b"unauthorized-actor"
                )

            _rewrite_archive(good, altered, tamper)
            errs = evidence_pack.verify_pack(altered)
            self.assertTrue(any("altered file approvals/approvals.json: sha256 mismatch" in e for e in errs), errs)

            proc = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "evidence_pack.py"), "verify", altered],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("sha256 mismatch", proc.stdout)

    def test_negative_refuses_unexpected_injected_file_and_missing_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev_path, test_path = self._create_inputs(tmp)
            good = os.path.join(tmp, "good.tar.gz")
            injected = os.path.join(tmp, "injected.tar.gz")
            no_manifest = os.path.join(tmp, "no-manifest.tar.gz")
            evidence_pack.build_pack(
                output_path=good,
                evidence_paths=[ev_path],
                test_result_paths=[test_path],
                sbom_placeholder=True,
                created_at="2026-12-20T07:00:00Z",
            )

            _rewrite_archive(good, injected, lambda m: m.__setitem__("extra/rogue.txt", b"tampered"))
            errs = evidence_pack.verify_pack(injected)
            self.assertTrue(any("unexpected unlisted file in archive: extra/rogue.txt" in e for e in errs), errs)

            _rewrite_archive(good, no_manifest, lambda m: m.pop("manifest.json"))
            errs_nm = evidence_pack.verify_pack(no_manifest)
            self.assertTrue(any("missing top-level manifest.json" in e for e in errs_nm), errs_nm)

    def test_negative_build_refuses_missing_sbom_or_missing_approvals(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev_path, test_path = self._create_inputs(tmp)
            out = os.path.join(tmp, "bad.tar.gz")
            with self.assertRaises(ValueError):
                evidence_pack.build_pack(
                    output_path=out,
                    evidence_paths=[ev_path],
                    test_result_paths=[test_path],
                    sbom_placeholder=False,
                )

            no_signoffs_ev = os.path.join(tmp, "no-signoffs.json")
            doc = _sample_evidence()
            del doc["signoffs"]
            with open(no_signoffs_ev, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            with self.assertRaises(ValueError):
                evidence_pack.build_pack(
                    output_path=out,
                    evidence_paths=[no_signoffs_ev],
                    test_result_paths=[test_path],
                    sbom_placeholder=True,
                )


if __name__ == "__main__":
    unittest.main()
