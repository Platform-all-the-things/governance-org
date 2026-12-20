#!/usr/bin/env python3
"""Auditor evidence pack exporter and verifier (capability 8.3 / S6.2).

Bundles release evidence manifests, SBOM (or structured CycloneDX placeholder),
test results, and approval records into one deterministic, signed-ready .tar.gz
archive containing a top-level manifest.json of SHA-256 file hashes, plus a
sidecar .sha256 checksum file.

Usage:
  evidence_pack.py build --output pack.tar.gz \\
      --evidence evidence.json [--evidence ...] \\
      (--sbom sbom.cdx.json | --sbom-placeholder) \\
      --test-result results.json [--test-result ...] \\
      [--approval approvals.json ...] [--pack-id id] [--created-at iso]

  evidence_pack.py verify pack.tar.gz [--sha256-file pack.tar.gz.sha256]

Standard library only.
"""
import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
import posixpath
import re
import sys
import tarfile

REQUIRED_SECTIONS = ("evidence", "sbom", "tests", "approvals")
ALLOWED_EXTRA_MEMBERS = frozenset({"manifest.json", "manifest.json.sig", "manifest.json.bundle"})
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_basename(path):
    base = os.path.basename(os.path.normpath(path))
    if not base or base in (".", "..") or "/" in base or "\\" in base:
        raise ValueError(f"invalid file name: {path!r}")
    return base


def _canonical_json_bytes(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _build_sbom_placeholder(release_meta, created_at):
    component_name = release_meta.get("repo") or "release-service"
    component_version = release_meta.get("version") or "0.0.0"
    digest = release_meta.get("image_digest") or ""
    hashes = []
    if isinstance(digest, str) and digest.startswith("sha256:") and HEX64_RE.match(digest[7:]):
        hashes.append({"alg": "SHA-256", "content": digest[7:]})
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "placeholder": True,
        "metadata": {
            "timestamp": created_at,
            "component": {
                "type": "application",
                "name": component_name,
                "version": component_version,
                "hashes": hashes,
            },
            "properties": [
                {"name": "platform:sbom_status", "value": "placeholder"},
                {
                    "name": "platform:sbom_note",
                    "value": "Placeholder SBOM bundled for signed-ready evidence pack; replace with generated CycloneDX SBOM from image build.",
                },
            ],
        },
        "components": [],
    }


def _extract_signoffs(evidence_docs):
    records = []
    for src_name, doc in evidence_docs:
        signoffs = doc.get("signoffs")
        if not isinstance(signoffs, dict):
            continue
        for role, entry in sorted(signoffs.items()):
            if isinstance(entry, dict) and entry.get("by") and entry.get("at"):
                records.append({
                    "source_manifest": src_name,
                    "role": role,
                    "by": str(entry["by"]),
                    "at": str(entry["at"]),
                    "decision": str(entry.get("decision", "approved")),
                })
    return records


def _extract_release_meta(evidence_docs):
    if not evidence_docs:
        return {}
    _, first = evidence_docs[0]
    keys = ("repo", "profile", "version", "rc_tag", "commit", "image_digest")
    return {k: first[k] for k in keys if k in first and first[k] not in (None, "")}


def _add_member(tar, arcname, data):
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mtime = 0
    info.mode = 0o644
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    tar.addfile(info, io.BytesIO(data))


def build_pack(
    output_path,
    evidence_paths,
    test_result_paths,
    sbom_paths=None,
    sbom_placeholder=False,
    approval_paths=None,
    pack_id="",
    created_at="",
):
    """Build a deterministic, signed-ready auditor evidence pack (.tar.gz + .sha256)."""
    if not evidence_paths:
        raise ValueError("at least one --evidence manifest is required")
    if not test_result_paths:
        raise ValueError("at least one --test-result file is required")
    sbom_paths = list(sbom_paths or [])
    approval_paths = list(approval_paths or [])
    if not sbom_paths and not sbom_placeholder:
        raise ValueError("provide --sbom <file> or --sbom-placeholder")

    if not created_at:
        created_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Map archive path -> (section, bytes)
    payloads = {}

    def register(section, filename, data):
        arcname = posixpath.join(section, filename)
        if arcname in payloads:
            raise ValueError(f"duplicate file path in pack: {arcname}")
        payloads[arcname] = (section, data)

    evidence_docs = []
    for path in evidence_paths:
        with open(path, "rb") as fh:
            raw = fh.read()
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"evidence manifest {path!r} is not valid JSON: {exc}") from exc
        if not isinstance(doc, dict):
            raise ValueError(f"evidence manifest {path!r} must be a JSON object")
        fname = _safe_basename(path)
        evidence_docs.append((fname, doc))
        register("evidence", fname, raw)

    release_meta = _extract_release_meta(evidence_docs)

    if sbom_paths:
        for path in sbom_paths:
            with open(path, "rb") as fh:
                raw = fh.read()
            if path.endswith(".json"):
                try:
                    json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ValueError(f"SBOM file {path!r} is not valid JSON: {exc}") from exc
            register("sbom", _safe_basename(path), raw)
    else:
        placeholder = _build_sbom_placeholder(release_meta, created_at)
        register("sbom", "sbom-placeholder.cdx.json", _canonical_json_bytes(placeholder))

    for path in test_result_paths:
        with open(path, "rb") as fh:
            raw = fh.read()
        if not raw:
            raise ValueError(f"test result file {path!r} is empty")
        register("tests", _safe_basename(path), raw)

    if approval_paths:
        for path in approval_paths:
            with open(path, "rb") as fh:
                raw = fh.read()
            try:
                doc = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError(f"approval file {path!r} is not valid JSON: {exc}") from exc
            if not doc:
                raise ValueError(f"approval file {path!r} must not be empty")
            register("approvals", _safe_basename(path), raw)
    else:
        signoffs = _extract_signoffs(evidence_docs)
        if not signoffs:
            raise ValueError(
                "no approvals provided and no signoffs found in evidence manifests; provide --approval or include signoffs"
            )
        approvals_doc = {
            "schema_version": 1,
            "generated_from": "evidence_manifests",
            "approvals": signoffs,
        }
        register("approvals", "approvals.json", _canonical_json_bytes(approvals_doc))

    if not pack_id:
        repo = release_meta.get("repo", "platform")
        rc_tag = release_meta.get("rc_tag") or release_meta.get("version") or "snapshot"
        pack_id = f"{repo}-{rc_tag}-evidence-pack"

    file_entries = []
    for arcname in sorted(payloads):
        section, data = payloads[arcname]
        file_entries.append({
            "path": arcname,
            "section": section,
            "sha256": sha256_bytes(data),
            "size": len(data),
        })

    pack_manifest = {
        "schema_version": 1,
        "pack_id": pack_id,
        "created_at": created_at,
        "release": release_meta,
        "signing": {
            "ready": True,
            "digest_algorithm": "sha256",
            "canonical_manifest": "manifest.json",
            "expected_signature_files": ["manifest.json.sig", "manifest.json.bundle"],
        },
        "required_sections": list(REQUIRED_SECTIONS),
        "files": file_entries,
    }
    manifest_bytes = _canonical_json_bytes(pack_manifest)

    out_dir = os.path.dirname(os.path.abspath(output_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    with open(output_path, "wb") as raw_fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
                _add_member(tar, "manifest.json", manifest_bytes)
                for arcname in sorted(payloads):
                    _, data = payloads[arcname]
                    _add_member(tar, arcname, data)

    archive_digest = sha256_file(output_path)
    sidecar_path = output_path + ".sha256"
    with open(sidecar_path, "w", encoding="utf-8") as fh:
        fh.write(f"{archive_digest}  {os.path.basename(output_path)}\n")

    return {
        "archive": output_path,
        "sha256_file": sidecar_path,
        "archive_sha256": archive_digest,
        "manifest_sha256": sha256_bytes(manifest_bytes),
        "pack_id": pack_id,
        "file_count": len(file_entries),
        "signing_ready": True,
    }


def _validate_member_path(name):
    if not name:
        return "empty archive member path"
    if name.startswith("/") or name.startswith("\\"):
        return f"absolute path not allowed in archive: {name!r}"
    norm = posixpath.normpath(name)
    if norm == ".." or norm.startswith("../") or "/../" in f"/{norm}/":
        return f"path traversal not allowed in archive: {name!r}"
    return None


def verify_pack(archive_path, sha256_file_path=None):
    """Verify an auditor evidence pack archive. Returns list of problems (empty means valid)."""
    problems = []
    if not os.path.isfile(archive_path):
        return [f"archive not found: {archive_path}"]

    if sha256_file_path:
        try:
            with open(sha256_file_path, encoding="utf-8") as fh:
                line = fh.read().strip()
            expected_arc = line.split()[0].lower()
            actual_arc = sha256_file(archive_path)
            if not HEX64_RE.match(expected_arc):
                problems.append(f"invalid checksum format in {sha256_file_path}")
            elif expected_arc != actual_arc:
                problems.append(
                    f"archive sha256 mismatch: expected {expected_arc}, got {actual_arc}"
                )
        except OSError as exc:
            problems.append(f"cannot read sha256 file {sha256_file_path}: {exc}")

    members = {}
    try:
        with tarfile.open(archive_path, mode="r:gz") as tar:
            for ti in tar.getmembers():
                err = _validate_member_path(ti.name)
                if err:
                    problems.append(err)
                    continue
                if ti.isdir():
                    continue
                if not ti.isfile():
                    problems.append(f"unsupported non-regular archive member: {ti.name!r}")
                    continue
                norm = posixpath.normpath(ti.name)
                if norm in members:
                    problems.append(f"duplicate archive member: {norm!r}")
                    continue
                extracted = tar.extractfile(ti)
                if extracted is None:
                    problems.append(f"cannot read archive member: {norm!r}")
                    continue
                members[norm] = extracted.read()
    except (tarfile.TarError, gzip.BadGzipFile, OSError) as exc:
        return problems + [f"cannot open archive {archive_path}: {exc}"]

    if "manifest.json" not in members:
        return problems + ["missing top-level manifest.json in archive"]

    try:
        manifest = json.loads(members["manifest.json"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return problems + [f"manifest.json is not valid JSON: {exc}"]

    if not isinstance(manifest, dict):
        return problems + ["manifest.json root must be an object"]
    if manifest.get("schema_version") != 1:
        problems.append(f"manifest.json schema_version must be 1, got {manifest.get('schema_version')!r}")
    if not manifest.get("pack_id"):
        problems.append("manifest.json pack_id is missing")
    signing = manifest.get("signing")
    if not isinstance(signing, dict) or signing.get("ready") is not True or signing.get("digest_algorithm") != "sha256":
        problems.append("manifest.json signing block must declare ready=true and digest_algorithm='sha256'")

    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        return problems + ["manifest.json files list must be a non-empty list"]

    listed_paths = set()
    sections_present = set()

    for idx, entry in enumerate(files):
        loc = f"manifest.files[{idx}]"
        if not isinstance(entry, dict):
            problems.append(f"{loc}: entry must be an object")
            continue
        path = str(entry.get("path") or "")
        section = str(entry.get("section") or "")
        exp_sha = str(entry.get("sha256") or "")
        exp_size = entry.get("size")

        path_err = _validate_member_path(path)
        if path_err:
            problems.append(f"{loc}: {path_err}")
            continue
        norm = posixpath.normpath(path)
        if norm in listed_paths:
            problems.append(f"{loc}: duplicate manifest entry for {norm!r}")
            continue
        listed_paths.add(norm)

        if section not in REQUIRED_SECTIONS:
            problems.append(f"{loc}: unknown section {section!r}")
        else:
            sections_present.add(section)
            if not norm.startswith(section + "/"):
                problems.append(f"{loc}: path {norm!r} must live under section directory '{section}/'")

        if not HEX64_RE.match(exp_sha):
            problems.append(f"{loc}: sha256 must be 64 lowercase hex characters")
        if not isinstance(exp_size, int) or exp_size < 0:
            problems.append(f"{loc}: size must be a non-negative integer")

        if norm not in members:
            problems.append(f"missing file in archive: {norm}")
            continue

        data = members[norm]
        if isinstance(exp_size, int) and len(data) != exp_size:
            problems.append(f"altered file {norm}: size mismatch (expected {exp_size}, got {len(data)})")
        actual_sha = sha256_bytes(data)
        if HEX64_RE.match(exp_sha) and actual_sha != exp_sha:
            problems.append(f"altered file {norm}: sha256 mismatch (expected {exp_sha}, got {actual_sha})")

        if section in ("evidence", "approvals") and norm.endswith(".json"):
            try:
                json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                problems.append(f"corrupt JSON in {norm}: {exc}")

    for req in REQUIRED_SECTIONS:
        if req not in sections_present:
            problems.append(f"missing required evidence section: {req}")

    allowed = listed_paths | ALLOWED_EXTRA_MEMBERS
    for member_path in sorted(members):
        if member_path not in allowed:
            problems.append(f"unexpected unlisted file in archive: {member_path}")

    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="Bundle evidence artifacts into a signed-ready archive with hash manifest.")
    b.add_argument("--output", required=True, help="Output .tar.gz path.")
    b.add_argument("--evidence", action="append", default=[], help="Evidence manifest JSON file (repeatable).")
    b.add_argument("--sbom", action="append", default=[], help="SBOM file (repeatable).")
    b.add_argument("--sbom-placeholder", action="store_true", help="Generate CycloneDX SBOM placeholder when no --sbom file is supplied.")
    b.add_argument("--test-result", action="append", default=[], help="Test result artifact file (repeatable).")
    b.add_argument("--approval", action="append", default=[], help="Approval JSON file (repeatable; otherwise extracted from evidence signoffs).")
    b.add_argument("--pack-id", default="", help="Optional pack identifier.")
    b.add_argument("--created-at", default="", help="Optional UTC ISO timestamp (for reproducible builds).")

    v = sub.add_parser("verify", help="Verify pack archive integrity against its manifest of SHA-256 hashes.")
    v.add_argument("archive", help="Path to evidence pack .tar.gz archive.")
    v.add_argument("--sha256-file", default=None, help="Optional sidecar .sha256 file to verify archive digest.")

    args = parser.parse_args(argv)
    if args.cmd == "build":
        try:
            summary = build_pack(
                output_path=args.output,
                evidence_paths=args.evidence,
                test_result_paths=args.test_result,
                sbom_paths=args.sbom,
                sbom_placeholder=args.sbom_placeholder,
                approval_paths=args.approval,
                pack_id=args.pack_id,
                created_at=args.created_at,
            )
        except (ValueError, OSError) as exc:
            print(f"evidence-pack build: FAIL ({exc})", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    problems = verify_pack(args.archive, sha256_file_path=args.sha256_file)
    for p in problems:
        print(f"evidence-pack verify: {p}")
    if problems:
        print(f"evidence-pack verify: FAIL ({len(problems)} issue(s))")
        return 1
    print(f"evidence-pack verify: ok ({args.archive})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
