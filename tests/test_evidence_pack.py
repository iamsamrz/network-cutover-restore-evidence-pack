import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import evidence_pack as ep

REPORTS = Path(__file__).resolve().parents[1] / "examples" / "reports"


class EvidencePackTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def build(self, case="healthy"):
        output = self.root / case
        verdict = ep.build(REPORTS / "approval.json", REPORTS / f"{case}.json", output)
        return output, verdict

    def refresh_checksums(self, root):
        files = {name: (root / name).read_bytes() for name in ep.FILES}
        (root / ep.MANIFEST).write_bytes(ep.checksum_file(files))

    def test_ready_and_open_packs_round_trip(self):
        for case, status in (("healthy", "ready_to_file"), ("stale", "keep_open")):
            with self.subTest(case=case):
                pack, verdict = self.build(case)
                digest = ep.sha256((pack / ep.MANIFEST).read_bytes())
                self.assertEqual(ep.verify(pack, digest), verdict)
                self.assertEqual(set(path.name for path in pack.iterdir()), {*ep.FILES, ep.MANIFEST})
                self.assertEqual(verdict["status"], status)
                if case == "stale":
                    self.assertEqual(verdict["open_checks"][0]["check"], "Site B optics")
                    self.assertIn("Observation is stale", (pack / ep.SUMMARY).read_text())

    def test_reports_cannot_be_altered_or_omitted(self):
        pack, _ = self.build()
        reconciliation = pack / ep.RECONCILIATION
        reconciliation.write_bytes(reconciliation.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "reconciliation.json: SHA-256 mismatch"):
            ep.verify(pack)
        (pack / ep.APPROVAL).unlink()
        with self.assertRaisesRegex(ValueError, "approval.json: missing"):
            ep.verify(pack)

    def test_recomputed_manifest_does_not_hide_mixed_reports(self):
        pack, _ = self.build()
        path = pack / ep.APPROVAL
        report = json.loads(path.read_bytes())
        report["approval_reviewer"] = "Other approved restore"
        path.write_bytes(ep.json_bytes(report))
        self.refresh_checksums(pack)
        with self.assertRaisesRegex(ValueError, "linked approval digest"):
            ep.verify(pack)
        with self.assertRaisesRegex(ValueError, "linked approval digest"):
            ep.build(path, REPORTS / "healthy.json", self.root / "invalid")
        self.assertFalse((self.root / "invalid").exists())

    def test_external_digest_and_derived_reports_are_checked(self):
        pack, _ = self.build()
        expected = ep.sha256((pack / ep.MANIFEST).read_bytes())
        (pack / ep.SUMMARY).write_text("Edited summary", encoding="utf-8")
        self.refresh_checksums(pack)
        with self.assertRaisesRegex(ValueError, "trusted manifest digest"):
            ep.verify(pack, expected)
        with self.assertRaisesRegex(ValueError, "summary.md: does not match"):
            ep.verify(pack)
        (pack / ep.VERDICT).write_text('{"status":"keep_open"}', encoding="utf-8")
        self.refresh_checksums(pack)
        with self.assertRaisesRegex(ValueError, "verdict.json: does not match"):
            ep.verify(pack)

    def test_rejects_unexpected_entries_and_file_links(self):
        pack, _ = self.build()
        extra = pack / "unexpected.txt"
        extra.write_text("extra", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unexpected package entries"):
            ep.verify(pack)
        extra.unlink()
        approval = pack / ep.APPROVAL
        approval.unlink()
        approval.symlink_to(REPORTS / "approval.json")
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            ep.verify(pack)

    def test_build_does_not_overwrite_existing_pack(self):
        pack, verdict = self.build()
        with self.assertRaises(FileExistsError):
            ep.build(REPORTS / "approval.json", REPORTS / "stale.json", pack)
        self.assertEqual(ep.verify(pack), verdict)

    def test_failed_export_removes_incomplete_pack(self):
        pack = self.root / "broken"
        original = Path.write_bytes

        def fail_manifest(path, value):
            if path.name == ep.MANIFEST:
                raise OSError("simulated error")
            return original(path, value)

        with patch.object(Path, "write_bytes", fail_manifest):
            with self.assertRaisesRegex(OSError, "simulated error"):
                ep.build(REPORTS / "approval.json", REPORTS / "healthy.json", pack)
        self.assertFalse(pack.exists())

    def test_cli_invalid_evidence_exit_code_and_json(self):
        pack, _ = self.build()
        (pack / ep.MANIFEST).unlink()
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(ep.main(["verify", "--pack", str(pack)]), 2)
        error = json.loads(stdout.getvalue())
        self.assertEqual(error["status"], "invalid_evidence")
        self.assertIn(ep.MANIFEST, error["error"])

    def test_rejects_invalid_json_and_trusted_fingerprints(self):
        for raw, reason in (
            (b'{"status":"approved","status":"blocked"}', "duplicate JSON key"),
            (b'[]', "expected a JSON object"),
            (b'{"metric":1e999}', "Out of range float"),
        ):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, reason):
                ep.document(ep.APPROVAL, raw)
        pack, _ = self.build()
        with self.assertRaisesRegex(ValueError, "invalid SHA-256 for trusted manifest"):
            ep.verify(pack, "bad digest")

    def test_requires_consistent_approval_and_reconciliation(self):
        approval = json.loads((REPORTS / "approval.json").read_bytes())
        reconciliation = json.loads((REPORTS / "healthy.json").read_bytes())
        cases = [
            ({**approval, "status": "blocked"}, reconciliation, "expected an approved restore verdict"),
            ({**approval, "binding": {**approval["binding"], "impact_sha256": "1" * 64}},
             reconciliation, "impact does not match"),
            (approval, {**reconciliation, "expected_baseline_sha256": "1" * 64}, "expected baseline"),
            (approval, {**reconciliation, "checks": []}, "at least one site check"),
            (approval, {**reconciliation, "checks": reconciliation["checks"] * 2}, "duplicate site check"),
            (approval, {**reconciliation, "open_checks": reconciliation["checks"][:1]}, "open checks disagree"),
            (approval, {**reconciliation, "active_baseline_sha256": "1" * 64}, "baseline changes disagree"),
            (approval, {**reconciliation, "status": "keep_open"}, "verdict disagrees"),
        ]
        for approved, reconciled, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                ep.assess(ep.json_bytes(approved), ep.json_bytes(reconciled))

    def test_baseline_mismatch_keeps_pack_open_and_lists_changes(self):
        reconciliation = json.loads((REPORTS / "healthy.json").read_bytes())
        reconciliation.update(
            status="baseline_mismatch",
            active_baseline_sha256="1" * 64,
            report_changes=[{"report": "summary.json", "change": "modified",
                             "expected_sha256": "2" * 64, "active_sha256": "3" * 64}],
        )
        report = self.root / "mismatch.json"
        report.write_bytes(ep.json_bytes(reconciliation))
        pack = self.root / "mismatch"
        verdict = ep.build(REPORTS / "approval.json", report, pack)
        self.assertEqual((verdict["status"], verdict["reconciliation_status"]), ("keep_open", "baseline_mismatch"))
        self.assertIn("Modified: summary.json", (pack / ep.SUMMARY).read_text())
        self.assertEqual(ep.verify(pack), verdict)

    def test_rejects_malformed_duplicate_and_incomplete_manifests(self):
        pack, _ = self.build()
        path = pack / ep.MANIFEST
        lines = path.read_bytes().splitlines(keepends=True)
        for raw, reason in (
            (b"invalid entry\n", "malformed checksum entry"),
            (b"".join(lines + lines[:1]), "unexpected or duplicate entry"),
            (b"".join(lines[1:]), "missing entry for approval.json"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                path.write_bytes(raw)
                ep.verify(pack)

    def test_cli_distinguishes_ready_to_file_from_keep_open(self):
        for case, status, code in (("healthy", "ready_to_file", 0), ("stale", "keep_open", 1)):
            with self.subTest(case=case):
                pack = self.root / case
                options = ["--approval", str(REPORTS / "approval.json"),
                           "--reconciliation", str(REPORTS / f"{case}.json"), "--output", str(pack)]
                with contextlib.redirect_stdout(io.StringIO()) as built:
                    self.assertEqual(ep.main(["build", *options]), code)
                with contextlib.redirect_stdout(io.StringIO()) as verified:
                    self.assertEqual(ep.main(["verify", "--pack", str(pack)]), code)
                self.assertEqual(json.loads(built.getvalue()), json.loads(verified.getvalue()))
                self.assertEqual(json.loads(verified.getvalue())["status"], status)
