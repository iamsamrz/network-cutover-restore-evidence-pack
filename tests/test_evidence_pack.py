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
