"""Build and verify an offline evidence pack for a network cutover restore."""

import argparse
import hashlib
from html import escape
import json
from pathlib import Path
import re
import shutil

APPROVAL = "approval.json"
RECONCILIATION = "reconciliation.json"
SUMMARY = "summary.md"
VERDICT = "verdict.json"
MANIFEST = "SHA256SUMS"
FILES = tuple(sorted((APPROVAL, RECONCILIATION, SUMMARY, VERDICT)))


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def json_bytes(value, pretty=False):
    return json.dumps(value, sort_keys=True, indent=2 if pretty else None,
                      separators=None if pretty else (",", ":"), allow_nan=False).encode("utf-8")


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def document(name, raw):
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
        if not isinstance(value, dict):
            raise ValueError("expected a JSON object")
        json_bytes(value)
        return value
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{name}: {exc}") from exc


def hash_field(value, field):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError(f"invalid SHA-256 for {field}")
    return value


def assess(approval_raw, reconciliation_raw):
    approval = document(APPROVAL, approval_raw)
    reconciliation = document(RECONCILIATION, reconciliation_raw)
    if (approval["status"] != "approved" or approval["changed_binding_fields"] != []
            or not isinstance(approval["approval_reviewer"], str) or not approval["approval_reviewer"].strip()):
        raise ValueError(f"{APPROVAL}: expected an approved restore verdict")
    impact = approval["impact"]
    binding = approval["binding"]
    slack = impact["rollback_slack"]
    expected_hash = hash_field(binding["restored_baseline_sha256"], "approved restored baseline")
    hash_field(binding["active_baseline_sha256"], "approved pre-restore baseline")
    if (impact["status"] not in {"ready_for_review", "reapproval_required"}
            or type(slack["restored_seconds"]) is not int or type(slack["minimum_seconds"]) is not int
            or slack["minimum_seconds"] < 0 or slack["shortfall_seconds"] != 0
            or slack["restored_seconds"] < slack["minimum_seconds"]
            or binding != {
                "impact_sha256": sha256(json_bytes(impact)),
                "active_baseline_sha256": impact["active_baseline_sha256"],
                "restored_baseline_sha256": impact["restored_baseline_sha256"],
                "recovery_option": slack["option"], "minimum_slack_seconds": slack["minimum_seconds"],
            }):
        raise ValueError(f"{APPROVAL}: impact does not match the approved binding")
    approval_hash = sha256(json_bytes(approval))
    if reconciliation["approval_verdict_sha256"] != approval_hash:
        raise ValueError(f"{RECONCILIATION}: linked approval digest does not match {APPROVAL}")
    if reconciliation["expected_baseline_sha256"] != expected_hash:
        raise ValueError(f"{RECONCILIATION}: expected baseline does not match the approved restore")
    active_hash = hash_field(reconciliation["active_baseline_sha256"], "reconciled active baseline")
    changes = reconciliation["report_changes"]
    checks = reconciliation["checks"]
    if not isinstance(changes, list) or not isinstance(checks, list) or not checks:
        raise ValueError(f"{RECONCILIATION}: expected report changes and at least one site check")
    seen, open_checks = set(), []
    for row in checks:
        name, status, reason = row["check"], row["status"], row["reason"]
        if (not isinstance(name, str) or not name.strip() or name in seen
                or status not in ("pass", "pending", "fail")
                or not isinstance(reason, str) or not reason.strip()):
            raise ValueError(f"{RECONCILIATION}: invalid or duplicate site check")
        seen.add(name)
        if status != "pass":
            open_checks.append(row)
    if open_checks != reconciliation["open_checks"]:
        raise ValueError(f"{RECONCILIATION}: open checks disagree with check evidence")
    if bool(changes) != (expected_hash != active_hash):
        raise ValueError(f"{RECONCILIATION}: baseline changes disagree with baseline fingerprints")
    status = "baseline_mismatch" if changes else "keep_open" if open_checks else "restore_verified"
    if reconciliation["status"] != status:
        raise ValueError(f"{RECONCILIATION}: verdict disagrees with baseline and check evidence")
    return {
        "status": "ready_to_file" if status == "restore_verified" else "keep_open",
        "reconciliation_status": status,
        "reviewer": approval["approval_reviewer"],
        "approval_verdict_sha256": approval_hash,
        "approved_baseline_sha256": expected_hash,
        "active_baseline_sha256": active_hash,
        "restored_at": reconciliation["restored_at"],
        "evaluated_at": reconciliation["evaluated_at"],
        "report_changes": changes,
        "open_checks": open_checks,
        "checks": checks,
    }


def markdown(verdict):
    def safe(value):
        return "".join("\\" + c if c in "\\`*_{}[]~|" else c
                       for c in escape(" ".join(value.split()), quote=False))

    lines = ["# Network cutover restore evidence pack", "",
             f"**{verdict['status'].replace('_', ' ').upper()}**", "",
             f"- Reviewer: {safe(verdict['reviewer'])}",
             f"- Restored at: {safe(verdict['restored_at'])}",
             f"- Evaluated at: {safe(verdict['evaluated_at'])}",
             f"- Approval verdict SHA-256: `{verdict['approval_verdict_sha256']}`",
             f"- Approved baseline SHA-256: `{verdict['approved_baseline_sha256']}`",
             f"- Active baseline SHA-256: `{verdict['active_baseline_sha256']}`",
             "", "## Site checks", ""]
    lines.extend(f"- **{row['status'].upper()}** {safe(row['check'])}. {safe(row['reason'])}."
                 for row in verdict["checks"])
    if verdict["report_changes"]:
        lines.extend(["", "## Baseline report changes", ""])
        lines.extend(f"- {safe(row['change'].title())}: {safe(row['report'])}" for row in verdict["report_changes"])
    return ("\n".join(lines) + "\n").encode("utf-8")


def checksum_file(files):
    return "".join(f"{sha256(files[name])}  {name}\n" for name in FILES).encode("ascii")


def build(approval, reconciliation, output):
    files = {APPROVAL: approval.read_bytes(), RECONCILIATION: reconciliation.read_bytes()}
    verdict = assess(files[APPROVAL], files[RECONCILIATION])
    files.update({SUMMARY: markdown(verdict), VERDICT: json_bytes(verdict, pretty=True) + b"\n"})
    files[MANIFEST] = checksum_file(files)
    output.mkdir()
    try:
        for name, raw in files.items():
            (output / name).write_bytes(raw)
    except OSError:
        shutil.rmtree(output)
        raise
    return verdict


def pack_file(root, name):
    path = root / name
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{name}: missing or not a regular file")
    return path.read_bytes()


def verify(root, manifest_sha256=None):
    manifest = pack_file(root, MANIFEST)
    if manifest_sha256 is not None and sha256(manifest) != hash_field(manifest_sha256, "trusted manifest"):
        raise ValueError(f"{MANIFEST}: does not match the trusted manifest digest")
    expected = {}
    for line in manifest.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([a-z.]+)", line)
        if not match:
            raise ValueError(f"{MANIFEST}: malformed checksum entry")
        digest, name = match.groups()
        if name not in FILES or name in expected:
            raise ValueError(f"{MANIFEST}: unexpected or duplicate entry for {name}")
        expected[name] = digest
    files = {}
    for name in FILES:
        if name not in expected:
            raise ValueError(f"{MANIFEST}: missing entry for {name}")
        raw = pack_file(root, name)
        if sha256(raw) != expected[name]:
            raise ValueError(f"{name}: SHA-256 mismatch")
        files[name] = raw
    extras = sorted(path.name for path in root.iterdir() if path.name not in {*FILES, MANIFEST})
    if extras:
        raise ValueError("unexpected package entries: " + ", ".join(extras))
    verdict = assess(files[APPROVAL], files[RECONCILIATION])
    if json_bytes(verdict) != json_bytes(document(VERDICT, files[VERDICT])):
        raise ValueError(f"{VERDICT}: does not match the evidence reports")
    if markdown(verdict) != files[SUMMARY]:
        raise ValueError(f"{SUMMARY}: does not match the evidence reports")
    return verdict


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    pack = subcommands.add_parser("build")
    for name in ("approval", "reconciliation", "output"):
        pack.add_argument(f"--{name}", type=Path, required=True)
    check = subcommands.add_parser("verify")
    check.add_argument("--pack", type=Path, required=True)
    check.add_argument("--manifest-sha256", help="trusted SHA-256 of SHA256SUMS from outside the pack")
    args = parser.parse_args(argv)
    try:
        verdict = (build(args.approval, args.reconciliation, args.output) if args.command == "build"
                   else verify(args.pack, args.manifest_sha256))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        print(json.dumps({"status": "invalid_evidence", "error": str(exc)}, indent=2))
        return 2
    print(json.dumps(verdict, indent=2))
    return int(verdict["status"] != "ready_to_file")


if __name__ == "__main__":
    raise SystemExit(main())
