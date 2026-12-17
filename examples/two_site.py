"""Rebuild and verify two-site evidence packs from the released restore tools."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

EXAMPLES = Path(__file__).resolve().parent
CLI = EXAMPLES.parent / "evidence_pack.py"


def run(script, *args, code=0):
    result = subprocess.run([sys.executable, str(script), *map(str, args)],
                            capture_output=True, text=True, check=False)
    if result.returncode != code:
        raise RuntimeError(f"{script.name}: expected {code}, got {result.returncode}\n"
                           f"{result.stdout}\n{result.stderr}")
    return result.stdout


def demo(args):
    root = args.output
    root.mkdir()
    replay = root / "restore-replay"
    run(args.reconciler_demo, "--analyzer", args.analyzer, "--gate", args.gate,
        "--evaluator", args.evaluator, "--output", replay)
    packs = root / "packs"
    packs.mkdir()
    approval = replay / "decision" / "verdict.json"
    assert approval.read_bytes() == (EXAMPLES / "reports" / "approval.json").read_bytes()
    for case, expected, code in (("healthy", "ready_to_file", 0), ("stale", "keep_open", 1)):
        output = packs / case
        reconciliation = replay / "reports" / case / "verdict.json"
        assert reconciliation.read_bytes() == (EXAMPLES / "reports" / f"{case}.json").read_bytes(), case
        built = json.loads(run(CLI, "build", "--approval", approval, "--reconciliation",
                               reconciliation, "--output", output, code=code))
        checksum = hashlib.sha256((output / "SHA256SUMS").read_bytes()).hexdigest()
        verified = json.loads(run(CLI, "verify", "--pack", output, "--manifest-sha256", checksum, code=code))
        assert built == verified and built["status"] == expected, case
        assert built == json.loads((output / "verdict.json").read_bytes()), case
        summary = (output / "summary.md").read_text(encoding="utf-8")
        assert expected.replace("_", " ").upper() in summary, case
        if case == "stale":
            assert [(check["check"], check["reason"]) for check in built["open_checks"]] == [
                ("Site B optics", "Observation is stale")
            ]
            assert "Site B optics. Observation is stale." in summary

    fixtures = args.analyzer.resolve().parent / "examples"
    alternate = root / "alternate-approval.json"
    common = ["--analyzer", args.analyzer, "--active", fixtures / "active", "--restore",
              fixtures / "label-only" / "restore", "--recovery-option", "parallel-validation",
              "--minimum-slack-seconds", "120"]
    run(args.gate, "draft", *common, "--reviewer", "Different fictional reviewer", "--output", alternate)
    alternate_decision = root / "alternate-decision"
    run(args.gate, "check", *common, "--approval", alternate, "--output", alternate_decision)

    invalid = root / "invalid"
    invalid.mkdir()
    for case in ("edited", "missing", "mixed"):
        pack = invalid / case
        shutil.copytree(packs / "healthy", pack)
        if case == "edited":
            with (pack / "reconciliation.json").open("ab") as handle:
                handle.write(b"\n")
            reason = "reconciliation.json: SHA-256 mismatch"
        elif case == "missing":
            (pack / "approval.json").unlink()
            reason = "approval.json: missing"
        else:
            alternate_file = alternate_decision / "verdict.json"
            shutil.copyfile(alternate_file, pack / "approval.json")
            manifest = pack / "SHA256SUMS"
            paths = [line.split("  ")[1] for line in manifest.read_text().splitlines()]
            manifest.write_text("".join(f"{hashlib.sha256((pack / name).read_bytes()).hexdigest()}  {name}\n"
                                        for name in paths), encoding="ascii")
            reason = "reconciliation.json: linked approval digest does not match approval.json"
            build_error = json.loads(run(CLI, "build", "--approval", alternate_file, "--reconciliation",
                                         pack / "reconciliation.json", "--output", root / "rejected", code=2))
            assert reason in build_error["error"] and not (root / "rejected").exists()
        result = run(CLI, "verify", "--pack", pack, code=2)
        report = json.loads(result)
        assert report["status"] == "invalid_evidence" and reason in report["error"], case
        (invalid / f"{case}-verification.json").write_text(result, encoding="utf-8")
        print(f"{case}: {report['error']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("reconciler-demo", "analyzer", "gate", "evaluator", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    demo(parser.parse_args())
