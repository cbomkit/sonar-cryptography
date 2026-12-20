"""Compare scanner and producer reports for the on-demand PKIC profile check."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

TOOLS = Path("target/pkic/docs/methodology")
RESULTS = Path("target/pkic-profile-check")
ENUMERATION = "interface-enumeration"
DISCLOSURE = "interface-disclosure"


def fixtures():
    shared = Path("output/target/profile-check/output-shared.cdx.json")
    pairs = {shared: Path("output/src/test/files/pkic/answers.json")}
    for kind in ("plugin", "lib"):
        module = Path(f"sonar-cryptography-{kind}")
        for folder in (module / "src/test/files/pkic").iterdir():
            if folder.is_dir():
                cbom = module / "target/profile-check" / f"{kind}-{folder.name}.cdx.json"
                pairs[cbom] = folder / "answers.json"
    return pairs


def evaluate(cbom, profile, directory, answers=None):
    rules = TOOLS / f"profile-{profile}.rules.json"
    if answers is None:
        command = [TOOLS / "validate_cbom.py", cbom, rules]
        label = f"{profile}-scanner"
    else:
        # The converter marks unknown facts according to the requested profile.
        output = directory / f"{profile}.cdx.json"
        output.unlink(missing_ok=True)
        command = [TOOLS / "scanner_to_profile.py", cbom, answers, output, "--profile", rules]
        label = f"{profile}-producer"

    run = subprocess.run(
        [sys.executable, *command, "--json"], capture_output=True, text=True, check=False
    )
    (directory / f"{label}.json").write_text(run.stdout)
    if run.stderr:
        (directory / f"{label}.log").write_text(run.stderr)

    # Only exit 1 with a completed evaluation is a non-conformance. A bad input,
    # refused evaluation or broken tool must fail the job even for disclosure.
    if run.returncode not in (0, 1):
        detail = run.stderr.strip() or f"see {directory / (label + '.json')}"
        raise ValueError(f"{label} exited {run.returncode}: {detail}")
    report = json.loads(run.stdout)
    if not report["evaluated"] or report["conforms"] != (run.returncode == 0):
        raise ValueError(f"{label}: inconsistent verdict")
    if answers is not None:
        if report["converter"]["schemaChecked"] is not True:
            raise ValueError(f"{label}: CycloneDX schema not checked")
        if not output.is_file():
            raise ValueError(f"{label}: missing converted CBOM")
    return report


def verdict(result):
    if result["conforms"]:
        return "Conforms"
    report = result["report"]
    rows = report["product"] + report["references"]
    for interface in report["interfaces"]:
        rows.extend(interface["rows"])
    missing = [row["id"].split("#")[-1] for row in rows if row["level"] == "MUST" and not row["ok"]]
    return "Fails " + ", ".join(missing)


def scan_facts(result):
    interfaces = []
    for ref, facts in result["converter"]["factsFromScan"].items():
        names = [
            name if source == "scan" else f"{name} ({source})" for name, source in facts.items()
        ]
        interfaces.append(f"{ref}: " + (", ".join(names) or "**producer only**"))
    return "; ".join(interfaces)


def main():
    print("## PKIC CBOM profile check\n")
    if commit := os.getenv("PKIC_COMMIT"):
        print(
            f"[pkic/cbom@{commit[:7]}](https://github.com/pkic/cbom/tree/{commit}/docs/methodology)\n"
        )
    print(
        "Required: schema-checked `interface-enumeration` with producer answers. "
        "Scanner verdicts and disclosure gaps are informational.\n"
    )
    print("| CBOM | Profile | Scanner | With producer answers | Interface facts from scan |")
    print("| --- | --- | --- | --- | --- |")

    pairs = fixtures()
    cboms = set(Path().glob("*/target/profile-check/*.cdx.json"))
    failed = False
    for cbom in sorted(cboms - pairs.keys()):
        print(f"::error::Unexpected CBOM: {cbom}", file=sys.stderr)
        failed = True

    for cbom, answers in sorted(pairs.items()):
        name = cbom.name.removesuffix(".cdx.json")
        if cbom not in cboms or not answers.is_file():
            missing = cbom if cbom not in cboms else answers
            print(f"::error::Missing input: {missing}", file=sys.stderr)
            print(f"| `{name}` | Both | Missing `{missing.name}` | — | — |")
            failed = True
            continue
        directory = RESULTS / name
        directory.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(answers, directory / "answers.json")
        for profile in (ENUMERATION, DISCLOSURE):
            scanner = "Error"
            try:
                scanner = verdict(evaluate(cbom, profile, directory))
                producer = evaluate(cbom, profile, directory, answers)
                print(
                    f"| `{name}` | {profile} | {scanner} | {verdict(producer)} "
                    f"| {scan_facts(producer)} |"
                )
                if profile == ENUMERATION and not producer["conforms"]:
                    failed = True
            except (OSError, ValueError, KeyError) as error:
                print(f"::error::{name} {profile}: {error}", file=sys.stderr)
                print(f"| `{name}` | {profile} | {scanner} | See job log | — |")
                failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
