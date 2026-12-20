"""Compare each scanner CBOM with a copy enriched by the fixture's producer.

Run from the repository root after Maven writes the CBOMs and the workflow
downloads the PKIC tools. PKIC evaluates both documents. This script decides
which results fail the job and prints a Markdown table for GitHub Actions.
"""

from __future__ import annotations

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


def main() -> int:
    print_summary_header()
    fixtures = expected_fixtures()
    exit_code = 0

    # Flag new outputs that have no matching fixture.
    for cbom in sorted(Path().glob("*/target/profile-check/*.cdx.json")):
        if cbom not in fixtures:
            print(f"::error::Unexpected CBOM: {cbom}", file=sys.stderr)
            exit_code = 1

    # Start from the fixtures so a skipped Maven test shows up as a missing CBOM.
    for cbom, answers in sorted(fixtures.items()):
        name = cbom.name.removesuffix(".cdx.json")
        if not cbom.is_file() or not answers.is_file():
            missing = cbom if not cbom.is_file() else answers
            print(f"::error::Missing input: {missing}", file=sys.stderr)
            print(f"| `{name}` | Both | Missing `{missing.name}` | — | — |")
            exit_code = 1
            continue

        # Keep the answers, reports and enriched copies together in the artifact.
        output_dir = RESULTS / name
        output_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(answers, output_dir / "answers.json")

        # Finish the whole table even if an earlier check failed.
        for profile in (ENUMERATION, DISCLOSURE):
            if not check_profile(cbom, answers, profile, output_dir):
                exit_code = 1

    return exit_code


def expected_fixtures() -> dict[Path, Path]:
    """Map each expected Maven output to its producer's answers.json."""
    # The shared serialization test uses fixed findings for all languages.
    shared = Path("output/target/profile-check/output-shared.cdx.json")
    fixtures = {shared: Path("output/src/test/files/pkic/answers.json")}

    # For example, the plugin's pkic/java/ fixture produces plugin-java.cdx.json.
    for kind in ("plugin", "lib"):
        module = Path(f"sonar-cryptography-{kind}")
        for language in (module / "src/test/files/pkic").iterdir():
            if language.is_dir():
                cbom = module / "target/profile-check" / f"{kind}-{language.name}.cdx.json"
                fixtures[cbom] = language / "answers.json"
    return fixtures


def check_profile(cbom: Path, answers: Path, profile: str, output_dir: Path) -> bool:
    """Print one summary row and return whether the job can accept this result."""
    name = output_dir.name
    rules = TOOLS / f"profile-{profile}.rules.json"
    scanner_verdict = "Error"
    try:
        # First measure what the scanner can state on its own.
        scanner = run_pkic(
            [TOOLS / "validate_cbom.py", cbom, rules],
            output_dir / f"{profile}-scanner.json",
        )
        scanner_verdict = format_verdict(scanner)

        # The converter adds the producer's answers and runs the validator itself.
        # Each profile asks for different facts, so it gets its own enriched CBOM.
        enriched_cbom = output_dir / f"{profile}.cdx.json"
        enriched_cbom.unlink(missing_ok=True)  # Discard any previous run's output.
        enriched = run_pkic(
            [TOOLS / "scanner_to_profile.py", cbom, answers, enriched_cbom, "--profile", rules],
            output_dir / f"{profile}-producer.json",
        )

        # PKIC can return a conforming verdict when jsonschema or the schemas are missing.
        if enriched["converter"]["schemaChecked"] is not True:
            raise ValueError(f"{profile}-producer: CycloneDX schema not checked")
        if not enriched_cbom.is_file():
            raise ValueError(f"{profile}-producer: missing converted CBOM")

        enriched_verdict = format_verdict(enriched)
        scan_facts = format_scan_facts(enriched["converter"]["factsFromScan"])
        print(f"| `{name}` | {profile} | {scanner_verdict} | {enriched_verdict} | {scan_facts} |")
    except (OSError, ValueError, KeyError) as error:
        print(f"::error::{name} {profile}: {error}", file=sys.stderr)
        print(f"| `{name}` | {profile} | {scanner_verdict} | See job log | — |")
        return False

    # Only enriched enumeration must conform. Disclosure gaps such as a missing
    # SBOM are useful to report, but the fixtures cannot supply them yet.
    if profile == ENUMERATION:
        return enriched["conforms"]
    return True


def run_pkic(command: list[Path | str], report_file: Path) -> dict:
    """Save the upstream tool's JSON report and diagnostics, including on failure."""
    process = subprocess.run(
        [sys.executable, *command, "--json"], capture_output=True, text=True, check=False
    )
    report_file.write_text(process.stdout)
    if process.stderr:
        report_file.with_suffix(".log").write_text(process.stderr)

    # PKIC uses 0 for conformance and 1 for a failed profile. All other codes
    # indicate an error or refusal, which fails the job for either profile.
    if process.returncode not in (0, 1):
        detail = process.stderr.strip() or f"see {report_file}"
        raise ValueError(f"{report_file.stem} exited {process.returncode}: {detail}")

    report = json.loads(process.stdout)
    conforms = process.returncode == 0
    if not report["evaluated"] or report["conforms"] != conforms:
        raise ValueError(f"{report_file.stem}: inconsistent verdict")
    return report


def format_verdict(result: dict) -> str:
    """Summarize failed mandatory rules, for example 'Fails P1, P2, R1, R2'."""
    if result["conforms"]:
        return "Conforms"

    # PKIC lists product and reference rules once, followed by a table per interface.
    report = result["report"]
    rows = report["product"] + report["references"]
    for interface in report["interfaces"]:
        rows.extend(interface["rows"])

    failed_rules = []
    for row in rows:
        if row["level"] == "MUST" and not row["ok"]:
            # The table already names the profile: interface-disclosure#I3 → I3.
            failed_rules.append(row["id"].split("#")[-1])
    return "Fails " + ", ".join(failed_rules)


def format_scan_facts(facts_by_interface: dict) -> str:
    """Show which interface facts the converter credits to the scanner."""
    interfaces = []
    for ref, facts in facts_by_interface.items():
        # A producer can supply the entire interface, as in the Python and C/C++ fixtures.
        if not facts:
            interfaces.append(f"{ref}: **producer only**")
            continue

        names = []
        for name, source in facts.items():
            # Retain the attribution when both the scan and producer supplied values.
            if source == "scan":
                names.append(name)
            else:
                names.append(f"{name} ({source})")
        interfaces.append(f"{ref}: {', '.join(names)}")
    return "; ".join(interfaces)


def print_summary_header() -> None:
    print("## PKIC CBOM profile check\n")
    commit = os.getenv("PKIC_COMMIT")
    if commit:
        print(
            f"[pkic/cbom@{commit[:7]}](https://github.com/pkic/cbom/tree/{commit}/docs/methodology)\n"
        )
    print(
        "Required: schema-checked `interface-enumeration` with producer answers. "
        "Scanner verdicts and disclosure gaps are informational.\n"
    )
    print("| CBOM | Profile | Scanner | With producer answers | Interface facts from scan |")
    print("| --- | --- | --- | --- | --- |")


if __name__ == "__main__":
    sys.exit(main())
