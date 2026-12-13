#!/usr/bin/env python3
"""Export the compiled detector rule graph through an explicit JVM entry point."""

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    # Select a complete language module and an optional library filter.
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=ROOT, help="Detector checkout to compile")
    parser.add_argument("--module", default="java", choices=["java", "python", "go", "csharp"])
    parser.add_argument("--library", help="Limit module roots to this @LibraryVersions library id")
    parser.add_argument("--adapter", help="Override the selected library's inventory adapter")
    parser.add_argument("--ecosystem", help="Override the selected library's artifact ecosystem")
    parser.add_argument("--artifact", help="Override the selected library's artifact coordinates")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not args.library and (args.adapter or args.ecosystem or args.artifact):
        parser.error("Library metadata overrides require --library")
    project = args.project.resolve(strict=True)
    source = Path(__file__).with_name("rule-manifest-exporter") / "RuleManifestExporter.java"
    output = args.output.resolve()

    # Maven supplies the compiled rules and classpath; the selected helper runs as Java source.
    subprocess.run(
        [
            "mvn",
            "-B",
            "-ntp",
            "-pl",
            args.module,
            "-am",
            "compile",
            "dependency:build-classpath",
            "-Dmdep.outputFile=target/rule-export-classpath.txt",
        ],
        cwd=project,
        check=True,
        stdout=sys.stderr,
    )
    dependency_file = project / args.module / "target/rule-export-classpath.txt"
    classpath = os.pathsep.join(
        [str(project / args.module / "target/classes"), dependency_file.read_text().strip()]
    )
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=project, text=True).strip()
    dirty = bool(
        subprocess.check_output(["git", "status", "--porcelain"], cwd=project, text=True).strip()
    )
    java = (
        str(Path(os.environ["JAVA_HOME"]) / "bin/java") if os.environ.get("JAVA_HOME") else "java"
    )

    # Publish the completed manifest atomically so failed exports preserve the previous result.
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".rule-export-") as temporary:
        pending = Path(temporary) / "manifest.json"
        subprocess.run(
            [
                java,
                "--class-path",
                classpath,
                str(source),
                str(pending),
                args.module,
                args.library or "",
                args.adapter or "",
                args.ecosystem or "",
                args.artifact or "",
                revision,
                str(dirty).lower(),
            ],
            check=True,
            stdout=sys.stderr,
        )
        pending.replace(output)
    print(output)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(
            f"Rule export failed with exit code {error.returncode}. See the Maven/Java diagnostics above."
        )
    except OSError as error:
        sys.exit(f"Rule export failed: {error}")
