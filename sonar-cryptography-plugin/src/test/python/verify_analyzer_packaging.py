"""Check the server-provided analyzers and bundled Go materials in the release JAR."""

import argparse
from io import BytesIO
from pathlib import Path
import xml.etree.ElementTree as ET
from zipfile import ZipFile


def verify(plugin_jar, repository):
    root = Path(__file__).resolve().parents[4]
    namespace = {"m": "http://maven.apache.org/POM/4.0.0"}
    properties = ET.parse(root / "pom.xml").find("m:properties", namespace)
    with ZipFile(plugin_jar) as packaged:
        names = packaged.namelist()
        assert len(names) == len(set(names)), "Duplicate JAR entries"
        notice = packaged.read("META-INF/THIRD-PARTY-NOTICES.txt").decode()
        assert "${" not in notice, "Unresolved Maven properties in notices"
        assert packaged.read("META-INF/LICENSE.txt") == (root / "LICENSE.txt").read_bytes()

        # Verify the host contract and catch accidental shading of analyzer APIs or implementations.
        manifest = packaged.read("META-INF/MANIFEST.MF").decode().replace("\r\n ", "")
        headers = manifest.splitlines()
        minimum_api = properties.find("m:sonar.minVersion", namespace).text
        assert "Sonar-Version: " + minimum_api in headers, "Incorrect minimum SonarQube Plugin API"
        required = ",".join(
            lang + ":" + properties.find("m:sonar." + lang + ".version", namespace).text
            for lang in ("java", "python")
        )
        assert "Plugin-RequirePlugins: " + required in headers
        archives = [Path(name).name for name in names if name.endswith((".jar", ".zip"))]
        for lang in ("java", "python"):
            prefixes = (
                f"org/sonar/{lang}/", f"org/sonar/plugins/{lang}/",
                f"META-INF/maven/org.sonarsource.{lang}/",
            )
            assert not any(name.startswith(prefixes) for name in names), "Bundled analyzer: " + lang
            assert not any(
                name.startswith((f"sonar-{lang}-", f"{lang}-frontend-")) for name in archives
            ), "Bundled analyzer archive: " + lang

        # Go still ships with its upstream notices and corresponding source.
        version = properties.find("m:sonar.go.version", namespace).text
        artifact = "sonar-go-plugin"
        coordinate = "org.sonarsource.go:" + artifact + ":" + version
        assert coordinate in notice, "Missing resolved coordinate: " + coordinate
        source_name = artifact + "-" + version + "-sources.jar"
        assert source_name in notice, "Missing matching source URL: " + source_name
        artifact_directory = repository / "org/sonarsource/go" / artifact / version
        binary = artifact_directory / (artifact + "-" + version + ".jar")
        prefix = "META-INF/third-party/analyzers/" + artifact + "-" + version + "-jar/"
        assert prefix in notice, "Incorrect legal-file directory: " + prefix
        with ZipFile(binary) as original:
            assert packaged.read("META-INF/third-party/SSALv1.txt") == original.read("licenses/LICENSE.txt")
            legal_files = [
                name
                for name in original.namelist()
                if not name.endswith("/") and (
                    "license" in name.lower()
                    or "notice" in name.lower()
                    or name.startswith("about_files/")
                )
            ]
            assert legal_files, "No upstream legal files found: " + artifact
            for name in legal_files:
                assert packaged.read(prefix + name) == original.read(name), (
                    "Missing or changed legal file: " + prefix + name
                )
        # Check the published source archives, not just their filenames.
        sources = artifact_directory / source_name
        assert packaged.read(
            "META-INF/third-party/analyzer-sources/" + source_name
        ) == sources.read_bytes()

        revision = properties.find("m:sonar.go.source.revision", namespace).text
        origin = properties.find("m:sonar.go.source.origin-revision", namespace).text
        assert revision in notice and origin in notice, "Missing Go source provenance"
        with ZipFile(binary) as go:
            manifest = go.read("META-INF/MANIFEST.MF").decode().replace("\r\n ", "")
            assert "Implementation-Build: " + origin in manifest, (
                "Go dependency changed: update the matching release source revisions"
            )

        archive_name = "sonar-go-" + version + "-" + revision + "-source.zip"
        archive = packaged.read("META-INF/third-party/analyzer-sources/" + archive_name)
        with ZipFile(BytesIO(archive)) as source:
            assert source.comment.decode() == revision, "Wrong Go source revision"
            prefix = "sonar-go-" + revision + "/"
            for path in (
                "LICENSE.txt",
                "sonar-go-commons/src/main/java/org/sonar/go/converter/GoConverter.java",
                "sonar-go-to-slang/main.go",
                "sonar-go-to-slang/goparser.go",
                "sonar-go-to-slang/generate_source.go",
                "sonar-go-to-slang/mapping_generated.go",
                "sonar-go-to-slang/go.mod",
                "sonar-go-to-slang/go.sum",
                "sonar-go-to-slang/make.sh",
                "build-logic/common/build.gradle.kts",
            ):
                assert source.read(prefix + path), "Missing Go release source: " + path
            source_jar = artifact_directory / ("sonar-go-plugin-" + version + "-sources.jar")
            with ZipFile(source_jar) as published:
                java_files = [name for name in published.namelist() if name.endswith(".java")]
                assert java_files, "No published Go Java sources to compare"
                for name in java_files:
                    assert source.read(
                        prefix + "sonar-go-plugin/src/main/java/" + name
                    ) == published.read(name), "Go release source mismatch: " + name
    print(
        "Verified server-provided Java and Python analyzers and bundled Go materials in "
        + str(plugin_jar)
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plugin_jar", type=Path)
    parser.add_argument("--repository", type=Path, default=Path.home() / ".m2/repository")
    arguments = parser.parse_args()
    verify(arguments.plugin_jar, arguments.repository)
