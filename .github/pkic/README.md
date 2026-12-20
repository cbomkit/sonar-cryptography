# PKIC profile check

Run **Actions → PKIC profile check → Run workflow** to check the shared output and
the plugin and library outputs for each language. The [workflow](../workflows/pkic-profile-check.yml)
runs on demand. It leaves the scanner's CBOM unchanged.

The summary compares the scanner's document with a copy enriched by PKIC's
`scanner_to_profile.py`. Each fixture has an `answers.json` in its module under
`src/test/files/pkic/`. These are statements by a fictional producer about the
fixture's interface type, endpoints and absence of a management interface.
The subject, lifecycle and coverage come from the original CBOM.

| Output | Interface facts from the scanner | How to interpret a passing enumeration |
| --- | --- | --- |
| `output-shared` | Protocol and version from fixed findings | Tests serialization of the TLS component. |
| Java, Go, C# | Protocol and version from the language fixture | `scannerElement` must resolve to `TLSv1.3`. Losing that component breaks conversion. |
| Python, C/C++ | **Producer only** | The example proxy terminates TLS outside the fixture. The check exercises conversion and metadata. The Maven tests independently check the detected algorithms. |

When adding TLS detection, include a real TLS configuration in both language fixtures.
Replace `protocol` and `protocolVersion` in their answers with `scannerElement` naming the
detected protocol. Check that the summary credits the scan for both facts and that removing
the configuration makes the check fail.

## What fails the workflow

Every enriched CBOM must conform to `interface-enumeration`. Missing inputs, tool errors,
refused evaluations and skipped CycloneDX schema checks fail the workflow for either profile.
The raw verdicts and `interface-disclosure` gaps are informational. Disclosure still needs
per-interface key exchange, encryption, authentication and implementing library (I3–I5, I9),
the product SBOM's BOM-Link and SHA-256 (R1), and vulnerability statements or a declaration
that none are published (R2).

The `pkic-profile-check` artifact includes the originals, answers, converted CBOMs and
JSON reports. The converter records `schemaChecked` and `factsFromScan` under `converter`.
It writes a separate CBOM per profile because the attributes it marks unknown vary by profile.
