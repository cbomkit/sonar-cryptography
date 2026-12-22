/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2026 PQCA
 *
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to you under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.pqca.scanning;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import com.ibm.output.cyclondx.CBOMOutputFile;
import java.io.File;
import java.net.URISyntaxException;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.cyclonedx.Version;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.pqca.indexing.csharp.CSharpIndexService;
import org.pqca.indexing.java.JavaIndexService;
import org.pqca.indexing.python.PythonIndexService;
import org.pqca.scanning.csharp.CSharpScannerService;
import org.pqca.scanning.java.JavaScannerService;
import org.pqca.scanning.python.PythonScannerService;
import org.pqca.utils.AssertableCBOM;
import org.pqca.utils.RequiresLanguages;

/** Scanners for several languages send their findings to one collector supplied by the caller. */
@RequiresLanguages({Language.JAVA, Language.PYTHON, Language.CSHARP})
class SharedCollectorTest {
    /** A checkout with two Java modules, a Python file and a C# file. */
    private static File checkout() throws URISyntaxException {
        return new File(SharedCollectorTest.class.getResource("/src/test/files/checkout").toURI());
    }

    @Test
    void scansSelectedPathsWithoutSonarInputs() throws Exception {
        // Keep the two Java modules separate even though they have identical source names.
        Path root = checkout().toPath();
        var adapters = LanguageAdapter.bundled();
        var java = adapters.get(Language.JAVA);
        Path first = root.resolve("first");
        Path second = root.resolve("second");
        assertThat(java.isModule(first)).isTrue();
        assertThat(java.isModule(second)).isTrue();
        assertThat(java.isModule(first.resolve("src"))).isFalse();
        var modules =
                List.of(
                        new SourceModule(first, List.of(first.resolve("src/Hash.java"))),
                        new SourceModule(second, List.of(second.resolve("src/Hash.java"))));

        // Loose Python and C# files belong to the checkout. All scans share one collector.
        var collected = new CBOMOutputFile();
        ScanResultDTO result = java.scan(root, modules, collected::add);
        adapters.get(Language.PYTHON)
                .scan(
                        root,
                        List.of(new SourceModule(root, List.of(root.resolve("python/keys.py")))),
                        collected::add);
        adapters.get(Language.CSHARP)
                .scan(
                        root,
                        List.of(new SourceModule(root, List.of(root.resolve("dotnet/Hash.cs")))),
                        collected::add);

        // The adapter and the existing indexer must produce the same multilingual report.
        assertThat(result.numberOfScannedFiles()).isEqualTo(2);
        assertThat(result.cbom()).isNull();
        assertSharedReport(collected);
    }

    @Test
    void scansEveryLanguageOfACheckoutIntoOneReport() throws Exception {
        // Index the Java modules together, but the loose Python and C# files from their own
        // folders.
        File checkout = checkout();
        List<SourceModule> java = new JavaIndexService(checkout).index(null);
        List<SourceModule> python = new PythonIndexService(checkout).index(Path.of("python"));
        List<SourceModule> csharp = new CSharpIndexService(checkout).index(Path.of("dotnet"));
        assertThat(java)
                .extracting(SourceModule::directory)
                .containsExactlyInAnyOrder(
                        checkout.toPath().resolve("first"), checkout.toPath().resolve("second"));

        // Send the findings of all three scans to one collector and build one report at the end.
        CBOMOutputFile collected = new CBOMOutputFile();
        JavaScannerService javaScanner = new JavaScannerService(checkout);
        ScanResultDTO javaResult = javaScanner.scan(java, collected::add);
        new PythonScannerService(checkout).scan(python, collected::add);
        new CSharpScannerService(checkout).scan(csharp, collected::add);

        // A collected scan reports its counts but leaves the report to the caller.
        assertThat(javaResult.numberOfScannedFiles()).isEqualTo(2);
        assertThat(javaResult.cbom()).isNull();

        // Both entry points retain the module prefix for the two identically named files.
        Bom standalone = javaScanner.scan(java).cbom().cycloneDXbom();
        assertThat(occurrencesOf(standalone, "SHA-256"))
                .containsExactly(tuple("first/src/Hash.java", 5));
        assertThat(occurrencesOf(standalone, "SHA-384"))
                .containsExactly(tuple("second/src/Hash.java", 5));
        assertSharedReport(collected);
    }

    private static void assertSharedReport(CBOMOutputFile collected) throws Exception {
        // Each asset is reported at its file and line.
        Bom bom = collected.getBom();
        AssertableCBOM report = new AssertableCBOM(new CBOM(bom));
        assertThat(report.hasDetectionWithNameAt("SHA-256", "first/src/Hash.java", 5)).isTrue();
        assertThat(report.hasDetectionWithNameAt("SHA-384", "second/src/Hash.java", 5)).isTrue();
        assertThat(report.hasDetectionWithNameAt("Fernet", "python/keys.py", 3)).isTrue();
        assertThat(report.hasDetectionWithNameAt("SHA-512", "dotnet/Hash.cs", 4)).isTrue();
        // One component per asset across languages: Fernet's HMAC also uses SHA-256, so the
        // component lists the Java and the Python occurrence, and the two Hash.java stay apart.
        assertThat(occurrencesOf(bom, "SHA-256"))
                .containsExactlyInAnyOrder(
                        tuple("first/src/Hash.java", 5), tuple("python/keys.py", 3));
        assertThat(occurrencesOf(bom, "SHA-384")).containsExactly(tuple("second/src/Hash.java", 5));
        assertThat(bom.getComponents()).extracting(Component::getName).doesNotHaveDuplicates();

        // The report is valid CycloneDX, and every dependency names a component in it.
        Version version = collected.getOptions().specVersion();
        String serialized = BomGeneratorFactory.createJson(version, bom).toJsonString();
        assertThat(new JsonParser().validate(serialized, version)).isEmpty();
        Set<String> refs = new HashSet<>();
        bom.getComponents().forEach(c -> assertThat(refs.add(c.getBomRef())).isTrue());
        for (Dependency dependency : bom.getDependencies()) {
            assertThat(refs).contains(dependency.getRef());
            if (dependency.getDependencies() != null) {
                assertThat(refs)
                        .containsAll(
                                dependency.getDependencies().stream()
                                        .map(Dependency::getRef)
                                        .toList());
            }
        }
    }

    @Test
    void keepsThePerScanReportForCallersWithoutACollector() throws Exception {
        File checkout = checkout();
        List<SourceModule> python = new PythonIndexService(checkout).index(null);

        // A collected scan leaves the scanner's own report empty.
        PythonScannerService scanner = new PythonScannerService(checkout);
        CBOMOutputFile collected = new CBOMOutputFile();
        scanner.scan(python, collected::add);
        assertThat(collected.getBom().getComponents()).isNotEmpty();

        // The existing entry point still returns the scan's report.
        CBOM cbom = scanner.scan(python).cbom();
        assertThat(cbom).isNotNull();
        assertThat(new AssertableCBOM(cbom).hasDetectionWithNameAt("Fernet", "python/keys.py", 3))
                .isTrue();
        assertThat(cbom.cycloneDXbom().getComponents())
                .hasSameSizeAs(collected.getBom().getComponents());
    }

    private static List<org.assertj.core.groups.Tuple> occurrencesOf(Bom bom, String name) {
        return bom.getComponents().stream()
                .filter(c -> c.getName().equals(name))
                .map(Component::getEvidence)
                .flatMap(e -> e.getOccurrences().stream())
                .map(o -> tuple(o.getLocation(), o.getLine()))
                .toList();
    }
}
