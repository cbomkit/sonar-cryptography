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
package org.pqca.scanning.multilanguage;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import com.ibm.output.cyclondx.CBOMOutputFile;
import java.io.File;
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
import org.pqca.indexing.ProjectModule;
import org.pqca.indexing.csharp.CSharpIndexService;
import org.pqca.indexing.java.JavaIndexService;
import org.pqca.indexing.python.PythonIndexService;
import org.pqca.scanning.CBOM;
import org.pqca.scanning.ScanResultDTO;
import org.pqca.scanning.ScannerService;
import org.pqca.scanning.csharp.CSharpScannerService;
import org.pqca.scanning.java.JavaScannerService;
import org.pqca.scanning.python.PythonScannerService;
import org.pqca.utils.AssertableCBOM;

/** Scanners for several languages send their findings to one collector supplied by the caller. */
class SharedCollectorTest {
    /** A checkout with two Java modules, a Python file and a C# file. */
    private static final File CHECKOUT = new File("src/test/files/checkout");

    @Test
    void scansEveryLanguageOfACheckoutIntoOneReport() throws Exception {
        // Index the Java modules first/ and second/, and the loose Python and C# sources.
        List<ProjectModule> java = new JavaIndexService(CHECKOUT).index(null);
        List<ProjectModule> python = new PythonIndexService(CHECKOUT).index(null);
        List<ProjectModule> csharp = new CSharpIndexService(CHECKOUT).index(null);
        assertThat(java)
                .extracting(ProjectModule::identifier)
                .containsExactlyInAnyOrder("first", "second");

        // Send the findings of all three scans to one collector and build one report at the end.
        CBOMOutputFile collected = new CBOMOutputFile();
        JavaScannerService javaScanner = new JavaScannerService(CHECKOUT);
        javaScanner.setRequireBuild(false);
        ScanResultDTO javaResult = javaScanner.scan(java, collected::add);
        new PythonScannerService(CHECKOUT).scan(python, collected::add);
        new CSharpScannerService(CHECKOUT).scan(csharp, collected::add);
        Bom bom = collected.getBom();
        bom.getComponents().forEach(c -> ScannerService.sanitizeOccurrence(CHECKOUT, c));

        // A collected scan reports its counts but leaves the report to the caller.
        assertThat(javaResult.numberOfScannedFiles()).isEqualTo(2);
        assertThat(javaResult.cbom()).isNull();

        // Each asset is reported at its file and line.
        String base = CHECKOUT.getPath() + "/";
        AssertableCBOM report = new AssertableCBOM(new CBOM(bom));
        assertThat(report.hasDetectionWithNameAt("SHA-256", base + "first/src/Hash.java", 5))
                .isTrue();
        assertThat(report.hasDetectionWithNameAt("SHA-384", base + "second/src/Hash.java", 5))
                .isTrue();
        assertThat(report.hasDetectionWithNameAt("Fernet", base + "python/keys.py", 3)).isTrue();
        assertThat(report.hasDetectionWithNameAt("SHA-512", base + "dotnet/Hash.cs", 4)).isTrue();
        // One component per asset across languages: Fernet's HMAC also uses SHA-256, so the
        // component lists the Java and the Python occurrence, and the two Hash.java stay apart.
        assertThat(occurrencesOf(bom, "SHA-256"))
                .containsExactlyInAnyOrder(
                        tuple(base + "first/src/Hash.java", 5), tuple(base + "python/keys.py", 3));
        assertThat(occurrencesOf(bom, "SHA-384"))
                .containsExactly(tuple(base + "second/src/Hash.java", 5));
        assertThat(bom.getComponents()).extracting(Component::getName).doesNotHaveDuplicates();

        // The report is valid CycloneDX 1.6, and every dependency names a component in it.
        String serialized = BomGeneratorFactory.createJson(Version.VERSION_16, bom).toJsonString();
        assertThat(new JsonParser().validate(serialized, Version.VERSION_16)).isEmpty();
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
        List<ProjectModule> python = new PythonIndexService(CHECKOUT).index(null);

        // A collected scan leaves the scanner's own report empty.
        PythonScannerService scanner = new PythonScannerService(CHECKOUT);
        CBOMOutputFile collected = new CBOMOutputFile();
        scanner.scan(python, collected::add);
        assertThat(collected.getBom().getComponents()).isNotEmpty();

        // The existing entry point still returns the scan's report.
        CBOM cbom = scanner.scan(python).cbom();
        assertThat(cbom).isNotNull();
        assertThat(
                        new AssertableCBOM(cbom)
                                .hasDetectionWithNameAt(
                                        "Fernet", CHECKOUT.getPath() + "/python/keys.py", 3))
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
