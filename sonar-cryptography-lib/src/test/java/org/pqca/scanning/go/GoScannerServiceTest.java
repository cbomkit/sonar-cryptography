/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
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
package org.pqca.scanning.go;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.plugin.GoAggregator;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.indexing.go.GoBuildType;
import org.pqca.indexing.go.GoIndexService;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.pqca.scanning.CBOM;
import org.pqca.scanning.Language;
import org.pqca.scanning.LanguageAdapter;
import org.pqca.scanning.ScanResultDTO;
import org.pqca.scanning.SourceModule;
import org.pqca.utils.AssertableCBOM;

class GoScannerServiceTest {
    @Test
    void acceptsModuleMetadataWithoutCountingItAsSource() throws Exception {
        // The metadata can be the only selected file in a module.
        var go = LanguageAdapter.bundled().get(Language.GO);
        Path root = Path.of("src/test/files").toAbsolutePath();
        Path directory = root.resolve("go");
        Path manifest = directory.resolve("go.mod");
        assertThat(go.isModule(directory)).isTrue();
        assertThat(go.accepts(manifest)).isTrue();
        assertThat(go.accepts(directory.resolve("other.mod"))).isFalse();
        var collected = new CBOMOutputFile();
        var metadata =
                go.scan(
                        root,
                        List.of(new SourceModule(directory, List.of(manifest))),
                        collected::add);
        assertThat(metadata.numberOfScannedFiles()).isZero();
        assertThat(metadata.numberOfScannedLines()).isZero();

        // Keep the supplied Go test even though the walking indexer excludes it.
        var module =
                new SourceModule(
                        directory,
                        List.of(
                                manifest,
                                directory.resolve("source.go"),
                                directory.resolve("digest_test.go")));
        var result = go.scan(root, List.of(module), collected::add);
        assertThat(result.numberOfScannedFiles()).isEqualTo(2);
        var report = new AssertableCBOM(new CBOM(collected.getBom()));
        assertThat(report.hasDetectionWithNameAt("SHA-1", "go/digest_test.go", 9)).isTrue();

        // Go analyzes whole packages, but the omitted digest.go with SHA-256 stays out.
        assertThat(collected.getBom().getComponents())
                .extracting(Component::getName)
                .containsExactly("SHA-1");
    }

    @Test
    void stopsAtTheNextModuleWhenTheCollectorFails(@TempDir Path root) throws Exception {
        // Two Go modules each have a finding. A failing collector stops after the first.
        Path fixture = Path.of("src/test/files/go");
        List<SourceModule> modules = new ArrayList<>();
        for (String name : List.of("first", "second")) {
            Path directory = Files.createDirectory(root.resolve(name));
            Path manifest = Files.copy(fixture.resolve("go.mod"), directory.resolve("go.mod"));
            Path source = Files.copy(fixture.resolve("source.go"), directory.resolve("source.go"));
            Path digest = Files.copy(fixture.resolve("digest.go"), directory.resolve("digest.go"));
            modules.add(new SourceModule(directory, List.of(manifest, source, digest)));
        }
        var failure = new IllegalStateException("collector closed");
        List<ProgressMessage> progress = new ArrayList<>();
        assertThatThrownBy(() ->
                        new GoScannerService(progress::add, root.toFile())
                                .scan(
                                        modules,
                                        nodes -> {
                                            throw failure;
                                        }))
                .isSameAs(failure);

        // The second module never starts, and the analyzer has released its state.
        assertThat(progress)
                .filteredOn(message -> message.type() == ProgressMessageType.LABEL)
                .extracting(ProgressMessage::message)
                .anyMatch(message -> message.contains("first"))
                .noneMatch(message -> message.contains("second"));
        assertThat(GoAggregator.getDetectedNodes()).isEmpty();
    }

    @Test
    void indexesAndScansAGoPackage() throws Exception {
        // Index a module with two source files, a module manifest and an excluded Go test.
        var directory = new File("src/test/files/go");
        var indexer = new GoIndexService(directory);
        List<SourceModule> index = indexer.index(null);

        assertThat(indexer.getMainBuildType()).contains(GoBuildType.GO);
        assertThat(index)
                .singleElement()
                .satisfies(module ->
                        assertThat(module.files())
                                .extracting(Path::getFileName)
                                .containsExactlyInAnyOrder(
                                        Path.of("go.mod"),
                                        Path.of("digest.go"),
                                        Path.of("source.go")));

        // The scanner root can be above both the index root and the Go package.
        ScanResultDTO result = new GoScannerService(directory.getParentFile()).scan(index);

        // Only source files contribute to the scan totals and inventory.
        assertThat(result.numberOfScannedFiles()).isEqualTo(2);
        assertThat(result.cbom().cycloneDXbom().getComponents())
                .singleElement()
                .satisfies(component -> {
                    assertThat(component.getName()).isEqualTo("SHA-256");
                    assertThat(component.getEvidence().getOccurrences())
                            .extracting(Occurrence::getLocation, Occurrence::getLine)
                            .containsExactly(tuple("go/digest.go", 6));
                });
    }
}
