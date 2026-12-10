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
import static org.assertj.core.groups.Tuple.tuple;

import java.io.File;
import java.util.List;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Test;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.ProjectModule;
import org.pqca.indexing.go.GoBuildType;
import org.pqca.indexing.go.GoIndexService;
import org.pqca.scanning.ScanResultDTO;
import org.sonar.api.batch.fs.InputFile;

class GoScannerServiceTest {
    @Test
    void indexesAndScansAGoPackage() throws ClientDisconnected {
        // Index a module with two source files, a module manifest and an excluded Go test.
        var directory = new File("src/test/files/go");
        var indexer = new GoIndexService(directory);
        List<ProjectModule> index = indexer.index(null);

        assertThat(indexer.getMainBuildType()).contains(GoBuildType.GO);
        assertThat(index)
                .singleElement()
                .satisfies(module ->
                        assertThat(module.inputFileList())
                                .extracting(InputFile::filename, InputFile::language)
                                .containsExactlyInAnyOrder(
                                        tuple("go.mod", "gomod"),
                                        tuple("digest.go", "go"),
                                        tuple("source.go", "go")));

        // Run the native package analyzer through the library's public scanner entry point.
        ScanResultDTO result = new GoScannerService(directory).scan(index);

        // Only source files contribute to the scan totals and inventory.
        assertThat(result.numberOfScannedFiles()).isEqualTo(2);
        assertThat(result.cbom().cycloneDXbom().getComponents())
                .singleElement()
                .satisfies(component -> {
                    assertThat(component.getName()).isEqualTo("SHA-256");

                    // Report the calls in both the assignment and the direct return.
                    assertThat(component.getEvidence().getOccurrences())
                            .extracting(Occurrence::getLocation, Occurrence::getLine)
                            .containsExactlyInAnyOrder(
                                    tuple("src/test/files/go/digest.go", 6),
                                    tuple("src/test/files/go/digest.go", 11));
                });
    }
}
