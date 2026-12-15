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
package com.ibm.output.cyclonedx;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class FileOccurrenceTest {
    private final ObjectMapper json = new ObjectMapper();

    @TempDir Path tempDir;

    @Test
    void scopesEvidenceToEachReportIncludingNestedAssets() {
        String source = tempDir.resolve("first/src/Keys.java").toString();
        DetectionLocation location = new DetectionLocation(source, 5, 0, List.of(), "jdk");
        PublicKey key = new PublicKey((PublicKeyEncryption) new RSA(location));

        var project =
                new CBOMOutputFileFactory(CBOMOptions.builder().projectDirectory(tempDir).build())
                        .createOutputFormat(List.of(key));
        var collector = new CBOMOutputFile();
        collector.add(List.of(key));

        // The key and its algorithm share the same source, which the collector sees as supplied.
        assertThat(project.getBom().getComponents())
                .flatExtracting(component -> component.getEvidence().getOccurrences())
                .extracting(Occurrence::getLocation)
                .containsExactly("first/src/Keys.java", "first/src/Keys.java");
        assertThat(collector.getBom().getComponents())
                .flatExtracting(component -> component.getEvidence().getOccurrences())
                .extracting(Occurrence::getLocation)
                .containsExactly(source, source);
    }

    @ParameterizedTest
    @ValueSource(strings = {"data/input.bin", "./data/input.bin"})
    void writesOnlyTheNormalizedRelativePath(String path) throws IOException {
        // Record file evidence without coordinates or source context.
        DetectionLocation location = new DetectionLocation(path);
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(new PublicKey((PublicKeyEncryption) new RSA(location))));
        Path result = tempDir.resolve("cbom.json");
        output.saveTo(result.toFile());

        // Each component records exactly the supplied location after path normalization.
        JsonNode components = json.readTree(result.toFile()).required("components");
        JsonNode expected = json.readTree("[{\"location\":\"data/input.bin\"}]");
        assertThat(components.size()).isEqualTo(2);
        for (JsonNode component : components) {
            assertThat(component.at("/evidence/occurrences")).isEqualTo(expected);
        }
    }

    @Test
    void distinguishesMissingContextFromLiteralNull() {
        CBOMOutputFile output = new CBOMOutputFile();
        DetectionLocation plain = new DetectionLocation("Keys.java", 3, 0);
        DetectionLocation literal =
                new DetectionLocation("Keys.java", 3, 0, List.of("null"), "jdk");
        output.add(List.of(new RSA(plain), new RSA(literal), new RSA(plain)));

        assertThat(output.getBom().getComponents().getFirst().getEvidence().getOccurrences())
                .extracting(Occurrence::getAdditionalContext)
                .containsExactly(null, "null");
    }

    @Test
    void preservesDistinctEvidenceWhenMergingAnAlgorithm() throws IOException {
        // Report the same algorithm with different precision, including a repeated file occurrence.
        String path = "data/input.txt";
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(
                List.of(
                        new RSA(new DetectionLocation(path)),
                        new RSA(new DetectionLocation(path)),
                        new RSA(new DetectionLocation(path, 3)),
                        new RSA(new DetectionLocation(path, 3, 0)),
                        new RSA(
                                new DetectionLocation(
                                        "Keys.java", 5, 2, List.of("getInstance", "RSA"), "jdk"))));

        // Compare full objects to distinguish an absent offset from column zero.
        Path result = tempDir.resolve("cbom.json");
        output.saveTo(result.toFile());
        JsonNode document = json.readTree(result.toFile());
        assertThat(document.at("/components/0/evidence/occurrences"))
                .isEqualTo(
                        json.readTree(
                                """
                                [
                                  {"location":"data/input.txt"},
                                  {"location":"data/input.txt","line":3},
                                  {"location":"data/input.txt","line":3,"offset":0},
                                  {"location":"Keys.java","line":5,"offset":2,"additionalContext":"getInstance"}
                                ]
                                """));
    }
}
