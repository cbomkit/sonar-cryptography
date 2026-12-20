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
package com.ibm.mapper.utils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import com.ibm.engine.rule.version.LibraryRange;
import com.ibm.engine.rule.version.VersionRange;
import com.ibm.mapper.model.algorithms.RSA;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class DetectionLocationTest {
    @Test
    void libraryIsPresentOnlyWhenSupplied(@TempDir Path sourceRoot) {
        // Source scanners can supply an absolute path and their rule's library.
        String sourcePath = sourceRoot.resolve("Keys.java").toString();
        DetectionLocation source = new DetectionLocation(sourcePath, 1, 0, List.of("RSA"), "jdk");
        assertThat(source.filePath()).isEqualTo(sourcePath);
        assertThat(new RSA(source).getLibrary()).contains("jdk");

        // A file-backed node carries its evidence without requiring rule metadata.
        DetectionLocation file = new DetectionLocation("data/input.bin");
        assertThat(file.keywords()).isEmpty();
        assertThat(new RSA(file).getLibrary()).isEmpty();
    }

    @Test
    void mergesOnlyLocationsOfTheSameLibrary() {
        DetectionLocation jdk = new DetectionLocation("Keys.java", 3, 1, List.of("RSA"), "jdk");
        DetectionLocation bcprov =
                new DetectionLocation("Keys.java", 3, 1, List.of("RSA"), "bcprov");
        assertThat(jdk)
                .isEqualTo(new DetectionLocation("Keys.java", 3, 1, List.of("RSA"), "jdk"))
                .hasSameHashCodeAs(new DetectionLocation("Keys.java", 3, 1, List.of("RSA"), "jdk"))
                .isNotEqualTo(bcprov);

        // the range takes no part, so findings of two ranges of one library still merge
        assertThat(bcprov.withLibraryRange(new LibraryRange("bcprov", VersionRange.of("1.84", ""))))
                .isEqualTo(bcprov)
                .hasSameHashCodeAs(bcprov);
    }

    @ParameterizedTest
    @DisabledOnOs(value = OS.WINDOWS, disabledReason = "Windows paths cannot end in a space")
    @CsvSource({"' ', ' '", "'./ ', ' '", "'dir/ ', 'dir/ '"})
    void preservesWhitespaceOnlyFileNames(String path, String expected) {
        assertThat(new DetectionLocation(path).filePath()).isEqualTo(expected);
        assertThat(new DetectionLocation(path, 1).filePath()).isEqualTo(expected);
        assertThat(new DetectionLocation(path, 1, 0).filePath()).isEqualTo(expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", ".", "dir/..", "..", "../input.bin", "data/../../input.bin"})
    void rejectsPathsOutsideTheScanOrWithoutAFile(String path) {
        assertThatIllegalArgumentException().isThrownBy(() -> new DetectionLocation(path));
    }

    @Test
    void rejectsAnAbsoluteFilePath(@TempDir Path scanRoot) {
        String absolutePath = scanRoot.resolve("input.bin").toString();
        assertThatIllegalArgumentException().isThrownBy(() -> new DetectionLocation(absolutePath));
    }

    @Test
    void rejectsInvalidCoordinates() {
        // File evidence uses one-based lines and zero-based offsets.
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new DetectionLocation("input.txt", 0));
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new DetectionLocation("input.txt", 1, -1));

        // The full constructor enforces the same invariant when coordinates are nullable.
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new DetectionLocation("input.txt", null, 0, List.of(), null));
    }
}
