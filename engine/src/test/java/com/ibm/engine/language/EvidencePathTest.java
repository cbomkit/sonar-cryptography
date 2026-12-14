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
package com.ibm.engine.language;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.net.URI;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EvidencePathTest {
    @Test
    void comparesWholeSegmentsAndPreservesSpecialCharacters(@TempDir Path directory) {
        Path root = directory.resolve("project");
        URI inside = root.resolve("module/src/../Hash #1.java").toUri();
        Path sibling = directory.resolve("project-other/Hash.java");

        assertThat(EvidencePath.forSource(inside, "Hash #1.java", root.resolve(".")))
                .isEqualTo("module/Hash #1.java");
        assertThat(
                        EvidencePath.forSource(
                                root.resolve("../project-other/Hash.java").toUri(),
                                "Hash.java",
                                root))
                .isEqualTo(sibling.toString().replace(File.separatorChar, '/'));
    }

    @Test
    void preservesTheSourceForVirtualFilesAndUnrecognizedSonarPaths() {
        URI source = URI.create("file:///project/first/src/Hash.java");
        assertThat(EvidencePath.forSource(source, "other/src/Hash.java", null))
                .isEqualTo("/project/first/src/Hash.java");
        URI virtual = URI.create("memory:///generated/Hash.java");
        assertThat(EvidencePath.forSource(virtual, "Hash.java", null))
                .isEqualTo("/generated/Hash.java");
    }
}
