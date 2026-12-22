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
package org.pqca.indexing.cpp;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.errors.ClientDisconnected;
import org.pqca.scanning.SourceModule;

class CppIndexServiceTest {
    private static final File PROJECT = new File("src/test/files/cpp");

    @Test
    void separatesNestedBuildModulesAndOmitsTests() throws ClientDisconnected {
        var indexer = new CppIndexService(PROJECT);
        List<SourceModule> modules = indexer.index(null);

        assertThat(indexer.getMainBuildType()).contains(CppBuildType.CMAKE);
        assertThat(indexer.getMainBuildTypeFromModuleDirectory(new File(PROJECT, "crypto")))
                .isEqualTo(CppBuildType.MAKE);
        Path root = PROJECT.toPath().toAbsolutePath();
        assertThat(modules)
                .extracting(SourceModule::directory)
                .containsExactly(root.resolve("crypto"), root);
        assertThat(modules.getFirst().files())
                .containsExactly(
                        root.resolve("crypto/cipher.cpp"), root.resolve("crypto/digest.hpp"));
        assertThat(modules.getLast().files()).containsExactly(root.resolve("digest.c"));
    }

    @Test
    void acceptsCustomExclusionsInPlaceOfTheDefaults() throws ClientDisconnected {
        var indexer = new CppIndexService(PROJECT);
        indexer.setExcludePatterns(List.of("^crypto", "digest\\.c$"));
        assertThat(indexer.index(null))
                .flatExtracting(SourceModule::files)
                .containsExactly(PROJECT.toPath().toAbsolutePath().resolve("tests/ignored.cc"));
    }
}
