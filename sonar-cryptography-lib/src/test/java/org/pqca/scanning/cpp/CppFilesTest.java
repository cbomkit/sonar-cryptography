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
package org.pqca.scanning.cpp;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CppFilesTest {
    private static final CppFiles FILES = new CppFiles();

    @ParameterizedTest
    @ValueSource(
            strings = {
                "c", "cc", "cpp", "cxx", "c++", "h", "hh", "hpp", "hxx", "h++", "ipp", "inl", "tpp",
                "cppm", "ixx"
            })
    void acceptsEachExtensionInAnyCaseAndLocale(String extension) {
        // Turkish lower-cases I to a dotless ı, which would break a locale-sensitive comparison.
        Locale previous = Locale.getDefault();
        Locale.setDefault(Locale.forLanguageTag("tr-TR"));
        try {
            assertThat(FILES.isInput("hash." + extension)).isTrue();
            assertThat(FILES.isInput("HASH." + extension.toUpperCase(Locale.ROOT))).isTrue();
        } finally {
            Locale.setDefault(previous);
        }
    }

    @Test
    void rejectsOtherNames() {
        for (String name :
                new String[] {"Makefile", "CMakeLists.txt", "hash", "hash.c.txt", "hash."}) {
            assertThat(FILES.isInput(name)).as(name).isFalse();
        }
    }

    @Test
    void recognizesCMakeAndMakeProjects(@TempDir Path root) throws IOException {
        // Every standard Makefile name marks a module. File names differ only in case, so
        // keep each directory's name independent of the marker on case-insensitive disks.
        String[] markers = {"CMakeLists.txt", "GNUmakefile", "makefile", "Makefile"};
        for (int i = 0; i < markers.length; i++) {
            Path module = Files.createDirectory(root.resolve("module" + i));
            assertThat(FILES.isModule(module)).as(markers[i]).isFalse();
            Files.createFile(module.resolve(markers[i]));
            assertThat(FILES.isModule(module)).as(markers[i]).isTrue();
        }

        // A directory with a marker's name is not a build file.
        Path directory = Files.createDirectories(root.resolve("dir/Makefile"));
        assertThat(FILES.isModule(directory.getParent())).isFalse();
    }
}
