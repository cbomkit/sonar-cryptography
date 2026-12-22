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
package org.pqca.scanning.python;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PythonFilesTest {
    private static final PythonFiles FILES = new PythonFiles();

    @Test
    void acceptsOnlyPythonSources() {
        assertThat(FILES.isInput("keys.py")).isTrue();
        assertThat(FILES.isInput("test_keys.py")).isTrue();
        for (String name : new String[] {"keys.pyi", "keys.pyc", "KEYS.PY", "setup.cfg"}) {
            assertThat(FILES.isInput(name)).as(name).isFalse();
        }
    }

    @Test
    void recognizesEachProjectFile(@TempDir Path root) throws IOException {
        for (String marker : new String[] {"pyproject.toml", "setup.cfg", "setup.py"}) {
            Path module = Files.createDirectory(root.resolve("m-" + marker));
            assertThat(FILES.isModule(module)).as(marker).isFalse();
            Files.createFile(module.resolve(marker));
            assertThat(FILES.isModule(module)).as(marker).isTrue();
        }
        Path requirements = Files.createDirectory(root.resolve("requirements"));
        Files.createFile(requirements.resolve("requirements.txt"));
        assertThat(FILES.isModule(requirements)).isFalse();
    }
}
