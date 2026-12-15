/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2025 PQCA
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
package org.pqca.indexing.python;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.ProjectModule;
import org.sonar.api.batch.fs.InputFile;

class PythonIndexServiceTest {
    @Test
    void indexesAllLooseSourcesWhenExclusionsAreDisabled(@TempDir Path root)
            throws IOException, ClientDisconnected {
        Path tests = Files.createDirectories(root.resolve("src/test"));
        Files.createFile(tests.resolve("example.py"));
        Files.createFile(Files.createDirectory(tests.resolve("tools")).resolve("helper.py"));
        PythonIndexService indexer = new PythonIndexService(root.toFile());
        assertThat(indexer.index(null)).isEmpty();

        indexer.setExcludePatterns(List.of());
        List<ProjectModule> modules = indexer.index(null);
        assertThat(indexer.getMainBuildType()).isEmpty();
        assertThat(modules).extracting(ProjectModule::identifier).containsExactly("");
        assertThat(modules.getFirst().inputFileList())
                .extracting(InputFile::toString)
                .containsExactlyInAnyOrder("src/test/example.py", "src/test/tools/helper.py");
    }
}
