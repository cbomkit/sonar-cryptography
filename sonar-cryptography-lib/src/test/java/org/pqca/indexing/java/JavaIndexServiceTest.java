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
package org.pqca.indexing.java;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.ProjectModule;
import org.sonar.api.batch.fs.InputFile;

class JavaIndexServiceTest {
    @Test
    void testExclusion() throws ClientDisconnected {
        final JavaIndexService javaIndexService = new JavaIndexService(new File("."));
        javaIndexService.setExcludePatterns(List.of("src/.*"));
        final List<ProjectModule> projectModules = javaIndexService.index(null);
        assertThat(projectModules).hasSize(0);
    }

    @Test
    void indexesMavenModulesBelowAnUnmarkedRoot(@TempDir Path projectRoot)
            throws ClientDisconnected, IOException {
        // Create Maven modules at different depths below a directory with no build marker.
        Path services = Path.of("services");
        Path crypto = Path.of("crypto", "default");
        for (Path modulePath : List.of(services, crypto)) {
            Path module = projectRoot.resolve(modulePath);
            Path sources = Files.createDirectories(module.resolve("src"));
            Files.createFile(module.resolve("pom.xml"));
            Files.writeString(sources.resolve("Source.java"), "class Source {}");
        }

        // Index both modules from the project root.
        final JavaIndexService javaIndexService = new JavaIndexService(projectRoot.toFile());
        final List<ProjectModule> projectModules = javaIndexService.index(null);

        // Verify that each source belongs to its own Maven module.
        assertThat(javaIndexService.getMainBuildType()).contains(JavaBuildType.MAVEN);
        assertThat(projectModules)
                .extracting(ProjectModule::identifier)
                .containsExactlyInAnyOrder(services.toString(), crypto.toString());
        assertThat(projectModules)
                .allSatisfy(module ->
                        assertThat(module.inputFileList())
                                .extracting(InputFile::filename)
                                .containsExactly("Source.java"));
    }

    @Test
    void keysFilesBelowTheScanRootSoModulesWithTheSamePathStayApart() throws ClientDisconnected {
        // Both modules of the checkout contain src/Hash.java.
        final List<ProjectModule> projectModules =
                new JavaIndexService(new File("src/test/files/checkout")).index(null);
        assertThat(projectModules)
                .flatExtracting(ProjectModule::inputFileList)
                .extracting(InputFile::toString)
                .containsExactlyInAnyOrder("first/src/Hash.java", "second/src/Hash.java");
    }

    @Test
    void plain() throws ClientDisconnected {
        final JavaIndexService javaIndexService =
                new JavaIndexService(new File("src/test/files/java/plain"));
        final List<ProjectModule> projectModules = javaIndexService.index(null);
        assertThat(projectModules).hasSize(1);
        final ProjectModule projectModule = projectModules.getFirst();
        assertThat(projectModule.inputFileList()).hasSize(1);
    }

    @Test
    void nested() throws ClientDisconnected {
        final JavaIndexService javaIndexService =
                new JavaIndexService(new File("src/test/files/java/nested"));
        final List<ProjectModule> projectModules = javaIndexService.index(null);
        assertThat(projectModules).hasSize(2);
        final ProjectModule projectModule1 = projectModules.getFirst();
        List<InputFile> inputFiles1 = projectModule1.inputFileList();
        assertThat(inputFiles1).hasSize(1);
        assertThat(inputFiles1.getFirst().filename()).isEqualTo("JavaCryptoInModule.java");

        final ProjectModule projectModule2 = projectModules.getLast();
        List<InputFile> inputFiles2 = projectModule2.inputFileList();
        assertThat(inputFiles2).hasSize(1);
        assertThat(inputFiles2.getFirst().filename()).isEqualTo("JavaCrypto.java");
    }
}
