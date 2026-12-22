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
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.errors.ClientDisconnected;
import org.pqca.progress.ProgressMessage;
import org.pqca.scanning.SourceModule;

class JavaIndexServiceTest {
    @Test
    void testExclusion(@TempDir Path root) throws ClientDisconnected, IOException {
        // Keep generated sources in the Maven build directory out of this fixture.
        Files.createFile(
                Files.createDirectories(root.resolve("src/main/java")).resolve("App.java"));
        final JavaIndexService javaIndexService = new JavaIndexService(root.toFile());
        javaIndexService.setExcludePatterns(List.of("src/.*"));
        assertThat(javaIndexService.index(null)).isEmpty();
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
        final List<SourceModule> projectModules = javaIndexService.index(null);

        // Verify that each source belongs to its own Maven module.
        assertThat(javaIndexService.getMainBuildType()).contains(JavaBuildType.MAVEN);
        assertThat(projectModules)
                .extracting(SourceModule::directory)
                .containsExactlyInAnyOrder(
                        projectRoot.resolve(services), projectRoot.resolve(crypto));
        assertThat(projectModules)
                .allSatisfy(module ->
                        assertThat(module.files())
                                .containsExactly(module.directory().resolve("src/Source.java")));
    }

    @Test
    void indexesLooseFilesWhetherTheyPrecedeOrFollowAModule(@TempDir Path root)
            throws IOException, ClientDisconnected {
        Path app = Files.createDirectory(root.resolve("app"));
        Files.createFile(app.resolve("pom.xml"));
        Files.createFile(Files.createDirectory(app.resolve("src")).resolve("Hash.java"));
        Path rootFile = Files.createFile(root.resolve("Root.java"));
        Path tools = Files.createDirectory(root.resolve("tools"));
        Path otherTools = Files.createDirectory(root.resolve("zz-tools"));
        Files.createFile(tools.resolve("Tool.java"));
        Files.createFile(otherTools.resolve("Tool.java"));
        Files.createFile(tools.resolve("ToolTest.java"));

        assertAll(
                () -> assertMixedCheckout(root, tools, otherTools, app, rootFile),
                () -> assertMixedCheckout(root, rootFile, app, otherTools, tools));
    }

    private static void assertMixedCheckout(Path root, Path... entries) throws ClientDisconnected {
        // File.listFiles() does not guarantee creation order.
        File checkout =
                new File(root.toString()) {
                    @Override
                    public File[] listFiles() {
                        return Arrays.stream(entries).map(Path::toFile).toArray(File[]::new);
                    }
                };
        JavaIndexService indexer = new JavaIndexService(checkout);
        List<SourceModule> modules = indexer.index(null);

        assertThat(indexer.getMainBuildType()).contains(JavaBuildType.MAVEN);
        assertThat(modules)
                .extracting(SourceModule::directory)
                .containsExactly(root.resolve("app"), root);
        assertThat(modules.getFirst().files()).containsExactly(root.resolve("app/src/Hash.java"));
        assertThat(modules.getLast().files())
                .containsExactly(
                        root.resolve("Root.java"),
                        root.resolve("tools/Tool.java"),
                        root.resolve("zz-tools/Tool.java"));
    }

    @Test
    void keepsFilesWithTheSameNameInSeparateModules() throws ClientDisconnected {
        // Both modules of the checkout contain src/Hash.java.
        Path root = Path.of("src/test/files/checkout").toAbsolutePath();
        assertThat(new JavaIndexService(root.toFile()).index(null))
                .flatExtracting(SourceModule::files)
                .containsExactlyInAnyOrder(
                        root.resolve("first/src/Hash.java"), root.resolve("second/src/Hash.java"));
    }

    @Test
    void skipsUnreadableFilesAndNamesTheLanguageInProgress(@TempDir Path root)
            throws IOException, ClientDisconnected {
        // A permission change would not stop the owner from reading on every platform.
        Path readable = Files.createFile(root.resolve("Readable.java"));
        Path unreadable = Files.createFile(root.resolve("Unreadable.java"));
        assumeTrue(unreadable.toFile().setReadable(false) && !Files.isReadable(unreadable));
        try {
            List<ProgressMessage> progress = new ArrayList<>();
            List<SourceModule> modules =
                    new JavaIndexService(progress::add, root.toFile()).index(null);

            // The scan that follows the walk would otherwise fail on the unreadable file.
            assertThat(modules)
                    .singleElement()
                    .extracting(SourceModule::files)
                    .isEqualTo(List.of(readable));
            assertThat(progress)
                    .extracting(ProgressMessage::message)
                    .contains("Found project module '' [1 .java files]");
        } finally {
            unreadable.toFile().setReadable(true);
        }
    }

    @Test
    void plain() throws ClientDisconnected {
        final JavaIndexService javaIndexService =
                new JavaIndexService(new File("src/test/files/java/plain"));
        assertThat(javaIndexService.index(null))
                .singleElement()
                .satisfies(module -> assertThat(module.files()).hasSize(1));
    }

    @Test
    void nested() throws ClientDisconnected {
        final JavaIndexService javaIndexService =
                new JavaIndexService(new File("src/test/files/java/nested"));
        final List<SourceModule> projectModules = javaIndexService.index(null);
        assertThat(projectModules).hasSize(2);
        assertThat(projectModules.getFirst().files())
                .extracting(Path::getFileName)
                .containsExactly(Path.of("JavaCryptoInModule.java"));
        assertThat(projectModules.getLast().files())
                .extracting(Path::getFileName)
                .containsExactly(Path.of("JavaCrypto.java"));
    }
}
