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
package org.pqca.scanning.csharp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.ibm.plugin.CSharpAggregator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.pqca.scanning.ScanResultDTO;
import org.pqca.scanning.SourceModule;
import org.pqca.utils.AssertableCBOM;

class CSharpScannerServiceTest {

    @Test
    void scansAesAndShaSources(@TempDir Path root) throws Exception {
        // Place each fixture in its own module so progress labels identify the source group.
        Path fixtures = Path.of("src/test/files/csharp/dotnet");
        Path first = Files.createDirectory(root.resolve("first"));
        Path second = Files.createDirectory(root.resolve("second"));
        Path aes =
                Files.copy(
                        fixtures.resolve("DotNetAESTestFile.cs"),
                        first.resolve("DotNetAESTestFile.cs"));
        Path sha =
                Files.copy(
                        fixtures.resolve("DotNetSHATestFile.cs"),
                        second.resolve("DotNetSHATestFile.cs"));

        // Scan the two files as separate modules and record progress as each starts.
        final List<SourceModule> modules =
                List.of(
                        new SourceModule(first, List.of(aes)),
                        new SourceModule(second, List.of(sha)));
        final List<ProgressMessage> progress = new ArrayList<>();
        final CSharpScannerService cSharpScannerService =
                new CSharpScannerService(progress::add, root.toFile());
        ScanResultDTO scanResult = cSharpScannerService.scan(modules);

        // Check the scan counts and the source locations of both algorithms.
        assertThat(scanResult.numberOfScannedFiles()).isEqualTo(2);
        AssertableCBOM assertableCBOM = new AssertableCBOM(scanResult.cbom());

        assertThat(
                        assertableCBOM.hasDetectionWithNameAt(
                                "SHA-256", "second/DotNetSHATestFile.cs", 4))
                .isTrue();
        assertThat(assertableCBOM.hasDetectionWithNameAt("AES", "first/DotNetAESTestFile.cs", 7))
                .isTrue();
        assertThat(CSharpAggregator.getDetectedNodes()).isEmpty();

        // The second module must emit its findings after its own progress label.
        final ProgressMessage shaLabel =
                new ProgressMessage(ProgressMessageType.LABEL, "Scanning C# project second (2/2)");
        assertThat(progress).contains(shaLabel);
        int shaStart = progress.indexOf(shaLabel);
        assertThat(progress.subList(0, shaStart))
                .noneMatch(message -> message.message().contains("DotNetSHATestFile.cs"));
        assertThat(progress.subList(shaStart + 1, progress.size()))
                .anyMatch(message ->
                        message.type() == ProgressMessageType.DETECTION
                                && message.message().contains("DotNetSHATestFile.cs"));
    }

    @Test
    void stopsAtTheNextModuleWhenTheCollectorFails(@TempDir Path root) throws Exception {
        // Two modules each contain a SHA-256 call. A failing collector stops after the first.
        Path fixture = Path.of("src/test/files/csharp/dotnet/DotNetSHATestFile.cs");
        List<SourceModule> modules = new ArrayList<>();
        for (String name : List.of("first", "second")) {
            Path directory = Files.createDirectory(root.resolve(name));
            Path source = Files.copy(fixture, directory.resolve("DotNetSHATestFile.cs"));
            modules.add(new SourceModule(directory, List.of(source)));
        }
        var failure = new IllegalStateException("collector closed");
        List<ProgressMessage> progress = new ArrayList<>();
        assertThatThrownBy(() ->
                        new CSharpScannerService(progress::add, root.toFile())
                                .scan(
                                        modules,
                                        nodes -> {
                                            throw failure;
                                        }))
                .isSameAs(failure);

        // The second module never starts, and the analyzer has released its state.
        assertThat(progress)
                .filteredOn(message -> message.type() == ProgressMessageType.LABEL)
                .extracting(ProgressMessage::message)
                .anyMatch(message -> message.contains("first"))
                .noneMatch(message -> message.contains("second"));
        assertThat(CSharpAggregator.getDetectedNodes()).isEmpty();
    }
}
