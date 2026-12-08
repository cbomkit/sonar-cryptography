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
package org.pqca.scanning;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.plugin.CSharpAggregator;
import java.io.File;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.ProjectModule;
import org.pqca.indexing.csharp.CSharpIndexService;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.pqca.scanning.csharp.CSharpScannerService;
import org.pqca.utils.AssertableCBOM;
import org.sonar.api.batch.fs.InputFile;

class CSharpScannerServiceTest {

    private static final String CSHARP_TEST_BASE_DIR = "src/test/files/csharp/dotnet";

    @Test
    void scansAesAndShaSources() throws ClientDisconnected {
        // Index the existing AES and SHA source fixtures.
        final File projectDirectory = new File(CSHARP_TEST_BASE_DIR);
        final CSharpIndexService cSharpIndexService = new CSharpIndexService(projectDirectory);
        final List<ProjectModule> cSharpModules = cSharpIndexService.index(null);
        assertThat(cSharpModules).hasSize(1);
        final ProjectModule projectModule = cSharpModules.getFirst();
        assertThat(projectModule.inputFileList()).hasSize(2);

        // Scan the two files as separate modules and record progress as each starts.
        final List<ProjectModule> modules =
                projectModule.inputFileList().stream()
                        .sorted(Comparator.comparing(InputFile::filename))
                        .map(file ->
                                new ProjectModule(
                                        file.filename(),
                                        projectModule.packagePath(),
                                        List.of(file)))
                        .toList();
        final List<ProgressMessage> progress = new ArrayList<>();
        final CSharpScannerService cSharpScannerService =
                new CSharpScannerService(progress::add, projectDirectory);
        ScanResultDTO scanResult = cSharpScannerService.scan(modules);

        // Check the scan counts and the source locations of both algorithms.
        assertThat(scanResult.numberOfScannedFiles()).isEqualTo(2);
        AssertableCBOM assertableCBOM = new AssertableCBOM(scanResult.cbom());

        assertThat(
                        assertableCBOM.hasDetectionWithNameAt(
                                "SHA-256", CSHARP_TEST_BASE_DIR + "/DotNetSHATestFile.cs", 4))
                .isTrue();
        assertThat(
                        assertableCBOM.hasDetectionWithNameAt(
                                "AES", CSHARP_TEST_BASE_DIR + "/DotNetAESTestFile.cs", 7))
                .isTrue();
        assertThat(CSharpAggregator.getDetectedNodes()).isEmpty();

        // The second module must emit its findings after its own progress label.
        final ProgressMessage shaLabel =
                new ProgressMessage(
                        ProgressMessageType.LABEL,
                        "Scanning C# project DotNetSHATestFile.cs (2/2)");
        assertThat(progress).contains(shaLabel);
        int shaStart = progress.indexOf(shaLabel);
        assertThat(progress.subList(0, shaStart))
                .noneMatch(message -> message.message().contains("DotNetSHATestFile.cs"));
        assertThat(progress.subList(shaStart + 1, progress.size()))
                .anyMatch(message ->
                        message.type() == ProgressMessageType.DETECTION
                                && message.message().contains("DotNetSHATestFile.cs"));
    }
}
