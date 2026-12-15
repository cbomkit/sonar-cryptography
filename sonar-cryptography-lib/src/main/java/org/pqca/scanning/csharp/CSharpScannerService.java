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
package org.pqca.scanning.csharp;

import com.ibm.engine.language.csharp.CSharpCheck;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.CSharpAggregator;
import com.ibm.plugin.CryptoCSharpSensor;
import com.sonarsource.scanner.engine.sensor.test.fixtures.SensorContextTester;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.util.Collection;
import java.util.List;
import java.util.function.Consumer;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.ProjectModule;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.pqca.scanning.ScanResultDTO;
import org.pqca.scanning.ScannerService;
import org.sonar.api.batch.fs.InputFile;

public final class CSharpScannerService extends ScannerService {

    private static final Object ANALYZER_LOCK = new Object();

    public CSharpScannerService(@Nonnull File projectDirectory) {
        this(null, projectDirectory);
    }

    public CSharpScannerService(
            @Nullable IProgressDispatcher progressDispatcher, @Nonnull File projectDirectory) {
        super(progressDispatcher, projectDirectory);
    }

    @Override
    protected @Nonnull ScanResultDTO analyze(
            @Nonnull List<ProjectModule> index, @Nonnull Consumer<List<INode>> findings)
            throws ClientDisconnected {
        // The language module shares its analyzer state across scanner instances.
        synchronized (ANALYZER_LOCK) {
            final Class<?> language = CSharpAggregator.getLanguageSupport().getClass();
            LibrarySelections.set(language, librarySelection);
            try {
                return scanProjects(index, findings);
            } finally {
                CSharpAggregator.reset();
                LibrarySelections.reset(language);
            }
        }
    }

    @Nonnull
    private ScanResultDTO scanProjects(
            @Nonnull List<ProjectModule> index, @Nonnull Consumer<List<INode>> findings)
            throws ClientDisconnected {
        LOGGER.info("Start scanning {} C# projects", index.size());

        // Set up the check and track the indexed files and lines.
        long scanTimeStart = System.currentTimeMillis();
        int counter = 1;
        int numberOfScannedLines = 0;
        int numberOfScannedFiles = 0;

        CSharpCheck visitor = new CSharpDetectionCollectionRule(findings);
        Collection<CSharpCheck> checks = List.of(visitor);

        // Give each module its own context so its files are scanned once.
        for (ProjectModule project : index) {
            numberOfScannedFiles += project.inputFileList().size();
            numberOfScannedLines +=
                    project.inputFileList().stream().mapToInt(InputFile::lines).sum();

            final String projectStr =
                    project.identifier() + " (" + counter + "/" + index.size() + ")";
            if (this.progressDispatcher != null) {
                this.progressDispatcher.send(
                        new ProgressMessage(
                                ProgressMessageType.LABEL, "Scanning C# project " + projectStr));
            }
            LOGGER.info("Scanning C# project {}", projectStr);

            final SensorContextTester sensorContext = SensorContextTester.create(projectDirectory);
            project.inputFileList().forEach(sensorContext.fileSystem()::add);
            CryptoCSharpSensor.execute(sensorContext, checks, projectDirectory.toPath());

            counter += 1;
        }
        LOGGER.info("Scanned {} C# projects", index.size());

        // Return the scan timing and source counts.
        return new ScanResultDTO(
                scanTimeStart,
                System.currentTimeMillis(),
                numberOfScannedLines,
                numberOfScannedFiles,
                null);
    }
}
