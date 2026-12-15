/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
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

import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.PythonAggregator;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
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
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.tree.FileInput;

public final class PythonScannerService extends ScannerService {

    private static final Object ANALYZER_LOCK = new Object();

    public PythonScannerService(@Nonnull File projectDirectory) {
        this(null, projectDirectory);
    }

    public PythonScannerService(
            @Nullable IProgressDispatcher progressDispatcher, @Nonnull File projectDirectory) {
        super(progressDispatcher, projectDirectory);
    }

    @Override
    protected @Nonnull ScanResultDTO analyze(
            @Nonnull List<ProjectModule> index, @Nonnull Consumer<List<INode>> findings)
            throws ClientDisconnected {
        // The language module shares its analyzer state across scanner instances.
        synchronized (ANALYZER_LOCK) {
            final Class<?> language = PythonAggregator.getLanguageSupport().getClass();
            LibrarySelections.set(language, librarySelection);
            try {
                return scanProjects(index, findings);
            } finally {
                PythonAggregator.reset();
                LibrarySelections.reset(language);
            }
        }
    }

    @Nonnull
    private ScanResultDTO scanProjects(
            @Nonnull List<ProjectModule> index, @Nonnull Consumer<List<INode>> findings)
            throws ClientDisconnected {
        final PythonCheck visitor =
                new PythonDetectionCollectionRule(findings, projectDirectory.toPath());
        LOGGER.info("Start scanning {} python projects", index.size());

        // Scan each module and report progress as its files are parsed.
        long scanTimeStart = System.currentTimeMillis();
        int counter = 1;
        int numberOfScannedLines = 0;
        int numberOfScannedFiles = 0;
        for (ProjectModule project : index) {
            numberOfScannedFiles += project.inputFileList().size();
            numberOfScannedLines +=
                    project.inputFileList().stream().mapToInt(InputFile::lines).sum();

            final String projectStr =
                    project.identifier() + " (" + counter + "/" + index.size() + ")";
            if (this.progressDispatcher != null) {
                this.progressDispatcher.send(
                        new ProgressMessage(
                                ProgressMessageType.LABEL,
                                "Scanning python project " + projectStr));
            }
            LOGGER.info("Scanning python project {}", projectStr);
            for (InputFile inputFile : project.inputFileList()) {
                final PythonScannableFile pythonScannableFile = new PythonScannableFile(inputFile);
                final FileInput parsedFile = pythonScannableFile.parse();
                final PythonVisitorContext context =
                        new PythonVisitorContext(
                                parsedFile,
                                pythonScannableFile,
                                projectDirectory,
                                project.identifier());
                visitor.scanFile(context);
            }
            counter++;
        }
        LOGGER.info("Scanned {} python projects", index.size());

        // Return the scan timing and source counts.
        return new ScanResultDTO(
                scanTimeStart,
                System.currentTimeMillis(),
                numberOfScannedLines,
                numberOfScannedFiles,
                null);
    }
}
