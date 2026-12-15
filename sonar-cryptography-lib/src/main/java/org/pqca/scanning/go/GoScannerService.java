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
package org.pqca.scanning.go;

import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.CryptoGoSensor;
import com.ibm.plugin.GoAggregator;
import com.ibm.plugin.GoScannerRuleDefinition;
import com.sonarsource.scanner.engine.sensor.test.fixtures.SensorContextTester;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.util.List;
import java.util.function.Consumer;
import org.apache.commons.io.FileUtils;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.ProjectModule;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.pqca.scanning.ScanResultDTO;
import org.pqca.scanning.ScannerService;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.api.rule.RuleKey;
import org.sonar.go.converter.GoConverter;
import org.sonar.go.converter.GoServerProcess;
import org.sonar.go.plugin.GoChecks;
import org.sonar.plugins.go.api.checks.GoCheck;

public final class GoScannerService extends ScannerService {
    private static final Object ANALYZER_LOCK = new Object();

    public GoScannerService(@Nonnull File projectDirectory) {
        this(null, projectDirectory);
    }

    public GoScannerService(
            @Nullable IProgressDispatcher progressDispatcher, @Nonnull File projectDirectory) {
        super(progressDispatcher, projectDirectory);
    }

    @Override
    @Nonnull
    protected ScanResultDTO analyze(
            @Nonnull List<ProjectModule> index, @Nonnull Consumer<List<INode>> findings)
            throws ClientDisconnected {
        // Reset the shared Go analysis state after every scan, including an interrupted scan.
        synchronized (ANALYZER_LOCK) {
            final Class<?> language = GoAggregator.getLanguageSupport().getClass();
            LibrarySelections.set(language, librarySelection);
            try {
                return scanProjects(index, findings);
            } finally {
                GoAggregator.reset();
                LibrarySelections.reset(language);
            }
        }
    }

    @Nonnull
    private ScanResultDTO scanProjects(List<ProjectModule> index, Consumer<List<INode>> findings)
            throws ClientDisconnected {
        // Count Go sources separately from module metadata and skip native startup for an empty
        // scan.
        long started = System.currentTimeMillis();
        List<InputFile> sources =
                index.stream()
                        .flatMap(module -> module.inputFileList().stream())
                        .filter(file ->
                                file.type() == InputFile.Type.MAIN && "go".equals(file.language()))
                        .toList();
        if (!sources.isEmpty()) {
            analyzeModules(index, findings);
        }

        // Return the scan timing and source counts.
        return new ScanResultDTO(
                started,
                System.currentTimeMillis(),
                sources.stream().mapToInt(InputFile::lines).sum(),
                sources.size(),
                null);
    }

    private void analyzeModules(List<ProjectModule> index, Consumer<List<INode>> findings)
            throws ClientDisconnected {
        // Reuse the Go sensor's package analysis with just the inventory check.
        GoChecks checks =
                new InventoryChecks(
                        new GoDetectionCollectionRule(findings, projectDirectory.toPath()));

        // Share one native process across the modules in this scan.
        File workDirectory;
        try {
            workDirectory = Files.createTempDirectory("sonar-cryptography-go-").toFile();
        } catch (IOException failure) {
            throw new UncheckedIOException(
                    "Could not create the Go scanner working directory", failure);
        }

        try (var process = new GoServerProcess(workDirectory)) {
            process.start();
            for (int i = 0; i < index.size(); i++) {
                ProjectModule module = index.get(i);
                reportProgress(module, i + 1, index.size());

                var context = SensorContextTester.create(module.packagePath());
                module.inputFileList().forEach(context.fileSystem()::add);
                var converter = new GoConverter(workDirectory, process);
                converter.setModuleBaseDir(module.packagePath().toAbsolutePath().toString());
                CryptoGoSensor.execute(context, converter, checks);
            }
        } finally {
            // Remove the extracted converter and its temporary files after the process closes.
            try {
                FileUtils.deleteDirectory(workDirectory);
            } catch (IOException failure) {
                LOGGER.warn(
                        "Could not remove Go scanner working directory {}", workDirectory, failure);
            }
        }
    }

    private void reportProgress(ProjectModule module, int number, int total)
            throws ClientDisconnected {
        String message =
                "Scanning Go project " + module.identifier() + " (" + number + "/" + total + ")";
        LOGGER.info(message);
        if (progressDispatcher != null) {
            progressDispatcher.send(new ProgressMessage(ProgressMessageType.LABEL, message));
        }
    }

    private static final class InventoryChecks extends GoChecks {
        private static final RuleKey INVENTORY =
                RuleKey.of(GoScannerRuleDefinition.REPOSITORY_KEY, "Inventory");
        private final List<GoCheck> checks;

        private InventoryChecks(GoCheck check) {
            super(null);
            this.checks = List.of(check);
        }

        @Override
        public List<GoCheck> all() {
            return checks;
        }

        @Override
        public RuleKey ruleKey(GoCheck check) {
            return INVENTORY;
        }
    }
}
