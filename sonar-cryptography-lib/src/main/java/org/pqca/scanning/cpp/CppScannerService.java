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

import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.plugin.CxxAggregator;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.util.List;
import org.pqca.errors.ClientDisconnected;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.pqca.scanning.ScanResultDTO;
import org.pqca.scanning.ScannerService;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.cxx.CxxAstScanner;
import org.sonar.cxx.config.CxxSquidConfiguration;

public final class CppScannerService extends ScannerService {
    private static final Object ANALYZER_LOCK = new Object();

    public CppScannerService(@Nonnull File projectDirectory) {
        this(null, projectDirectory);
    }

    public CppScannerService(
            @Nullable IProgressDispatcher progressDispatcher, @Nonnull File projectDirectory) {
        super(progressDispatcher, projectDirectory, new CppFiles());
    }

    @Override
    @Nonnull
    protected ScanResultDTO analyze(@Nonnull ScanInputs inputs, @Nonnull Findings findings)
            throws ClientDisconnected {
        // Both the sonar-cxx preprocessor and the detection engine share state between scans.
        synchronized (ANALYZER_LOCK) {
            Class<?> language = CxxAggregator.getLanguageSupport().getClass();
            LibrarySelections.set(language, librarySelection);
            try {
                return scanProjects(inputs.modules(), findings);
            } finally {
                CxxAggregator.reset();
                LibrarySelections.reset(language);
            }
        }
    }

    @Nonnull
    private ScanResultDTO scanProjects(
            @Nonnull List<ModuleInputs> index, @Nonnull Findings findings)
            throws ClientDisconnected {
        long started = System.currentTimeMillis();
        int lines = 0;
        int files = 0;
        for (int i = 0; i < index.size() && !findings.collectorFailed(); i++) {
            // Report the module before its first finding.
            ModuleInputs module = index.get(i);
            List<InputFile> sources = module.files();
            String name = module.identifier().isEmpty() ? "." : module.identifier();
            String message =
                    "Scanning C/C++ project %s (%d/%d)".formatted(name, i + 1, index.size());
            LOGGER.info(message);
            if (progressDispatcher != null) {
                progressDispatcher.send(new ProgressMessage(ProgressMessageType.LABEL, message));
            }

            // Resolve includes relative to the module and report evidence relative to the root.
            var config = new CxxSquidConfiguration(module.directory().toString());
            var check = new CppDetectionCollectionRule(findings, projectDirectory.toPath());
            CxxAstScanner.create(config, check).scanInputFiles(sources);
            lines += sources.stream().mapToInt(InputFile::lines).sum();
            files += sources.size();
        }
        return new ScanResultDTO(started, System.currentTimeMillis(), lines, files, null);
    }
}
