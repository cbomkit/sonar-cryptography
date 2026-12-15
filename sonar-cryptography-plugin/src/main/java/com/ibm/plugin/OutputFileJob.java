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
package com.ibm.plugin;

import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.io.File;
import java.nio.file.Path;
import java.util.List;
import javax.annotation.Nonnull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.sonar.api.batch.fs.FileSystem;
import org.sonar.api.batch.postjob.PostJob;
import org.sonar.api.batch.postjob.PostJobContext;
import org.sonar.api.batch.postjob.PostJobDescriptor;

public class OutputFileJob implements PostJob {
    private static final Logger LOGGER = LoggerFactory.getLogger(OutputFileJob.class);
    private final Path projectDirectory;
    private final List<LanguageRegistration> modules;

    public OutputFileJob(@Nonnull FileSystem fileSystem) {
        this(fileSystem, GeneratedLanguageModules.MODULES);
    }

    OutputFileJob(@Nonnull FileSystem fileSystem, @Nonnull List<LanguageRegistration> modules) {
        // Sonar loads post-jobs in the project container, above the individual module sensors.
        this.projectDirectory = fileSystem.baseDir().toPath();
        this.modules = List.copyOf(modules);
    }

    @Override
    public void describe(PostJobDescriptor postJobDescriptor) {
        postJobDescriptor.name("Output generation");
    }

    @Override
    public void execute(PostJobContext postJobContext) {
        // Resolve output settings for this analysis, with experimental behaviors disabled by
        // default.
        final String cbomFilename =
                postJobContext
                        .config()
                        .get(Constants.CBOM_OUTPUT_NAME)
                        .orElse(Constants.CBOM_OUTPUT_NAME_DEFAULT);
        final boolean behaviorsEnabled =
                postJobContext.config().getBoolean(Constants.BEHAVIORS_ENABLED).orElse(false);

        // Collect the scanners available for this analysis.
        var factory = new CBOMOutputFileFactory(behaviorsEnabled);
        ScannerManager scannerManager =
                new ScannerManager(
                        nodes -> {
                            var output = factory.createOutputFormat(nodes);
                            output.relativizeEvidence(projectDirectory);
                            return output;
                        },
                        LanguageRegistration.availableScanners(modules));

        // Write the CBOM and report the results of the analysis.
        if (scannerManager.hasResults()) {
            final File cbom = new File(cbomFilename + ".json");
            scannerManager.getOutputFile().saveTo(cbom);
            LOGGER.info("CBOM was successfully generated '{}'.", cbom.getAbsolutePath());
            scannerManager.getStatistics().print(LOGGER::info);
        } else {
            LOGGER.info("No cryptography assets were detected. CBOM will not be generated.");
        }

        // Report retained scan state before releasing it for the next analysis.
        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug(scannerManager.heapAttribution().format());
        }
        scannerManager.reset();
    }
}
