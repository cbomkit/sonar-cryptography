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

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import com.github.packageurl.PackageURLBuilder;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.io.File;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.Version;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.sonar.api.CoreProperties;
import org.sonar.api.batch.fs.FileSystem;
import org.sonar.api.batch.postjob.PostJob;
import org.sonar.api.batch.postjob.PostJobContext;
import org.sonar.api.batch.postjob.PostJobDescriptor;
import org.sonar.api.config.Configuration;
import org.sonar.api.utils.MessageException;

public class OutputFileJob implements PostJob {
    private static final Logger LOGGER = LoggerFactory.getLogger(OutputFileJob.class);

    // What SonarQube reports as the version of a project that sets none.
    private static final String VERSION_NOT_PROVIDED = "not provided";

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
        final List<ScannerRegistration> scanners = LanguageRegistration.availableScanners(modules);
        final ScannerManager scannerManager;
        try {
            final CBOMOptions options =
                    CBOMOptions.builder()
                            .projectDirectory(projectDirectory)
                            .specVersion(specVersion(postJobContext.config()))
                            .subject(subject(postJobContext.config()))
                            .behaviorsEnabled(behaviorsEnabled)
                            .build();
            scannerManager = new ScannerManager(new CBOMOutputFileFactory(options), scanners);
        } catch (MessageException e) {
            // Fail the analysis without leaving its findings to the next one.
            scanners.forEach(scanner -> scanner.clearScanState().run());
            throw e;
        }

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

    @Nonnull
    private static Version specVersion(@Nonnull Configuration config) {
        final String value = config.get(Constants.CBOM_SPEC_VERSION).orElse("").strip();
        if (value.isEmpty()) {
            return CBOMOptions.DEFAULT.specVersion();
        }
        return CBOMOptions.supportedVersion(value)
                .orElseThrow(() ->
                        MessageException.of(
                                "Invalid value for %s: %s. Expected one of %s."
                                        .formatted(
                                                Constants.CBOM_SPEC_VERSION,
                                                value,
                                                CBOMOptions.SUPPORTED_VERSIONS.stream()
                                                        .map(Version::getVersionString)
                                                        .collect(Collectors.joining(", ")))));
    }

    /**
     * The software the CBOM describes: the package URL {@value Constants#CBOM_PURL} sets, otherwise
     * the project key and version as a generic package URL, or {@code null} without a project key.
     */
    @Nullable static PackageURL subject(@Nonnull Configuration config) {
        final String purl = config.get(Constants.CBOM_PURL).orElse(null);
        if (purl != null && !purl.isBlank()) {
            try {
                return new PackageURL(purl.strip());
            } catch (MalformedPackageURLException e) {
                throw MessageException.of(
                        "Invalid value for " + Constants.CBOM_PURL + ": " + e.getMessage());
            }
        }
        final String key = config.get(CoreProperties.PROJECT_KEY_PROPERTY).orElse(null);
        if (key == null || key.isBlank()) {
            return null;
        }
        final String version =
                config.get(CoreProperties.PROJECT_VERSION_PROPERTY)
                        .filter(value -> !value.isBlank() && !VERSION_NOT_PROVIDED.equals(value))
                        .orElse(null);
        try {
            return PackageURLBuilder.aPackageURL()
                    .withType(PackageURL.StandardTypes.GENERIC)
                    .withName(key)
                    .withVersion(version)
                    .build();
        } catch (MalformedPackageURLException e) {
            // A generic package URL encodes any name and version, so this does not happen.
            throw new IllegalStateException(e);
        }
    }
}
