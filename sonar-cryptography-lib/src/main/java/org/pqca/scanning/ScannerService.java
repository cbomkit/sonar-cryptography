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
package org.pqca.scanning;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.LibrarySelection;
import com.ibm.mapper.model.INode;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.ProjectModule;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public abstract class ScannerService implements IScannerService {
    protected static final Logger LOGGER = LoggerFactory.getLogger(ScannerService.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    // a custom build bundles only some of these
    private static final List<String> DETECTION_RULE_REGISTRIES =
            List.of(
                    "com.ibm.plugin.rules.detection.JavaDetectionRules",
                    "com.ibm.plugin.rules.detection.PythonDetectionRules",
                    "com.ibm.plugin.rules.detection.GoDetectionRules",
                    "com.ibm.plugin.rules.detection.CSharpDetectionRules");

    @Nullable protected final IProgressDispatcher progressDispatcher;
    @Nonnull protected final File projectDirectory;
    @Nonnull protected final CBOMOutputFile cbomOutputFile;
    @Nonnull Set<Integer> findings;
    @Nonnull protected LibrarySelection librarySelection = LibrarySelection.ALL;

    protected ScannerService(
            @Nullable IProgressDispatcher progressDispatcher, @Nonnull File projectDirectory) {
        this.progressDispatcher = progressDispatcher;
        this.projectDirectory = projectDirectory;
        this.findings = new HashSet<>();
        this.cbomOutputFile = new CBOMOutputFile();
    }

    /**
     * The library releases the project uses, e.g. {@code bcprov@1.81}, for any of its languages.
     * Only rules for these releases run, besides the platform rules (e.g. JCA). {@code null}, the
     * default, runs every rule.
     */
    public void setLibraries(@Nullable String libraries) {
        if (libraries != null && !libraries.isBlank()) {
            buildBundledDetectionRules();
        }
        this.librarySelection = LibrarySelection.parse(libraries);
    }

    // the selectable libraries are those the rule sets of any bundled language declare
    @SuppressWarnings("unchecked")
    private static void buildBundledDetectionRules() {
        for (String registry : DETECTION_RULE_REGISTRIES) {
            try {
                RuleSets.rulesOf(
                        (Class<? extends DetectionRuleSet<Object>>)
                                Class.forName(registry, true, ScannerService.class.getClassLoader())
                                        .asSubclass(DetectionRuleSet.class));
            } catch (ClassNotFoundException | LinkageError notBundled) {
                LOGGER.debug("{} is not bundled", registry);
            }
        }
    }

    @Nonnull
    @Override
    public ScanResultDTO scan(@Nonnull List<ProjectModule> index) throws ClientDisconnected {
        // Collect the findings in this scanner's CBOM, which holds those of its earlier scans too.
        final ScanResultDTO result = analyze(index, this);
        return new ScanResultDTO(
                result.startTime(),
                result.endTime(),
                result.numberOfScannedLines(),
                result.numberOfScannedFiles(),
                getBOM().map(CBOM::new).orElse(null));
    }

    @Nonnull
    @Override
    public ScanResultDTO scan(
            @Nonnull List<ProjectModule> index, @Nonnull Consumer<List<INode>> collector)
            throws ClientDisconnected {
        Objects.requireNonNull(collector, "collector");
        return analyze(
                index,
                nodes -> {
                    synchronized (this) {
                        collector.accept(nodes);
                        reportProgress(nodes);
                    }
                });
    }

    /**
     * Runs the language's analyzer over the modules and passes the nodes of each finding to {@code
     * findings}.
     *
     * @return the scan's timing and source counts, without a CBOM
     */
    @Nonnull
    protected abstract ScanResultDTO analyze(
            @Nonnull List<ProjectModule> index, @Nonnull Consumer<List<INode>> findings)
            throws ClientDisconnected;

    @Override
    public void accept(@Nonnull final List<INode> nodes) {
        synchronized (this) {
            // Collect findings for the CBOM regardless of progress reporting.
            this.cbomOutputFile.add(nodes);
            reportProgress(nodes);
        }
    }

    private void reportProgress(@Nonnull final List<INode> nodes) {
        if (this.progressDispatcher == null) {
            return;
        }

        // Report each new occurrence once, with a path relative to the project.
        final CBOMOutputFileFactory fileFactory = new CBOMOutputFileFactory();
        final CBOMOutputFile findingsAsCBOM = fileFactory.createOutputFormat(nodes);
        for (Component component : findingsAsCBOM.getBom().getComponents()) {
            Optional<Component> deduplicated = deduplicateFindings(component);
            if (deduplicated.isEmpty()) {
                continue;
            }
            Component finding = deduplicated.get();
            sanitizeOccurrence(projectDirectory, finding);
            try {
                this.progressDispatcher.send(
                        new ProgressMessage(
                                ProgressMessageType.DETECTION, MAPPER.writeValueAsString(finding)));
            } catch (JsonProcessingException | ClientDisconnected e) {
                LOGGER.error(e.getMessage());
            }
        }
    }

    @Nonnull
    public Optional<Component> deduplicateFindings(@Nonnull Component component) {
        // Components without source evidence have no occurrences to report.
        final Evidence evidence = component.getEvidence();
        if (evidence == null || evidence.getOccurrences() == null) {
            return Optional.empty();
        }

        // Keep each location at which an asset was found.
        List<Occurrence> deduplicated = new ArrayList<>();
        for (Occurrence occurrence : evidence.getOccurrences()) {
            int findingId =
                    Objects.hash(
                            component.getName(),
                            occurrence.getLocation(),
                            occurrence.getLine(),
                            occurrence.getOffset());
            if (this.findings.add(findingId)) {
                deduplicated.add(occurrence);
            }
        }
        if (deduplicated.isEmpty()) {
            return Optional.empty();
        }

        // Publish only the occurrences added by this finding.
        evidence.setOccurrences(deduplicated);
        return Optional.of(component);
    }

    @Nonnull
    protected synchronized Optional<Bom> getBOM() {
        // Store source locations relative to the scanned directory.
        final Bom bom = this.cbomOutputFile.getBom();
        bom.getComponents().forEach(component -> sanitizeOccurrence(projectDirectory, component));
        return Optional.of(bom);
    }

    public static void sanitizeOccurrence(
            @Nonnull final File baseDirectory, @Nonnull Component component) {
        // A component may have no source locations to make relative.
        List<Occurrence> occurrenceList =
                Optional.ofNullable(component.getEvidence())
                        .map(Evidence::getOccurrences)
                        .orElseGet(List::of);
        if (occurrenceList.isEmpty()) {
            return;
        }

        // Strip the base path from occurrences inside the scanned directory.
        try {
            final String baseDirPath = baseDirectory.getCanonicalPath();
            final String prefix =
                    baseDirPath.endsWith(File.separator)
                            ? baseDirPath
                            : baseDirPath + File.separator;
            for (Occurrence occurrence : occurrenceList) {
                String location = occurrence.getLocation();
                if (location != null && location.startsWith(prefix)) {
                    occurrence.setLocation(location.substring(prefix.length()));
                }
            }
        } catch (IOException ioe) {
            LOGGER.debug("Could not resolve scan directory {}", baseDirectory, ioe);
        }
    }
}
