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
import com.ibm.engine.language.EvidencePath;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.LibrarySelection;
import com.ibm.mapper.model.INode;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.pqca.errors.ClientDisconnected;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.sonar.api.batch.fs.InputFile;

/**
 * Validates and decodes the selected files, then runs one language's analyzer over them. The
 * protected members serve this library's language scanners; other subclasses are not supported and
 * may break between releases.
 */
public abstract class ScannerService implements IScannerService {
    protected static final Logger LOGGER = LoggerFactory.getLogger(ScannerService.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    // a custom build bundles only some of these
    private static final List<String> DETECTION_RULE_REGISTRIES =
            List.of(
                    "com.ibm.plugin.rules.detection.JavaDetectionRules",
                    "com.ibm.plugin.rules.detection.PythonDetectionRules",
                    "com.ibm.plugin.rules.detection.GoDetectionRules",
                    "com.ibm.plugin.rules.detection.CSharpDetectionRules",
                    "com.ibm.plugin.rules.detection.CxxDetectionRules");

    @Nullable protected final IProgressDispatcher progressDispatcher;
    @Nonnull protected final File projectDirectory;
    @Nonnull private final LanguageFiles languageFiles;
    @Nonnull private CBOMOutputFileFactory outputFactory;
    @Nonnull protected CBOMOutputFile cbomOutputFile;
    @Nonnull Set<Integer> findings;
    @Nonnull protected LibrarySelection librarySelection = LibrarySelection.ALL;
    private boolean collected;

    protected ScannerService(
            @Nullable IProgressDispatcher progressDispatcher,
            @Nonnull File projectDirectory,
            @Nonnull LanguageFiles languageFiles) {
        this.progressDispatcher = progressDispatcher;
        this.projectDirectory = projectDirectory.toPath().toAbsolutePath().normalize().toFile();
        this.languageFiles = languageFiles;
        this.findings = new HashSet<>();
        this.outputFactory = new CBOMOutputFileFactory(withProjectDirectory(CBOMOptions.DEFAULT));
        this.cbomOutputFile = outputFactory.createOutputFormat(List.of());
    }

    /**
     * Configures the CBOM returned by {@link #scan(List)}. By default it names the Sonar
     * Cryptography Plugin as its tool, reports the build phase and names no subject. Evidence stays
     * relative to this scanner's project directory, whichever the options name.
     *
     * @throws IllegalStateException if this scanner has collected findings already
     */
    public synchronized void setOptions(@Nonnull CBOMOptions options) {
        if (collected) {
            throw new IllegalStateException("Set the CBOM options before the first scan");
        }
        this.outputFactory = new CBOMOutputFileFactory(withProjectDirectory(options));
        this.cbomOutputFile = outputFactory.createOutputFormat(List.of());
    }

    @Nonnull
    private CBOMOptions withProjectDirectory(@Nonnull CBOMOptions options) {
        return options.toBuilder().projectDirectory(projectDirectory.toPath()).build();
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
    public ScanResultDTO scan(@Nonnull List<SourceModule> modules)
            throws IOException, ClientDisconnected {
        // Collect the findings in this scanner's CBOM, which holds those of its earlier scans too.
        final ScanResultDTO result = runScan(modules, this);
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
            @Nonnull List<SourceModule> modules, @Nonnull Consumer<List<INode>> collector)
            throws IOException, ClientDisconnected {
        Objects.requireNonNull(collector, "collector");
        return runScan(
                modules,
                nodes -> {
                    synchronized (this) {
                        collector.accept(nodes);
                        reportProgress(nodes);
                    }
                });
    }

    /** One module's decoded inputs, which exist only for the duration of one scan. */
    protected record ModuleInputs(
            @Nonnull String identifier, @Nonnull Path directory, @Nonnull List<InputFile> files) {
        public ModuleInputs {
            files = List.copyOf(files);
        }
    }

    /** A scan's decoded text inputs by module, and the archives selected across all modules. */
    protected record ScanInputs(@Nonnull List<ModuleInputs> modules, @Nonnull Set<File> archives) {
        public ScanInputs {
            modules = List.copyOf(modules);
            archives = Collections.unmodifiableSet(new LinkedHashSet<>(archives));
        }
    }

    /**
     * Passes an analyzer's findings to the scan's collector. Some analyzers catch exceptions from
     * their rules, so this keeps the collector's first failure for the scanner to rethrow.
     */
    protected static final class Findings implements Consumer<List<INode>> {
        @Nonnull private final Consumer<List<INode>> collector;
        @Nonnull private final AtomicReference<RuntimeException> failure = new AtomicReference<>();

        private Findings(@Nonnull Consumer<List<INode>> collector) {
            this.collector = collector;
        }

        @Override
        public void accept(@Nonnull List<INode> nodes) {
            if (failure.get() == null) {
                try {
                    collector.accept(nodes);
                } catch (RuntimeException e) {
                    failure.compareAndSet(null, e);
                }
            }
        }

        /** Analyzers check this before each module and stop once the collector has failed. */
        public boolean collectorFailed() {
            return failure.get() != null;
        }
    }

    @Nonnull
    private ScanResultDTO runScan(
            @Nonnull List<SourceModule> modules, @Nonnull Consumer<List<INode>> collector)
            throws IOException, ClientDisconnected {
        // Read the complete selection before any analyzer can publish a finding.
        ScanInputs inputs = prepare(modules);
        if (inputs.modules().isEmpty()) {
            long now = System.currentTimeMillis();
            return new ScanResultDTO(now, now, 0, 0, null);
        }

        // A failed collector comes first, since a later analyzer failure may follow from it.
        Findings findings = new Findings(collector);
        ScanResultDTO result;
        try {
            result = analyze(inputs, findings);
        } catch (ClientDisconnected | RuntimeException laterFailure) {
            RuntimeException failure = findings.failure.get();
            if (failure == null || failure == laterFailure) {
                throw laterFailure;
            }
            failure.addSuppressed(laterFailure);
            throw failure;
        } catch (Error error) {
            // Keep the collector's failure visible when the analyzer cannot continue at all.
            RuntimeException failure = findings.failure.get();
            if (failure != null) {
                error.addSuppressed(failure);
            }
            throw error;
        }

        // Surface the collector's failure only after the analyzer has cleaned up.
        RuntimeException failure = findings.failure.get();
        if (failure != null) {
            throw failure;
        }
        return result;
    }

    @Nonnull
    private ScanInputs prepare(@Nonnull List<SourceModule> modules) throws IOException {
        // Check duplicates across the whole scan and share the selected archives across modules.
        Path root = projectDirectory.toPath();
        Set<Path> directories = new HashSet<>();
        Set<Path> seen = new HashSet<>();
        Set<File> archives = new LinkedHashSet<>();
        List<ModuleInputs> projects = new ArrayList<>();

        // Preserve the supplied grouping and never infer modules from the files on disk.
        for (SourceModule module : modules) {
            Path directory = absolute(module.directory());
            if (!directory.startsWith(root)) {
                throw new IllegalArgumentException("Module outside checkout: " + directory);
            }
            if (!directories.add(directory)) {
                throw new IllegalArgumentException("Duplicate module: " + directory);
            }

            // Text files stay in their module. Archives belong to the scan's classpath.
            List<InputFile> inputs = new ArrayList<>();
            for (Path path : module.files()) {
                Path file = selectedFile(directory, path, seen);
                String name = file.getFileName().toString();
                if (languageFiles.isArchive(name)) {
                    archives.add(file.toFile());
                } else {
                    inputs.add(
                            InputFileFactory.create(
                                    projectDirectory,
                                    file.toFile(),
                                    languageFiles.languageKey(name)));
                }
            }
            if (!inputs.isEmpty()) {
                projects.add(
                        new ModuleInputs(root.relativize(directory).toString(), directory, inputs));
            }
        }
        return new ScanInputs(projects, archives);
    }

    @Nonnull
    private Path selectedFile(@Nonnull Path directory, @Nonnull Path path, @Nonnull Set<Path> seen)
            throws IOException {
        // Compare normalized path segments, including for files repeated in another module.
        Path file = absolute(path);
        if (!file.startsWith(directory) || file.equals(directory)) {
            throw new IllegalArgumentException("File outside module: " + file);
        }
        if (!seen.add(file)) {
            throw new IllegalArgumentException("Duplicate file: " + file);
        }

        // Reject unsupported names, and inputs that are no longer regular files after the walk.
        if (!languageFiles.accepts(file)) {
            throw new IllegalArgumentException("Unsupported file: " + file);
        }
        if (!Files.isRegularFile(file)) {
            throw new IOException("Expected a regular file: " + file);
        }
        return file;
    }

    @Nonnull
    private static Path absolute(@Nonnull Path path) {
        if (!path.isAbsolute()) {
            throw new IllegalArgumentException("Expected an absolute path: " + path);
        }
        return path.normalize();
    }

    /**
     * Runs the language's analyzer over the modules and passes the nodes of each finding to {@code
     * findings}. Implementations stop before the next module once {@link
     * Findings#collectorFailed()} is true.
     *
     * @return the scan's timing and source counts, without a CBOM
     */
    @Nonnull
    protected abstract ScanResultDTO analyze(@Nonnull ScanInputs inputs, @Nonnull Findings findings)
            throws ClientDisconnected;

    @Override
    public void accept(@Nonnull final List<INode> nodes) {
        synchronized (this) {
            // Collect findings for the CBOM regardless of progress reporting.
            this.collected = true;
            this.cbomOutputFile.add(nodes);
            reportProgress(nodes);
        }
    }

    private void reportProgress(@Nonnull final List<INode> nodes) {
        if (this.progressDispatcher == null) {
            return;
        }

        // Report each new occurrence once, with a path relative to the project.
        final CBOMOutputFile findingsAsCBOM = outputFactory.createOutputFormat(nodes);
        for (Component component : findingsAsCBOM.getBom().getComponents()) {
            Optional<Component> deduplicated = deduplicateFindings(component);
            if (deduplicated.isEmpty()) {
                continue;
            }
            Component finding = deduplicated.get();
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
        return Optional.of(this.cbomOutputFile.getBom());
    }

    /**
     * @deprecated Both scan methods already report project-relative locations. Callers supplying
     *     their own nodes can configure the project root on {@link CBOMOutputFileFactory}.
     */
    @Deprecated(since = "2.0.0")
    public static void sanitizeOccurrence(
            @Nonnull final File baseDirectory, @Nonnull Component component) {
        Evidence evidence = component.getEvidence();
        if (evidence == null || evidence.getOccurrences() == null) {
            return;
        }
        for (Occurrence occurrence : evidence.getOccurrences()) {
            String location = occurrence.getLocation();
            if (location != null) {
                occurrence.setLocation(EvidencePath.forLocation(location, baseDirectory.toPath()));
            }
        }
    }
}
