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

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import javax.annotation.Nonnull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.api.batch.rule.CheckFactory;
import org.sonar.api.batch.sensor.Sensor;
import org.sonar.api.batch.sensor.SensorContext;
import org.sonar.api.batch.sensor.SensorDescriptor;
import org.sonar.api.utils.TempFolder;
import org.sonar.go.converter.GoConverter;
import org.sonar.go.converter.GoServerProcess;
import org.sonar.go.plugin.ChecksVisitor;
import org.sonar.go.plugin.DurationStatistics;
import org.sonar.go.plugin.GoChecks;
import org.sonar.go.plugin.GoFolder;
import org.sonar.go.plugin.GoModFileAnalyzer;
import org.sonar.go.plugin.GoModFileDataStore;
import org.sonar.go.plugin.GoSensor;
import org.sonar.go.plugin.InputFileContext;
import org.sonar.go.plugin.MemoryMonitor;
import org.sonar.go.plugin.converter.ASTConverterValidation;
import org.sonar.go.report.GoProgressReport;
import org.sonar.go.visitors.SymbolVisitor;
import org.sonar.go.visitors.TreeVisitor;
import org.sonar.plugins.go.api.ASTConverter;
import org.sonar.plugins.go.api.TreeOrError;

/**
 * Runs cryptography checks on Go packages through the analyzer's converter and visitor APIs.
 * Package parsing keeps cross-file type information available to our checks. The official Go sensor
 * remains responsible for metrics, highlighting and its own rule repositories.
 */
public class CryptoGoSensor implements Sensor {
    private static final Logger LOG = LoggerFactory.getLogger(CryptoGoSensor.class);
    private static final Pattern BLANK_SOURCE = Pattern.compile("[ \\t\\r\\n\\f\\x0B]*");

    protected DurationStatistics durationStatistics;
    protected MemoryMonitor memoryMonitor;

    private final GoChecks checks;
    private final TempFolder tempFolder;

    public CryptoGoSensor(@Nonnull CheckFactory checkFactory, @Nonnull TempFolder tempFolder) {
        this.tempFolder = tempFolder;
        checks = new GoChecks(checkFactory);
        checks.addChecks(GoScannerRuleDefinition.REPOSITORY_KEY, GoRuleList.getChecks());
    }

    @Override
    public void describe(@Nonnull SensorDescriptor descriptor) {
        descriptor.name("Cryptography for Go").onlyOnLanguage("go");
    }

    @Override
    public void execute(@Nonnull SensorContext context) {
        // Defer native startup until the quality profile enables a cryptography check.
        if (checks.all().isEmpty()) {
            return;
        }

        // Keep the converter process open for all packages in this scan.
        File workDir = tempFolder.newDir();
        try (var process = new GoServerProcess(workDir)) {
            process.start();
            execute(context, new GoConverter(workDir, process), checks);
        }
    }

    public static void execute(
            @Nonnull SensorContext context, GoConverter goConverter, GoChecks checks) {
        if (checks.all().isEmpty()) {
            return;
        }

        // Group main Go files before parsing so the converter can resolve package-level types.
        var statistics = new DurationStatistics(context.config());
        var fs = context.fileSystem();
        var selection = fs.predicates();
        List<InputFile> files = new ArrayList<>();
        fs.inputFiles(
                        selection.and(
                                selection.hasType(InputFile.Type.MAIN),
                                selection.hasLanguage("go")))
                .forEach(files::add);
        var folders = groupFilesByDirectory(context, files);
        ASTConverter converter = ASTConverterValidation.wrap(goConverter, context.config());
        var progress =
                new GoProgressReport(
                        "Progress of the Golang analysis", TimeUnit.SECONDS.toMillis(10));
        boolean started = false;
        boolean completed = false;

        // Load module metadata for the checks and close analysis resources on every exit.
        try {
            progress.start(folders);
            started = true;
            var modules = new GoModFileAnalyzer(context).analyzeGoModFiles();
            List<TreeVisitor<InputFileContext>> visitors =
                    List.of(
                            new SymbolVisitor<>(),
                            new ChecksVisitor(checks, statistics, modules, false));
            completed =
                    new PackageAnalysis(context, converter, visitors, statistics, progress)
                            .run(folders, modules);
        } finally {
            try {
                if (started) {
                    if (completed) {
                        progress.stop();
                    } else {
                        progress.cancel();
                    }
                }
            } finally {
                converter.terminate();
            }
        }
    }

    @Nonnull
    static List<GoFolder> groupFilesByDirectory(
            @Nonnull SensorContext context, @Nonnull List<InputFile> files) {
        // Use the scanner URI to group file contexts without relying on platform separators.
        Map<String, List<InputFileContext>> packages = new LinkedHashMap<>();
        for (InputFile file : files) {
            String parent = file.uri().getPath().replaceFirst("[^/]*$", "").replaceFirst("/$", "");
            packages.computeIfAbsent(parent, unused -> new ArrayList<>())
                    .add(new InputFileContext(context, file));
        }

        // Preserve the discovery order of both directories and files.
        List<GoFolder> folders = new ArrayList<>(packages.size());
        packages.forEach((parent, members) -> folders.add(new GoFolder(parent, members)));
        return folders;
    }

    static boolean analyseFiles(
            ASTConverter converter,
            @Nonnull SensorContext context,
            @Nonnull List<InputFile> files,
            GoProgressReport progress,
            List<TreeVisitor<InputFileContext>> visitors,
            DurationStatistics statistics,
            GoModFileDataStore modules) {
        var folders = groupFilesByDirectory(context, files);
        progress.start(folders);
        return new PackageAnalysis(context, converter, visitors, statistics, progress)
                .run(folders, modules);
    }

    static void analyseDirectory(
            ASTConverter converter,
            List<InputFileContext> files,
            List<TreeVisitor<InputFileContext>> visitors,
            @Nonnull GoProgressReport progress,
            DurationStatistics statistics,
            SensorContext context,
            String module)
            throws IOException {
        new PackageAnalysis(context, converter, visitors, statistics, progress)
                .parsePackage(files, module);
    }

    private record SourceFile(InputFileContext context, String content) {}

    private record ParsedFile(InputFileContext context, TreeOrError result) {}

    private static final class PackageAnalysis {
        private final SensorContext context;
        private final ASTConverter converter;
        private final List<TreeVisitor<InputFileContext>> visitors;
        private final DurationStatistics statistics;
        private final GoProgressReport progress;
        private final Set<InputFileContext> reported = new HashSet<>();

        private PackageAnalysis(
                SensorContext context,
                ASTConverter converter,
                List<TreeVisitor<InputFileContext>> visitors,
                DurationStatistics statistics,
                GoProgressReport progress) {
            this.context = context;
            this.converter = converter;
            this.visitors = visitors;
            this.statistics = statistics;
            this.progress = progress;
        }

        private boolean run(List<GoFolder> folders, GoModFileDataStore modules) {
            for (GoFolder folder : folders) {
                // Stop between packages so a cancelled scan does not start another parse.
                if (context.isCancelled()) {
                    return false;
                }

                // Resolve the package's module and continue on failures unless fail-fast is
                // enabled.
                String module = modules.retrieveClosestGoModFileData(folder.name()).moduleName();
                LOG.debug(
                        "Cryptography package '{}': {} files, module '{}'",
                        folder.name(),
                        folder.files().size(),
                        module);
                try {
                    parsePackage(folder.files(), module);
                } catch (IOException | RuntimeException failure) {
                    LOG.warn(
                            "Cryptography analysis failed for package '{}'.",
                            folder.name(),
                            failure);
                    final String message =
                            "Cryptography analysis failed for package '"
                                    + folder.name()
                                    + "': "
                                    + failure;
                    folder.files().stream()
                            .filter(file -> !reported.contains(file))
                            .forEach(file -> file.reportAnalysisError(message, null));
                    if (GoSensor.isFailFast(context)) {
                        throw new RuntimeException(failure);
                    }
                }
                progress.nextFolder();
            }
            return true;
        }

        private void parsePackage(List<InputFileContext> inputs, String module) throws IOException {
            // Read only the nonblank sources that need parsing.
            Map<String, SourceFile> sources = new LinkedHashMap<>();
            for (InputFileContext input : inputs) {
                String text = input.inputFile().contents();
                if (BLANK_SOURCE.matcher(text).matches()) {
                    continue;
                }
                sources.put(input.inputFile().toString(), new SourceFile(input, text));
            }
            if (sources.isEmpty()) {
                return;
            }

            // Associate each result with its original file context.
            Map<String, String> request = new LinkedHashMap<>();
            sources.forEach((name, source) -> request.put(name, source.content()));
            progress.setStep(GoProgressReport.Step.PARSING);
            List<ParsedFile> parsed =
                    converter.parse(request, module).entrySet().stream()
                            .map(entry ->
                                    new ParsedFile(
                                            sources.get(entry.getKey()).context(),
                                            entry.getValue()))
                            .toList();

            // Preserve parse errors and run visitors only on successfully parsed files.
            progress.setStep(GoProgressReport.Step.HANDLING_PARSE_ERRORS);
            reportSyntaxErrors(parsed);
            progress.setStep(GoProgressReport.Step.ANALYZING);
            parsed.stream().filter(file -> file.result().isTree()).forEach(this::runChecks);
        }

        private void reportSyntaxErrors(List<ParsedFile> parsed) {
            // Collect the errors first so fail-fast still reports every failed file in the package.
            List<ParsedFile> failures =
                    parsed.stream()
                            .filter(file ->
                                    file.result().isError() && file.result().error() != null)
                            .toList();
            failures.forEach(file -> {
                String detail = file.result().error();
                LOG.warn("Go syntax error in '{}': {}", file.context().inputFile(), detail);
                file.context()
                        .reportAnalysisParseError(GoScannerRuleDefinition.REPOSITORY_KEY, detail);
                reported.add(file.context());
            });
            if (!failures.isEmpty() && GoSensor.isFailFast(context)) {
                throw new IllegalStateException(
                        "Cryptography analysis stopped after Go syntax errors.");
            }
        }

        private void runChecks(ParsedFile file) {
            visitors.forEach(visitor -> {
                try {
                    // Respect the visitor's file applicability before running its checks.
                    if (!visitor.isApplicableTo(file.context())) {
                        return;
                    }
                    statistics.time(
                            visitor.getClass().getSimpleName(),
                            () -> visitor.scan(file.context(), file.result().tree()));
                } catch (RuntimeException failure) {
                    file.context().reportAnalysisError(failure.getMessage(), null);
                    LOG.warn(
                            "Cryptography check failed in '{}'.",
                            file.context().inputFile(),
                            failure);
                }
            });
        }
    }
}
