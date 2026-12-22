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
package org.pqca.scanning.java;

import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.plugin.JavaAggregator;
import com.sonarsource.scanner.engine.sensor.test.fixtures.SensorContextTester;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.pqca.errors.ClientDisconnected;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.pqca.scanning.ScanResultDTO;
import org.pqca.scanning.ScannerService;
import org.sonar.api.batch.fs.FileSystem;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.api.batch.sensor.SensorContext;
import org.sonar.api.issue.NoSonarFilter;
import org.sonar.api.measures.FileLinesContext;
import org.sonar.api.measures.FileLinesContextFactory;
import org.sonar.java.DefaultJavaResourceLocator;
import org.sonar.java.JavaFrontend;
import org.sonar.java.Measurer;
import org.sonar.java.SonarComponents;
import org.sonar.java.classpath.ClasspathForMain;
import org.sonar.java.classpath.ClasspathForTest;
import org.sonar.java.classpath.ClasspathProperties;
import org.sonar.java.model.JavaVersionImpl;
import org.sonar.plugins.java.api.JavaResourceLocator;
import org.sonar.plugins.java.api.JavaVersion;
import org.sonar.scanner.plugin.api.impl.config.MapSettings;

public final class JavaScannerService extends ScannerService {

    private static final JavaVersion JAVA_VERSION =
            new JavaVersionImpl(JavaVersionImpl.MAX_SUPPORTED);
    private static final Object ANALYZER_LOCK = new Object();

    private final List<String> javaDependencyJars = new ArrayList<>();
    private final List<String> javaClassDirectories = new ArrayList<>();
    private boolean requireBuild;

    public JavaScannerService(@Nonnull File projectDirectory) {
        this(null, projectDirectory);
    }

    public JavaScannerService(
            @Nullable IProgressDispatcher progressDispatcher, @Nonnull File projectDirectory) {
        super(progressDispatcher, projectDirectory, new JavaFiles());
    }

    public List<String> getJavaDependencyJars() {
        return this.javaDependencyJars;
    }

    // Normalize the path part since Sonar needs absolute paths.
    public void addJavaDependencyJar(String jar) {
        if (jar != null) {
            int globIdx = indexOfFirstGlobChar(jar);
            String pathPart = globIdx >= 0 ? jar.substring(0, globIdx) : jar;
            String globPart = globIdx >= 0 ? "/" + jar.substring(globIdx) : "";
            Path absPath = Paths.get(pathPart).toAbsolutePath().normalize();
            this.javaDependencyJars.add(absPath.toString() + globPart);
        }
    }

    private static int indexOfFirstGlobChar(String pattern) {
        int minIdx = -1;
        for (char c : new char[] {'*', '?', '[', '{'}) {
            int idx = pattern.indexOf(c);
            if (idx != -1 && (minIdx == -1 || idx < minIdx)) {
                minIdx = idx;
            }
        }
        return minIdx;
    }

    public List<String> getJavaClassDirs() {
        return this.javaClassDirectories;
    }

    // Normalize dir since Sonar needs absolute paths.
    public void addJavaClassDir(String dir) {
        if (dir != null) {
            this.javaClassDirectories.add(Paths.get(dir).toAbsolutePath().normalize().toString());
        }
    }

    public boolean getRequireBuild() {
        return this.requireBuild;
    }

    /**
     * Fails a scan that has no build artifacts, instead of resolving types from the module's
     * selected sources and the JDK alone. Configured class directories and JARs, or selected {@code
     * .jar} and {@code .zip} files the scanner can use, count as artifacts, including build tool
     * archives such as {@code gradle-wrapper.jar}. Off by default: without artifacts the scanner
     * logs a warning, since unresolved types can hide findings.
     */
    public void setRequireBuild(boolean requireBuild) {
        this.requireBuild = requireBuild;
    }

    @Override
    @Nonnull
    protected synchronized ScanResultDTO analyze(
            @Nonnull ScanInputs inputs, @Nonnull Findings findings) throws ClientDisconnected {
        // Check the selected archives before blocking other Java scans.
        Set<File> archives = SelectedArchives.usable(inputs.archives());

        // The language module shares its analyzer state across scanner instances.
        synchronized (ANALYZER_LOCK) {
            final Class<?> language = JavaAggregator.getLanguageSupport().getClass();
            LibrarySelections.set(language, librarySelection);
            try {
                return scanProjects(inputs.modules(), archives, findings);
            } finally {
                JavaAggregator.reset();
                LibrarySelections.reset(language);
            }
        }
    }

    @Nonnull
    private ScanResultDTO scanProjects(
            @Nonnull List<ModuleInputs> index,
            @Nonnull Set<File> archives,
            @Nonnull Findings findings)
            throws ClientDisconnected {
        // Build artifacts improve type resolution. A caller can make them mandatory.
        if (archives.isEmpty() && javaDependencyJars.isEmpty() && javaClassDirectories.isEmpty()) {
            if (requireBuild) {
                throw new IllegalStateException(
                        "No Java build artifacts found. Project must be built prior to scanning");
            }
            LOGGER.warn(
                    "No Java build artifacts found. Scanning Java code without prior build may produce less accurate CBOMs.");
        }

        // Configure the analyzer with the caller's binary and library paths. A selected class in
        // a JDK package must not hide that package's JDK types.
        final SensorContextTester sensorContext = SensorContextTester.create(projectDirectory);
        sensorContext.setSettings(
                new MapSettings()
                        .setProperty(SonarComponents.SONAR_BATCH_MODE_KEY, true)
                        .setProperty("sonar.java.libraries", String.join(",", javaDependencyJars))
                        .setProperty("sonar.java.binaries", String.join(",", javaClassDirectories))
                        .setProperty(SonarComponents.SONAR_AUTOSCAN, false)
                        .setProperty(SonarComponents.SONAR_BATCH_SIZE_KEY, 8 * 1024 * 1024)
                        .setProperty(
                                SonarComponents.SONAR_IGNORE_UNNAMED_MODULE_FOR_SPLIT_PACKAGE,
                                true));
        final FileSystem fileSystem = sensorContext.fileSystem();
        final ClasspathForMain classpathForMain = mainClasspath(sensorContext, archives);
        final ClasspathForTest classpathForTest =
                new ClasspathForTest(sensorContext.config(), fileSystem);
        final SonarComponents sonarComponents =
                getSonarComponents(fileSystem, classpathForMain, classpathForTest);
        sonarComponents.setSensorContext(sensorContext);
        LOGGER.info("Start scanning {} java projects", index.size());

        final JavaResourceLocator javaResourceLocator =
                new DefaultJavaResourceLocator(classpathForMain, classpathForTest);
        final JavaFrontend javaFrontend =
                new JavaFrontend(
                        JAVA_VERSION,
                        sonarComponents,
                        getMeasurer(sensorContext),
                        javaResourceLocator,
                        null,
                        new JavaDetectionCollectionRule(findings, projectDirectory.toPath()));

        // Scan each indexed module and report its progress.
        long scanTimeStart = System.currentTimeMillis();
        int counter = 1;
        int numberOfScannedLines = 0;
        int numberOfScannedFiles = 0;
        for (ModuleInputs project : index) {
            if (findings.collectorFailed()) {
                break;
            }
            numberOfScannedFiles += project.files().size();
            numberOfScannedLines += project.files().stream().mapToInt(InputFile::lines).sum();

            final String projectStr =
                    project.identifier() + " (" + counter + "/" + index.size() + ")";
            if (this.progressDispatcher != null) {
                this.progressDispatcher.send(
                        new ProgressMessage(
                                ProgressMessageType.LABEL, "Scanning java project " + projectStr));
            }
            LOGGER.info("Scanning java project {}", projectStr);
            javaFrontend.scan(project.files(), List.of(), List.of());
            counter++;
        }
        LOGGER.info("Scanned {} java projects", index.size());

        // Return the scan timing and source counts.
        return new ScanResultDTO(
                scanTimeStart,
                System.currentTimeMillis(),
                numberOfScannedLines,
                numberOfScannedFiles,
                null);
    }

    @Nonnull
    private ClasspathForMain mainClasspath(
            @Nonnull SensorContext context, @Nonnull Set<File> selectedArchives) {
        return new ClasspathForMain(context.config(), context.fileSystem()) {
            @Override
            protected Set<File> getFilesFromProperty(String property) {
                // Only user-configured patterns go through SonarJava's glob and comma parsing.
                Set<File> files = new LinkedHashSet<>(super.getFilesFromProperty(property));
                if (ClasspathProperties.SONAR_JAVA_LIBRARIES.equals(property)) {
                    files.addAll(selectedArchives);
                }
                return files;
            }
        };
    }

    @Nonnull
    private static SonarComponents getSonarComponents(
            FileSystem fileSystem,
            ClasspathForMain classpathForMain,
            ClasspathForTest classpathForTest) {
        final FileLinesContextFactory fileLinesContextFactory =
                inputFile ->
                        new FileLinesContext() {
                            @Override
                            public void setIntValue(@Nonnull String s, int i, int i1) {
                                // nothing
                            }

                            @Override
                            public void setStringValue(
                                    @Nonnull String s, int i, @Nonnull String s1) {
                                // nothing
                            }

                            @Override
                            public void save() {
                                // nothing
                            }
                        };
        return new SonarComponents(
                fileLinesContextFactory,
                fileSystem,
                classpathForMain,
                classpathForTest,
                null,
                null);
    }

    @Nonnull
    private static Measurer getMeasurer(SensorContext context) {
        return new Measurer(
                context,
                new NoSonarFilter() {
                    @Override
                    public NoSonarFilter noSonarInFile(InputFile arg0, Set<Integer> arg1) {
                        return null;
                    }
                });
    }
}
