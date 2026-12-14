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
package org.pqca.indexing;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_8;

import com.sonarsource.scanner.engine.sensor.test.fixtures.TestInputFileBuilder;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import org.pqca.errors.ClientDisconnected;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.sonar.api.batch.fs.InputFile;

public abstract class IndexingService {
    private static final Logger LOGGER = LoggerFactory.getLogger(IndexingService.class);

    @Nullable private final IProgressDispatcher progressDispatcher;
    @Nonnull protected final String languageIdentifier;
    @Nonnull protected final String languageFileExtension;
    @Nonnull protected File baseDirectory;
    @Nullable private IBuildType mainBuildType;

    private List<Pattern> excludePatterns = List.of();

    protected IndexingService(
            @Nonnull File baseDirectory,
            @Nonnull String languageIdentifier,
            @Nonnull String languageFileExtension) {
        this(null, baseDirectory, languageIdentifier, languageFileExtension);
    }

    protected IndexingService(
            @Nullable IProgressDispatcher progressDispatcher,
            @Nonnull File baseDirectory,
            @Nonnull String languageIdentifier,
            @Nonnull String languageFileExtension) {
        this.progressDispatcher = progressDispatcher;
        this.baseDirectory = baseDirectory;
        this.languageIdentifier = languageIdentifier;
        this.languageFileExtension = languageFileExtension;
    }

    public void setExcludePatterns(@Nonnull List<String> excludePatterns) {
        this.excludePatterns = excludePatterns.stream().map(Pattern::compile).toList();
    }

    @Nonnull
    public List<ProjectModule> index(@Nullable Path packageFolder) throws ClientDisconnected {
        // Start indexing from the requested package directory.
        if (packageFolder != null) {
            baseDirectory = baseDirectory.toPath().resolve(packageFolder).toFile();
        }

        // Report the start of indexing before traversing the project.
        if (this.progressDispatcher != null) {
            this.progressDispatcher.send(
                    new ProgressMessage(ProgressMessageType.LABEL, "Indexing projects ..."));
        }
        LOGGER.info("Indexing projects ...");

        // Collect the modules and their source files.
        final List<ProjectModule> projectModules = new ArrayList<>();
        detectModules(baseDirectory, projectModules);
        return projectModules;
    }

    private void detectModules(
            @Nonnull File projectDirectory, @Nonnull List<ProjectModule> projectModules)
            throws ClientDisconnected {
        // Skip files and directories that are outside the configured index.
        if (projectDirectory.isFile() || excludeFromIndexing(projectDirectory)) {
            return;
        }

        // A build marker identifies a module. Record the first module's build type.
        if (isModule(projectDirectory)) {
            if (this.mainBuildType == null) {
                this.mainBuildType = this.getMainBuildTypeFromModuleDirectory(projectDirectory);
            }
            addProjectModuleFromDirectory(projectModules, projectDirectory);
            return;
        }

        // Search child directories when this directory has no build marker.
        final File[] children = projectDirectory.listFiles();
        if (children == null) {
            return;
        }
        for (File child : children) {
            if (child.isDirectory() && !child.getName().equals(".git")) {
                this.detectModules(child, projectModules);
            }
        }

        // Index loose sources when the search yields no modules.
        if (projectModules.isEmpty()) {
            addProjectModuleFromDirectory(projectModules, projectDirectory);
        }
    }

    void addProjectModuleFromDirectory(
            @Nonnull List<ProjectModule> projectModules, @Nonnull File projectDirectory)
            throws ClientDisconnected {
        // Collect source files and separate any nested modules.
        if (excludeFromIndexing(projectDirectory)) {
            return;
        }
        final List<InputFile> files = new ArrayList<>();
        collectInputFiles(projectDirectory.listFiles(), projectDirectory, projectModules, files);
        if (files.isEmpty()) {
            return;
        }

        // Publish the indexed module and its file count.
        final String projectIdentifier = getProjectIdentifier(projectDirectory);
        final String message =
                "Found project module '"
                        + projectIdentifier
                        + "' ["
                        + files.size()
                        + " "
                        + languageFileExtension
                        + " files]";
        if (this.progressDispatcher != null) {
            this.progressDispatcher.send(new ProgressMessage(ProgressMessageType.LABEL, message));
        }
        LOGGER.info(message);
        projectModules.add(new ProjectModule(projectIdentifier, projectDirectory.toPath(), files));
    }

    void collectInputFiles(
            @Nullable File[] fileList,
            @Nonnull File projectDirectory,
            @Nonnull List<ProjectModule> projectModules,
            @Nonnull final List<InputFile> inputFiles)
            throws ClientDisconnected {
        // A directory may be unreadable or disappear during indexing.
        if (fileList == null) {
            return;
        }
        for (File file : fileList) {
            // Index nested build modules separately and traverse other directories.
            if (file.isDirectory() && !file.getName().equals(".git")) {
                if (isModule(file)) {
                    addProjectModuleFromDirectory(projectModules, file);
                } else {
                    collectInputFiles(
                            file.listFiles(), projectDirectory, projectModules, inputFiles);
                }
                continue;
            }

            // Turn eligible source files into the InputFile objects used by scanners.
            if (this.isLanguageFile(file) && !this.excludeFromIndexing(file)) {
                try {
                    final TestInputFileBuilder builder =
                            createTestFileBuilder(projectDirectory, file);
                    builder.setLanguage(getLanguage(file));
                    inputFiles.add(builder.build());
                } catch (IOException iox) {
                    LOGGER.debug(iox.getLocalizedMessage());
                }
            }
        }
    }

    private boolean excludeFromIndexing(@Nonnull File file) {
        String relativePath = getProjectIdentifier(file);
        return excludePatterns.stream().anyMatch(p -> p.matcher(relativePath).find());
    }

    @Nonnull
    protected TestInputFileBuilder createTestFileBuilder(
            @Nonnull File projectDirectory, @Nonnull File file) throws IOException {
        // Try UTF-8 first and allow ISO-8859-1 for older source files.
        Charset encoding = null;
        String contents = null;
        for (Charset cs : List.of(UTF_8, ISO_8859_1)) {
            try {
                contents = Files.readString(file.toPath(), cs);
                encoding = cs;
                break;
            } catch (Exception error) {
                LOGGER.error("Error reading file {}: {}", file.getPath(), error.getMessage());
            }
        }
        if (contents == null || encoding == null) {
            throw new IOException("Invalid encoding of file " + file);
        }

        // Key the file by its path below the scan root, so files with the same path in different
        // modules (e.g. two modules' src/Hash.java) stay distinct in one analysis.
        final File root = baseDirectory.getAbsoluteFile();
        return new TestInputFileBuilder("", root, file.getAbsoluteFile())
                .setProjectBaseDir(root.toPath())
                .setContents(contents)
                .setCharset(encoding)
                .setType(InputFile.Type.MAIN);
    }

    @Nonnull
    public Optional<IBuildType> getMainBuildType() {
        return Optional.ofNullable(mainBuildType);
    }

    @Nonnull
    protected String getProjectIdentifier(@Nonnull File directory) {
        return baseDirectory.toPath().relativize(directory.toPath()).toString();
    }

    public abstract boolean isModule(@Nonnull File directory);

    protected boolean isLanguageFile(@Nonnull File file) {
        return file.getName().endsWith(languageFileExtension);
    }

    protected String getLanguage(File file) {
        return this.languageIdentifier;
    }

    @Nullable public abstract IBuildType getMainBuildTypeFromModuleDirectory(@Nonnull File directory);
}
