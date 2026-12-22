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

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import org.pqca.errors.ClientDisconnected;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.progress.ProgressMessage;
import org.pqca.progress.ProgressMessageType;
import org.pqca.scanning.LanguageAdapter;
import org.pqca.scanning.LanguageFiles;
import org.pqca.scanning.SourceModule;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Walks a project, applies the language's default exclusions and groups its files by the nearest
 * build module. The walk skips {@code .git} and unreadable files. It follows symbolic links, which
 * can lead outside the project; walk the checkout yourself to choose which links to follow.
 *
 * @deprecated Use {@link LanguageAdapter#bundled()} to discover scanners and supply files from a
 *     single checkout walk. The caller applies exclusions and groups files by module.
 */
@Deprecated(since = "2.1.0")
public abstract class IndexingService {
    private static final Logger LOGGER = LoggerFactory.getLogger(IndexingService.class);

    @Nullable private final IProgressDispatcher progressDispatcher;
    @Nonnull private final LanguageFiles languageFiles;
    @Nonnull private final String languageName;
    @Nonnull protected File baseDirectory;
    @Nullable private IBuildType mainBuildType;

    private List<Pattern> excludePatterns = List.of();

    /**
     * @param languageName names the files in progress messages, e.g. {@code .java} or {@code C/C++}
     */
    protected IndexingService(
            @Nullable IProgressDispatcher progressDispatcher,
            @Nonnull File baseDirectory,
            @Nonnull LanguageFiles languageFiles,
            @Nonnull String languageName) {
        this.progressDispatcher = progressDispatcher;
        this.baseDirectory = baseDirectory;
        this.languageFiles = languageFiles;
        this.languageName = languageName;
    }

    public void setExcludePatterns(@Nonnull List<String> excludePatterns) {
        this.excludePatterns = excludePatterns.stream().map(Pattern::compile).toList();
    }

    /**
     * @deprecated Pass the selected modules and files to {@link LanguageAdapter#scan} instead.
     */
    @Deprecated(since = "2.1.0")
    @Nonnull
    public List<SourceModule> index(@Nullable Path packageFolder) throws ClientDisconnected {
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

        // The scan root owns every source that is not inside a build module.
        final List<SourceModule> projectModules = new ArrayList<>();
        if (baseDirectory.isDirectory() && !excludeFromIndexing(baseDirectory)) {
            addProjectModuleFromDirectory(projectModules, baseDirectory);
        }
        return projectModules;
    }

    private void addProjectModuleFromDirectory(
            @Nonnull List<SourceModule> projectModules, @Nonnull File projectDirectory)
            throws ClientDisconnected {
        // Only a real build module can supply the build type, even at the scan root.
        if (mainBuildType == null && isModule(projectDirectory)) {
            mainBuildType = getMainBuildTypeFromModuleDirectory(projectDirectory);
        }
        final List<Path> files = new ArrayList<>();
        collectFiles(projectDirectory.listFiles(), projectModules, files);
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
                        + languageName
                        + " files]";
        if (this.progressDispatcher != null) {
            this.progressDispatcher.send(new ProgressMessage(ProgressMessageType.LABEL, message));
        }
        LOGGER.info(message);
        projectModules.add(
                new SourceModule(projectDirectory.toPath().toAbsolutePath().normalize(), files));
    }

    private void collectFiles(
            @Nullable File[] fileList,
            @Nonnull List<SourceModule> projectModules,
            @Nonnull List<Path> files)
            throws ClientDisconnected {
        // A directory may be unreadable or disappear during indexing.
        if (fileList == null) {
            return;
        }
        // Keep the first build type and the order of modules and files independent of listFiles().
        Arrays.sort(fileList);
        for (File file : fileList) {
            // Index nested build modules separately and traverse other directories.
            if (file.isDirectory()) {
                if (file.getName().equals(".git") || excludeFromIndexing(file)) {
                    continue;
                }
                if (isModule(file)) {
                    addProjectModuleFromDirectory(projectModules, file);
                } else {
                    collectFiles(file.listFiles(), projectModules, files);
                }
                continue;
            }

            // Leave file reads to the scanner, but skip files it could not read.
            if (!languageFiles.isInput(file.getName())
                    || excludeFromIndexing(file)
                    || !file.isFile()) {
                continue;
            }
            if (Files.isReadable(file.toPath())) {
                files.add(file.toPath().toAbsolutePath().normalize());
            } else {
                LOGGER.warn("Skipping unreadable file {}", file);
            }
        }
    }

    private boolean excludeFromIndexing(@Nonnull File file) {
        String relativePath = getProjectIdentifier(file);
        return excludePatterns.stream().anyMatch(p -> p.matcher(relativePath).find());
    }

    @Nonnull
    public Optional<IBuildType> getMainBuildType() {
        return Optional.ofNullable(mainBuildType);
    }

    @Nonnull
    protected String getProjectIdentifier(@Nonnull File directory) {
        return baseDirectory.toPath().relativize(directory.toPath()).toString();
    }

    public boolean isModule(@Nonnull File directory) {
        return languageFiles.isModule(directory.toPath());
    }

    @Nullable public abstract IBuildType getMainBuildTypeFromModuleDirectory(@Nonnull File directory);
}
