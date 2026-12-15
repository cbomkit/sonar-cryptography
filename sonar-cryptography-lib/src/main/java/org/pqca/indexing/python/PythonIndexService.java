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
package org.pqca.indexing.python;

import jakarta.annotation.Nonnull;
import java.io.File;
import java.util.List;
import javax.annotation.Nullable;
import org.pqca.indexing.IBuildType;
import org.pqca.indexing.IndexingService;
import org.pqca.progress.IProgressDispatcher;

public final class PythonIndexService extends IndexingService {

    public PythonIndexService(@Nonnull File baseDirectory) {
        this(null, baseDirectory);
    }

    public PythonIndexService(
            @Nullable IProgressDispatcher progressDispatcher, @Nonnull File baseDirectory) {
        super(progressDispatcher, baseDirectory, "python", ".py");
        this.setExcludePatterns(null);
    }

    @Override
    public void setExcludePatterns(@Nullable List<String> patterns) {
        if (patterns == null) {
            super.setExcludePatterns(List.of("src/test/", "tests/", "/test_*\\.py$", "test\\.py$"));
        } else {
            super.setExcludePatterns(patterns);
        }
    }

    @Override
    public boolean isModule(@Nonnull File directory) {
        for (String buildFileName : List.of("pyproject.toml", "setup.cfg", "setup.py")) {
            File buildFile = new File(directory, buildFileName);
            if (buildFile.exists() && buildFile.isFile()) {
                return true;
            }
        }
        return false;
    }

    @Nullable @Override
    public IBuildType getMainBuildTypeFromModuleDirectory(@Nonnull File directory) {
        if (!directory.isDirectory()) {
            return null;
        }

        // Prefer the modern project metadata when both forms are present.
        final File tomlFile = new File(directory, "pyproject.toml");
        if (tomlFile.exists() && tomlFile.isFile()) {
            return PythonBuildType.TOML;
        }

        // Check the legacy setuptools project files.
        for (String setupFileName : List.of("setup.cfg", "setup.py")) {
            final File setupFile = new File(directory, setupFileName);
            if (setupFile.exists() && setupFile.isFile()) {
                return PythonBuildType.SETUP;
            }
        }
        return null;
    }
}
