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
package org.pqca.indexing.python;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import org.pqca.scanning.LanguageFiles;

public final class PythonFiles extends LanguageFiles {
    public PythonFiles() {
        super("python", name -> name.endsWith(".py"));
    }

    @Override
    public boolean isModule(@Nonnull File directory) {
        return buildType(directory) != null;
    }

    @Nullable static PythonBuildType buildType(@Nonnull File directory) {
        // Prefer modern project metadata when both forms are present.
        if (new File(directory, "pyproject.toml").isFile()) {
            return PythonBuildType.TOML;
        }

        // Older setuptools projects can use either setup file.
        if (new File(directory, "setup.cfg").isFile() || new File(directory, "setup.py").isFile()) {
            return PythonBuildType.SETUP;
        }
        return null;
    }
}
