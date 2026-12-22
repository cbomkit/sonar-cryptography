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
package org.pqca.scanning.python;

import jakarta.annotation.Nonnull;
import java.nio.file.Path;
import org.pqca.scanning.LanguageFiles;

/** Python sources. */
public final class PythonFiles extends LanguageFiles {
    public PythonFiles() {
        super("python", name -> name.endsWith(".py"));
    }

    /** Projects described by {@code pyproject.toml} or a setuptools setup file. */
    @Override
    public boolean isModule(@Nonnull Path directory) {
        return hasFile(directory, "pyproject.toml", "setup.cfg", "setup.py");
    }
}
