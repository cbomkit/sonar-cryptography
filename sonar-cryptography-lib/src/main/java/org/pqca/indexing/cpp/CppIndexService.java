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
package org.pqca.indexing.cpp;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.util.List;
import org.pqca.indexing.IndexingService;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.scanning.Language;
import org.pqca.scanning.LanguageAdapter;
import org.pqca.scanning.cpp.CppFiles;

/**
 * Indexes C and C++ sources and headers, including those outside a build module.
 *
 * @deprecated Use {@link LanguageAdapter#bundled()} with {@link Language#CPP} to scan selected
 *     files.
 */
@Deprecated(since = "2.1.0")
public final class CppIndexService extends IndexingService {
    public CppIndexService(@Nonnull File baseDirectory) {
        this(null, baseDirectory);
    }

    public CppIndexService(
            @Nullable IProgressDispatcher progressDispatcher, @Nonnull File baseDirectory) {
        super(progressDispatcher, baseDirectory, new CppFiles(), "C/C++");
        setExcludePatterns(null);
    }

    @Override
    public void setExcludePatterns(@Nullable List<String> patterns) {
        super.setExcludePatterns(
                patterns == null ? List.of("(^|[/\\\\])(tests?|CMakeFiles)([/\\\\]|$)") : patterns);
    }

    @Override
    @Nullable public CppBuildType getMainBuildTypeFromModuleDirectory(@Nonnull File directory) {
        // CMake projects can also contain generated Makefiles.
        if (new File(directory, "CMakeLists.txt").isFile()) {
            return CppBuildType.CMAKE;
        }

        // Check the standard Makefile names without listing the directory.
        for (String name : List.of("GNUmakefile", "makefile", "Makefile")) {
            if (new File(directory, name).isFile()) {
                return CppBuildType.MAKE;
            }
        }
        return null;
    }
}
