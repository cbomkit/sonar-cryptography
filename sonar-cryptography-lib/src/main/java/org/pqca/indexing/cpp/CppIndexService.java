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

import com.ibm.plugin.CxxScannerRuleDefinition;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.pqca.indexing.IndexingService;
import org.pqca.progress.IProgressDispatcher;

/** Indexes C and C++ sources and headers, including those outside a build module. */
public final class CppIndexService extends IndexingService {
    private static final Set<String> EXTENSIONS =
            Set.of(
                    "c", "cc", "cpp", "cxx", "c++", "h", "hh", "hpp", "hxx", "h++", "ipp", "inl",
                    "tpp", "cppm", "ixx");

    public CppIndexService(@Nonnull File baseDirectory) {
        this(null, baseDirectory);
    }

    public CppIndexService(
            @Nullable IProgressDispatcher progressDispatcher, @Nonnull File baseDirectory) {
        super(progressDispatcher, baseDirectory, CxxScannerRuleDefinition.LANGUAGE_KEY, "C/C++");
        setExcludePatterns(null);
    }

    @Override
    public void setExcludePatterns(@Nullable List<String> patterns) {
        super.setExcludePatterns(
                patterns == null ? List.of("(^|[/\\\\])(tests?|CMakeFiles)([/\\\\]|$)") : patterns);
    }

    @Override
    protected boolean isLanguageFile(@Nonnull File file) {
        String name = file.getName();
        int dot = name.lastIndexOf('.');
        return dot >= 0 && EXTENSIONS.contains(name.substring(dot + 1).toLowerCase(Locale.ROOT));
    }

    @Override
    public boolean isModule(@Nonnull File directory) {
        return getMainBuildTypeFromModuleDirectory(directory) != null;
    }

    @Override
    @Nullable public CppBuildType getMainBuildTypeFromModuleDirectory(@Nonnull File directory) {
        if (new File(directory, "CMakeLists.txt").isFile()) {
            return CppBuildType.CMAKE;
        }
        for (String name : List.of("GNUmakefile", "makefile", "Makefile")) {
            if (new File(directory, name).isFile()) {
                return CppBuildType.MAKE;
            }
        }
        return null;
    }
}
