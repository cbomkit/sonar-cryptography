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
import org.pqca.scanning.LanguageFiles;

public final class CppFiles extends LanguageFiles {
    private static final Set<String> EXTENSIONS =
            Set.of(
                    "c", "cc", "cpp", "cxx", "c++", "h", "hh", "hpp", "hxx", "h++", "ipp", "inl",
                    "tpp", "cppm", "ixx");

    public CppFiles() {
        super(CxxScannerRuleDefinition.LANGUAGE_KEY, CppFiles::hasCppExtension);
    }

    private static boolean hasCppExtension(String name) {
        int dot = name.lastIndexOf('.');
        return dot >= 0 && EXTENSIONS.contains(name.substring(dot + 1).toLowerCase(Locale.ROOT));
    }

    @Override
    public boolean isModule(@Nonnull File directory) {
        return buildType(directory) != null;
    }

    @Nullable static CppBuildType buildType(@Nonnull File directory) {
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
