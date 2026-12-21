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
package org.pqca.indexing.java;

import jakarta.annotation.Nonnull;
import java.io.File;
import java.util.List;
import javax.annotation.Nullable;
import org.pqca.indexing.IBuildType;
import org.pqca.indexing.IndexingService;
import org.pqca.progress.IProgressDispatcher;
import org.pqca.scanning.Language;
import org.pqca.scanning.LanguageAdapter;

/**
 * @deprecated Use {@link LanguageAdapter#bundled()} with {@link Language#JAVA} to scan selected
 *     files.
 */
@Deprecated
public final class JavaIndexService extends IndexingService {

    public JavaIndexService(@Nonnull File baseDirectory) {
        this(null, baseDirectory);
    }

    public JavaIndexService(
            @Nullable IProgressDispatcher progressDispatcher, @Nonnull File baseDirectory) {
        super(progressDispatcher, baseDirectory, new JavaFiles());
        this.setExcludePatterns(null);
    }

    @Override
    public void setExcludePatterns(@Nullable List<String> patterns) {
        if (patterns == null) {
            super.setExcludePatterns(
                    List.of(
                            "src/test/",
                            "/package-info\\.java$",
                            "/module-info\\.java$",
                            "Test\\.java$"));
        } else {
            super.setExcludePatterns(patterns);
        }
    }

    @Override
    @Nullable public IBuildType getMainBuildTypeFromModuleDirectory(@Nonnull File directory) {
        return JavaFiles.buildType(directory);
    }
}
