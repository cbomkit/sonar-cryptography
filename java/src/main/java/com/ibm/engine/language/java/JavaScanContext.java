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
package com.ibm.engine.language.java;

import com.ibm.engine.language.IScanContext;
import java.nio.file.Path;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.tree.Tree;

public record JavaScanContext(
        @Nonnull JavaFileScannerContext javaFileScannerContext, @Nullable Path projectDirectory)
        implements IScanContext<JavaCheck, Tree> {
    public JavaScanContext(@Nonnull JavaFileScannerContext javaFileScannerContext) {
        this(javaFileScannerContext, null);
    }

    @Override
    public void reportIssue(
            @Nonnull JavaCheck currentRule, @Nonnull Tree tree, @Nonnull String message) {
        this.javaFileScannerContext.reportIssue(currentRule, tree, message);
    }

    @Nonnull
    @Override
    public InputFile getInputFile() {
        return this.javaFileScannerContext.getInputFile();
    }

    @Nonnull
    @Override
    public String getFilePath() {
        return this.javaFileScannerContext.getInputFile().uri().getPath();
    }
}
