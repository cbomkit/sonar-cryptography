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
package com.ibm.engine.language.cxx;

import com.ibm.engine.language.IScanContext;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import java.nio.file.Path;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

public record CxxScanContext(
        @Nonnull SquidAstVisitorContext<Grammar> squidAstVisitorContext,
        @Nullable Path projectDirectory)
        implements IScanContext<SquidCheck<Grammar>, AstNode> {
    public CxxScanContext(@Nonnull SquidAstVisitorContext<Grammar> squidAstVisitorContext) {
        this(squidAstVisitorContext, null);
    }

    @Override
    public void reportIssue(
            @Nonnull SquidCheck<Grammar> currentRule,
            @Nonnull AstNode tree,
            @Nonnull String message) {
        // sonar-cxx saves the line violations of a file as issues, not its precise issues
        this.squidAstVisitorContext.createLineViolation(currentRule, message, tree);
    }

    @Nonnull
    @Override
    public InputFile getInputFile() {
        return this.squidAstVisitorContext.getInputFile();
    }

    @Nonnull
    @Override
    public String getFilePath() {
        return this.squidAstVisitorContext.getInputFile().uri().getPath();
    }
}
