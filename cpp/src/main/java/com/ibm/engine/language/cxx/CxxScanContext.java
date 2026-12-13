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
import javax.annotation.Nonnull;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

/**
 * The sonar-cxx visitor context of the file being scanned.
 *
 * <p>Issues are reported as line violations: sonar-cxx saves the check messages of a file as
 * SonarQube issues, and does not read the precise issues that {@code SquidCheck.addIssue} records.
 */
public record CxxScanContext(@Nonnull SquidAstVisitorContext<Grammar> visitorContext)
        implements IScanContext<SquidCheck<Grammar>, AstNode> {

    @Override
    public void reportIssue(
            @Nonnull SquidCheck<Grammar> currentRule,
            @Nonnull AstNode tree,
            @Nonnull String message) {
        visitorContext.createLineViolation(currentRule, message, tree);
    }

    @Nonnull
    @Override
    public InputFile getInputFile() {
        return visitorContext.getInputFile();
    }

    @Nonnull
    @Override
    public String getFilePath() {
        return visitorContext.getInputFile().uri().getPath();
    }
}
