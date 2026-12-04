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

import com.ibm.engine.callstack.IDetachedIssueReporter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.tree.Tree;

/** Captures cross-file issues until the project sensor can save them on their original files. */
public record JavaDetachedIssueReporter(@Nonnull InputFile inputFile)
        implements IDetachedIssueReporter<JavaCheck, Tree> {

    public record PendingIssue(
            @Nonnull Class<? extends JavaCheck> ruleClass,
            @Nonnull InputFile inputFile,
            @Nonnull DetachedSyntaxToken location,
            @Nonnull String message) {}

    private static final List<PendingIssue> PENDING =
            Collections.synchronizedList(new ArrayList<>());

    @Override
    public void report(@Nonnull JavaCheck rule, @Nonnull Tree location, @Nonnull String message) {
        // Keep the caller's range without retaining the check or the scanned file's AST.
        if (location instanceof DetachedSyntaxToken token) {
            PENDING.add(new PendingIssue(rule.getClass(), inputFile, token, message));
        }
    }

    @Nonnull
    public static List<PendingIssue> drain() {
        synchronized (PENDING) {
            // Transfer all pending issues to the sensor in one batch.
            List<PendingIssue> issues = List.copyOf(PENDING);
            PENDING.clear();
            return issues;
        }
    }

    public static void reset() {
        PENDING.clear();
    }
}
