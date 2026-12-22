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
package org.pqca.scanning.cpp;

import com.ibm.engine.detection.Finding;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.rules.CxxInventoryRule;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

/** Sends each translated inventory finding to the standalone collector. */
final class CppDetectionCollectionRule extends CxxInventoryRule {
    private final Consumer<List<INode>> findings;
    private final Path projectDirectory;
    private final List<List<INode>> fileFindings = new ArrayList<>();

    CppDetectionCollectionRule(
            @Nonnull Consumer<List<INode>> findings, @Nonnull Path projectDirectory) {
        this.findings = findings;
        this.projectDirectory = projectDirectory;
    }

    @Override
    @Nonnull
    public Path projectDirectory() {
        return projectDirectory;
    }

    @Override
    public void update(
            @Nonnull
                    Finding<SquidCheck<Grammar>, AstNode, Symbol, SquidAstVisitorContext<Grammar>>
                            finding) {
        fileFindings.add(cxxTranslationProcess.initiate(finding.detectionStore()));
    }

    @Override
    public void leaveFile(@Nullable AstNode tree) {
        super.leaveFile(tree);
        // Detection catches per-call exceptions. Deliver once the file is done, outside that
        // catch, so the scanner sees a failing collector instead of silently losing findings.
        fileFindings.forEach(findings);
        fileFindings.clear();
    }
}
