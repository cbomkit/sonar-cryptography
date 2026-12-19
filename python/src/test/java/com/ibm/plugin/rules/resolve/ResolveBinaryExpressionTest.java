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
package com.ibm.plugin.rules.resolve;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Finding;
import com.ibm.engine.model.context.PrivateKeyContext;
import com.ibm.engine.model.factory.AlgorithmFactory;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.utils.DetectionStoreLogger;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.TestBase;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class ResolveBinaryExpressionTest extends TestBase {
    private static final IDetectionRule<Tree> STRING =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("cryptography.hazmat.primitives.asymmetric.ec")
                    .forMethods("generate_private_key")
                    .withMethodParameter("str")
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .buildForContext(new PrivateKeyContext(Map.of("kind", "UNKNOWN")))
                    .withoutDependingDetectionRules();

    public ResolveBinaryExpressionTest() {
        super(Stream.concat(ResolveNameTypeAndValues.rules().stream(), Stream.of(STRING)).toList());
    }

    @Override
    public void asserts(
            int findingId,
            @NonNull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @NonNull List<INode> nodes) {
        // pass
    }

    @Test
    void test() {
        PythonCheckVerifier.verify(
                "src/test/files/rules/resolve/ResolveBinaryExpressionTestFile.py", this);
    }

    @Override
    public void update(@Nonnull Finding<PythonCheck, Tree, Symbol, PythonVisitorContext> finding) {
        final DetectionStore<
                        PythonCheck,
                        Tree,
                        org.sonar.plugins.python.api.symbols.Symbol,
                        PythonVisitorContext>
                detectionStore = finding.detectionStore();
        (new DetectionStoreLogger<PythonCheck, Tree, Symbol, PythonVisitorContext>())
                .print(detectionStore);
        detectionStore
                .getDetectionValues()
                .forEach(val ->
                        detectionStore
                                .getScanContext()
                                .reportIssue(this, val.getLocation(), val.asString()));
    }
}
