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
package com.ibm.plugin.translation;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Finding;
import com.ibm.engine.language.java.JavaArgumentTrace;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.mapper.nimbus.NimbusSignatureMapper;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.plugin.rules.detection.nimbus.NimbusJws;
import com.ibm.plugin.rules.detection.nimbus.NimbusSignatureProvider;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.MemberSelectExpressionTree;
import org.sonar.plugins.java.api.tree.MethodInvocationTree;
import org.sonar.plugins.java.api.tree.Tree;
import org.sonar.plugins.java.api.tree.VariableTree;

/**
 * Matches provider uses to their token's header within one file. A provider may be declared before
 * the token or reused, so report it once, after all of its uses have been seen.
 */
final class NimbusSignatures {
    private final Map<Tree, String> algorithmByToken = new IdentityHashMap<>();
    private final Map<Tree, Tree> tokenByArgument = new IdentityHashMap<>();
    private final List<Finding<JavaCheck, Tree, Symbol, JavaFileScannerContext>> providers =
            new ArrayList<>();

    /** Only Nimbus signature evidence is held back. JWT authentication is reported as usual. */
    boolean collect(@Nonnull Finding<JavaCheck, Tree, Symbol, JavaFileScannerContext> finding) {
        var store = finding.detectionStore();
        var source = RuleSets.declaringRuleSet(store.getDetectionRule()).orElse(null);
        if (source == NimbusSignatureProvider.class) {
            providers.add(finding);
            return true;
        }
        if (source != NimbusJws.class) {
            return false;
        }
        Tree marker = finding.getMarkerTree();
        if (marker instanceof MethodInvocationTree call) {
            if (call.methodSelect() instanceof MemberSelectExpressionTree select
                    && call.arguments().size() == 1) {
                JavaArgumentTrace.resolveLocal(select.expression())
                        .ifPresent(
                                token -> tokenByArgument.put(call.arguments().getFirst(), token));
            }
        } else {
            for (var header : store.getChildrenForParameterWithId(0).orElse(List.of())) {
                header.getActionValue()
                        .ifPresent(value -> algorithmByToken.put(marker, value.asString()));
            }
        }
        return true;
    }

    void applyHeader(
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> store,
            @Nonnull List<INode> nodes) {
        if (!algorithmByToken.isEmpty()
                && nodes.size() == 1
                && nodes.getFirst() instanceof ECDSA signature
                && RuleSets.declaringRuleSet(store.getDetectionRule()).orElse(null)
                        == NimbusSignatureProvider.class) {
            store.getActionValue()
                    .flatMap(provider -> algorithmFor(provider.getLocation()))
                    .ifPresent(
                            algorithm -> NimbusSignatureMapper.applyHeader(signature, algorithm));
        }
    }

    /**
     * A missing use (including a reassignment or escape) or conflicting headers leaves ECDSA
     * generic.
     */
    @Nonnull
    private Optional<String> algorithmFor(@Nonnull Tree provider) {
        if (!(provider.parent() instanceof VariableTree local)) {
            return Optional.ofNullable(algorithmByToken.get(tokenByArgument.get(provider)));
        }
        if (!local.symbol().isLocalVariable()) {
            return Optional.empty();
        }
        String algorithm = null;
        for (var use : local.symbol().usages()) {
            String current = algorithmByToken.get(tokenByArgument.get(use));
            if (current == null || (algorithm != null && !algorithm.equals(current))) {
                return Optional.empty();
            }
            algorithm = current;
        }
        return Optional.ofNullable(algorithm);
    }

    void finish(
            @Nonnull Consumer<Finding<JavaCheck, Tree, Symbol, JavaFileScannerContext>> report) {
        try {
            providers.forEach(report);
        } finally {
            providers.clear();
            algorithmByToken.clear();
            tokenByArgument.clear();
        }
    }
}
