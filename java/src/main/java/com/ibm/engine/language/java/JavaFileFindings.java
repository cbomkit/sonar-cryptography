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
package com.ibm.engine.language.java;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Finding;
import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.factory.IActionFactory;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.MethodDetectionRule;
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

/** Resolves opt-in receiver values per check and file, forwarding ordinary findings immediately. */
public final class JavaFileFindings
        implements Consumer<Finding<JavaCheck, Tree, Symbol, JavaFileScannerContext>> {
    private final Consumer<Finding<JavaCheck, Tree, Symbol, JavaFileScannerContext>> report;
    private final Map<JavaReceiverValue, Evidence> evidence = new IdentityHashMap<>();
    private final List<Runnable> pending = new ArrayList<>();

    public JavaFileFindings(
            @Nonnull Consumer<Finding<JavaCheck, Tree, Symbol, JavaFileScannerContext>> report) {
        this.report = report;
    }

    @Override
    public void accept(@Nonnull Finding<JavaCheck, Tree, Symbol, JavaFileScannerContext> finding) {
        var store = finding.detectionStore();
        IActionFactory<Tree> factory =
                switch (store.getDetectionRule()) {
                    case DetectionRule<Tree> rule -> rule.actionFactory();
                    case MethodDetectionRule<Tree> rule -> rule.actionFactory();
                    default -> null;
                };
        if (factory instanceof JavaReceiverValue.Source source) {
            forDeclaration(source.declaration).recordSource(store, source.index);
        } else if (factory instanceof JavaReceiverValue.Use use) {
            forDeclaration(use.declaration).recordUse(finding.getMarkerTree());
        } else if (factory instanceof JavaReceiverValue.Producer producer) {
            pending.add(() -> reportProducer(finding, producer.declaration));
        } else {
            report.accept(finding);
        }
    }

    private Evidence forDeclaration(JavaReceiverValue declaration) {
        return evidence.computeIfAbsent(declaration, ignored -> new Evidence());
    }

    private void reportProducer(
            Finding<JavaCheck, Tree, Symbol, JavaFileScannerContext> finding,
            JavaReceiverValue declaration) {
        Tree location = finding.getMarkerTree();
        forDeclaration(declaration)
                .valueFor(location)
                .flatMap(value -> declaration.factory.apply(new ResolvedValue<>(value, location)))
                .ifPresent(finding.detectionStore()::attachValue);
        report.accept(finding);
    }

    /** A producer may precede any of its uses. Resolve it before releasing the file's trees. */
    public void finish() {
        try {
            pending.forEach(Runnable::run);
        } finally {
            pending.clear();
            evidence.clear();
        }
    }

    private static final class Evidence {
        private final Map<Tree, String> valueByReceiver = new IdentityHashMap<>();
        private final Map<Tree, Tree> receiverByArgument = new IdentityHashMap<>();

        void recordSource(
                DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> store, int index) {
            List<IValue<Tree>> values = new ArrayList<>();
            store.detectionValuesForEachParameter((id, captured) -> {
                if (id == index) {
                    values.addAll(captured);
                }
            });
            for (var child : store.getChildrenForParameterWithId(index).orElse(List.of())) {
                values.addAll(child.getDetectionValues());
            }
            if (values.size() == 1) {
                var receiver = store.getActionValue().orElseThrow().getLocation();
                valueByReceiver.put(receiver, values.getFirst().asString());
            }
        }

        void recordUse(Tree tree) {
            if (tree instanceof MethodInvocationTree call
                    && call.methodSelect() instanceof MemberSelectExpressionTree select
                    && !call.methodSymbol().isStatic()
                    && call.arguments().size() == 1) {
                JavaArgumentTrace.resolveLocal(select.expression())
                        .ifPresent(receiver ->
                                receiverByArgument.put(call.arguments().getFirst(), receiver));
            }
        }

        private Optional<String> valueFor(Tree producer) {
            Tree expression = JavaTreeUtils.skipEnclosingCastsAndParentheses(producer);
            if (!(expression.parent() instanceof VariableTree local)) {
                return Optional.ofNullable(valueByReceiver.get(receiverByArgument.get(expression)));
            }
            if (!local.symbol().isLocalVariable()) {
                return Optional.empty();
            }
            String agreed = null;
            for (var use : local.symbol().usages()) {
                Tree argument = JavaTreeUtils.skipEnclosingCastsAndParentheses(use);
                String current = valueByReceiver.get(receiverByArgument.get(argument));
                // Assignments and escapes are also usages, but have no associated receiver.
                if (current == null || (agreed != null && !agreed.equals(current))) {
                    return Optional.empty();
                }
                agreed = current;
            }
            return Optional.ofNullable(agreed);
        }
    }
}
