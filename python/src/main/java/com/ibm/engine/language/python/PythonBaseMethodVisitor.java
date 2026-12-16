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
package com.ibm.engine.language.python;

import com.ibm.engine.detection.IBaseMethodVisitor;
import com.ibm.engine.detection.IDetectionEngine;
import com.ibm.engine.detection.TraceSymbol;
import java.util.function.Consumer;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.symbols.Usage;
import org.sonar.plugins.python.api.tree.*;

public class PythonBaseMethodVisitor extends BaseTreeVisitor implements IBaseMethodVisitor<Tree> {

    @Nonnull private final TraceSymbol<Symbol> traceSymbol;
    @Nonnull private final IDetectionEngine<Tree, Symbol> detectionEngine;

    public PythonBaseMethodVisitor(
            @Nonnull TraceSymbol<Symbol> traceSymbol,
            @Nonnull IDetectionEngine<Tree, Symbol> detectionEngine) {
        this.traceSymbol = traceSymbol;
        this.detectionEngine = detectionEngine;
    }

    @Override
    public void visitMethodDefinition(@Nonnull Tree method) {
        if (!traceSymbol.is(TraceSymbol.State.DIFFERENT)
                && (method instanceof FunctionDef || method instanceof FileInput)) {
            method.accept(this);
        }
    }

    @Override
    public void visitReceiverCalls(@Nonnull Tree method, @Nonnull Tree receiver) {
        if (receiver instanceof PythonArgumentTree argument
                && detectionEngine instanceof PythonDetectionEngine python
                && python.detectAttribute(argument)) {
            return;
        }
        if (!(PythonArgumentTree.unwrap(receiver) instanceof CallExpression source)) {
            return;
        }
        visitUses(
                source,
                traceSymbol.getSymbol(),
                use -> {
                    visitChain(use);
                    // PyCA generates key bytes separately from the cipher: C(C.generate_key()).
                    PythonExpressionResolver.cipherForKey(source, use).ifPresent(this::visitCipher);
                });
    }

    private void visitCipher(@Nonnull CallExpression cipher) {
        visitUses(
                cipher,
                assignedSymbol(cipher),
                instance -> {
                    visitChain(instance);
                    PythonExpressionResolver.multiFernetFor(instance)
                            .ifPresent(multi ->
                                    visitUses(multi, assignedSymbol(multi), this::visitChain));
                });
    }

    @Nullable private Symbol assignedSymbol(@Nonnull Expression expression) {
        return detectionEngine
                .getAssignedSymbol(expression)
                .map(TraceSymbol::getSymbol)
                .orElse(null);
    }

    private void visitUses(
            @Nonnull CallExpression source,
            @Nullable Symbol symbol,
            @Nonnull Consumer<Expression> visit) {
        visit.accept(PythonExpressionResolver.skipEnclosingParentheses(source));
        if (symbol == null) {
            return;
        }
        for (Usage usage : symbol.usages()) {
            if (usage.kind() == Usage.Kind.OTHER
                    && usage.tree() instanceof Name name
                    && PythonExpressionResolver.traceVariable(name).orElse(null) == source) {
                visit.accept(PythonExpressionResolver.skipEnclosingParentheses(name));
            }
        }
    }

    private void visitChain(@Nonnull Expression receiver) {
        Expression current = receiver;
        while (current.parent() instanceof QualifiedExpression member
                && member.qualifier() == current
                && member.parent() instanceof CallExpression call
                && call.callee() == member) {
            detectionEngine.run(call);
            current = PythonExpressionResolver.skipEnclosingParentheses(call);
        }
    }

    @Override
    public void visitCallExpression(@Nonnull CallExpression tree) {
        detectionEngine.run(traceSymbol, tree);
        super.visitCallExpression(tree);
    }
}
