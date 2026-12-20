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
package com.ibm.engine.language.go;

import com.ibm.engine.detection.IBaseMethodVisitor;
import com.ibm.engine.detection.IDetectionEngine;
import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.detection.TraceSymbol;
import com.ibm.engine.language.go.tree.CompositeLiteralWithBlockTree;
import com.ibm.engine.language.go.tree.FunctionInvocationWIthIdentifiersTree;
import com.ibm.engine.language.go.tree.IdentifierWithBlockTree;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import javax.annotation.Nonnull;
import org.sonar.go.impl.BlockTreeImpl;
import org.sonar.go.symbols.Symbol;
import org.sonar.go.utils.ExpressionUtils;
import org.sonar.plugins.go.api.AssignmentExpressionTree;
import org.sonar.plugins.go.api.BlockTree;
import org.sonar.plugins.go.api.CompositeLiteralTree;
import org.sonar.plugins.go.api.ExpressionStatementTree;
import org.sonar.plugins.go.api.FunctionInvocationTree;
import org.sonar.plugins.go.api.IdentifierTree;
import org.sonar.plugins.go.api.LeftRightHandSideTree;
import org.sonar.plugins.go.api.MemberSelectTree;
import org.sonar.plugins.go.api.ReturnTree;
import org.sonar.plugins.go.api.TopLevelTree;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.VariableDeclarationTree;

public final class GoBaseMethodVisitor implements IBaseMethodVisitor<Tree> {
    @Nonnull private final TraceSymbol<Symbol> traceSymbol;
    @Nonnull private final IDetectionEngine<Tree, Symbol> detectionEngine;

    public GoBaseMethodVisitor(
            @Nonnull TraceSymbol<Symbol> traceSymbol,
            @Nonnull IDetectionEngine<Tree, Symbol> detectionEngine) {
        this.traceSymbol = traceSymbol;
        this.detectionEngine = detectionEngine;
    }

    @Override
    public void visitMethodDefinition(@Nonnull Tree method) {
        if (method instanceof BlockTree || method instanceof IdentifierWithBlockTree) {
            detectionEngine.run(traceSymbol, method);
        }
    }

    @Override
    public void visitReceiverCalls(@Nonnull Tree method, @Nonnull Tree receiver) {
        if (!(receiver instanceof FunctionInvocationWIthIdentifiersTree source)) {
            return;
        }
        if (traceSymbol.is(TraceSymbol.State.NO_SYMBOL)) {
            for (var call = source.nextCall(); call != null; call = call.nextCall()) {
                detectionEngine.run(call);
            }
        } else if (method instanceof BlockTree block
                && detectionEngine.isInitForVariable(source, traceSymbol)) {
            visitBlock(
                    block,
                    candidate -> {
                        if (detectionEngine.isInvocationOnVariable(candidate, traceSymbol)) {
                            detectionEngine.run(candidate);
                        }
                    });
        }
    }

    /** Visit each call in its own right, keeping the statement's results on the outer call only. */
    public static void visitBlock(@Nonnull BlockTree block, @Nonnull Consumer<Tree> visit) {
        for (Tree statement : block.statementOrExpressions()) {
            if (statement instanceof VariableDeclarationTree declaration) {
                var values = declaration.initializers();
                var targets = declaration.identifiers();
                for (int i = 0; i < values.size(); i++) {
                    var assigned =
                            values.size() == targets.size() ? List.of(targets.get(i)) : targets;
                    visitExpression(values.get(i), assigned, block, visit);
                }
            } else if (statement instanceof AssignmentExpressionTree assignment) {
                List<IdentifierTree> assigned =
                        switch (assignment.leftHandSide()) {
                            case IdentifierTree id -> List.of(id);
                            case LeftRightHandSideTree tuple -> tuple.extractIdentifiers();
                            default -> List.of();
                        };
                visitExpression(assignment.statementOrExpression(), assigned, block, visit);
            } else if (statement instanceof ExpressionStatementTree expression) {
                visitExpression(expression.expression(), List.of(), block, visit);
            } else if (statement instanceof ReturnTree returned) {
                for (Tree expression : returned.expressions()) {
                    visitExpression(expression, List.of(), block, visit);
                }
            }
        }
    }

    private static void visitExpression(
            @Nonnull Tree value,
            @Nonnull List<IdentifierTree> assigned,
            @Nonnull BlockTree block,
            @Nonnull Consumer<Tree> visit) {
        if (ExpressionUtils.skipParentheses(value) instanceof FunctionInvocationTree call) {
            visitChain(new FunctionInvocationWIthIdentifiersTree(call, assigned, block), visit);
        }
    }

    /** Visit nested literals even under address-of, call arguments and other struct fields. */
    public static void visitLiterals(
            @Nonnull Tree scope,
            @Nonnull Set<String> typeNames,
            @Nonnull Consumer<CompositeLiteralWithBlockTree> visit) {
        List<CompositeLiteralTree> literals = new ArrayList<>();
        collectLiterals(scope, typeNames, literals);
        if (literals.isEmpty()) {
            return;
        }
        BlockTree block;
        Map<CompositeLiteralTree, Map<String, Tree>> fields;
        if (scope instanceof TopLevelTree file) {
            // Package initializers have no enclosing function block.
            block = new BlockTreeImpl(file.metaData(), file.declarations());
            fields = Map.of();
        } else if (scope instanceof BlockTree local) {
            block = local;
            fields = GoStructTrace.fieldsAtBlockEnd(block);
        } else {
            return;
        }
        for (var literal : literals) {
            var settings = fields.get(literal);
            visit.accept(
                    settings == null
                            ? new CompositeLiteralWithBlockTree(literal, List.of(), block)
                            : new CompositeLiteralWithBlockTree(
                                    literal, List.of(), block, settings));
        }
    }

    private static void collectLiterals(
            Tree scope, Set<String> typeNames, List<CompositeLiteralTree> literals) {
        for (Tree child : scope.children()) {
            if (child instanceof BlockTree) {
                // Sonar visits each nested block separately, with its own local bindings.
                continue;
            }
            if (child instanceof CompositeLiteralTree literal) {
                // Skip field tracing in unrelated blocks. The rule still checks the full import
                // path.
                Tree type =
                        literal.type() instanceof MemberSelectTree member
                                ? member.identifier()
                                : literal.type();
                if (type instanceof IdentifierTree id
                        && (typeNames.contains(id.name())
                                || typeNames.contains(MethodMatcher.ANY))) {
                    literals.add(literal);
                }
            }
            collectLiterals(child, typeNames, literals);
        }
    }

    private static void visitChain(
            @Nonnull FunctionInvocationWIthIdentifiersTree call, @Nonnull Consumer<Tree> visit) {
        if (call.memberSelect() instanceof MemberSelectTree member
                && ExpressionUtils.skipParentheses(member.expression())
                        instanceof FunctionInvocationTree receiver) {
            visitChain(
                    new FunctionInvocationWIthIdentifiersTree(
                            receiver, List.of(), call.blockTree(), call),
                    visit);
        }
        visit.accept(call);
    }
}
