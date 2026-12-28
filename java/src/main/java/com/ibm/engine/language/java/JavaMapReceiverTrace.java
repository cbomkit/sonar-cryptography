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

import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.location.Position;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.semantic.Type;
import org.sonar.plugins.java.api.tree.Arguments;
import org.sonar.plugins.java.api.tree.BlockTree;
import org.sonar.plugins.java.api.tree.ExpressionStatementTree;
import org.sonar.plugins.java.api.tree.ExpressionTree;
import org.sonar.plugins.java.api.tree.IdentifierTree;
import org.sonar.plugins.java.api.tree.MemberSelectExpressionTree;
import org.sonar.plugins.java.api.tree.MethodInvocationTree;
import org.sonar.plugins.java.api.tree.NewClassTree;
import org.sonar.plugins.java.api.tree.Tree;
import org.sonar.plugins.java.api.tree.VariableTree;

/** Follows {@code map.put(key, receiver)} to subsequent {@code map.get(key)} in one block. */
final class JavaMapReceiverTrace {
    // These implementations compare keys by equality, without a custom comparator.
    private static final Set<String> MAP_TYPES =
            Set.of(
                    "java.util.HashMap",
                    "java.util.LinkedHashMap",
                    "java.util.concurrent.ConcurrentHashMap");

    private JavaMapReceiverTrace() {}

    static void visitLookups(
            @Nonnull Tree receiver, @Nonnull Consumer<MethodInvocationTree> visit) {
        // Only the value argument of an unconditional put establishes a mapping.
        Tree value = JavaTreeUtils.skipEnclosingCastsAndParentheses(receiver);
        if (!(value.parent() instanceof Arguments args)
                || args.size() != 2
                || args.get(1) != value
                || !(args.parent() instanceof MethodInvocationTree put)
                || !(put.methodSelect() instanceof MemberSelectExpressionTree select)
                || !select.identifier().name().equals("put")) {
            return;
        }

        // Start with a fresh local map so every possible alias is visible in its usages.
        Symbol map = JavaTreeUtils.extractIdentifierSymbol(select.expression()).orElse(null);
        if (map == null
                || !(map.declaration() instanceof VariableTree declaration)
                || !(declaration.parent() instanceof BlockTree block)
                || !(declaration.initializer() instanceof NewClassTree initializer)
                || !MAP_TYPES.contains(initializer.symbolType().fullyQualifiedName())) {
            return;
        }
        if (!(put.parent() instanceof ExpressionStatementTree statement)
                || statement.parent() != block) {
            return;
        }

        // Unknown keys cannot establish identity, even when spelled the same way.
        constantKey(args.getFirst()).ifPresent(key -> visitLookups(map, block, put, key, visit));
    }

    private static void visitLookups(
            Symbol map,
            BlockTree block,
            MethodInvocationTree put,
            Object key,
            Consumer<MethodInvocationTree> visit) {
        // A reassignment, alias or deferred write can hide a change even before this put.
        Position stored = Position.endOf(put);
        for (IdentifierTree use :
                map.usages().stream().sorted(Position.TREE_START_POSITION_COMPARATOR).toList()) {
            MethodInvocationTree call = JavaTreeUtils.invocationOn(use);
            if (call == null || !inBlock(call, block)) {
                return;
            }

            // Visit reads until the first write that could replace or remove this entry.
            boolean afterPut = Position.startOf(use).isAfter(stored);
            Arguments args = call.arguments();
            switch (JavaTreeUtils.methodName(call).name()) {
                case "get" -> {
                    if (afterPut
                            && args.size() == 1
                            && constantKey(args.getFirst()).filter(key::equals).isPresent()) {
                        visit.accept(call);
                    }
                }
                case "put", "remove", "clear" -> {
                    if (afterPut && mayChangeEntry(args, key)) {
                        return;
                    }
                }
                case "size", "isEmpty", "containsKey", "containsValue" -> {
                    // These queries neither change the map nor expose a mutable view.
                }
                default -> {
                    return;
                }
            }
        }
    }

    private static boolean mayChangeEntry(Arguments args, Object key) {
        // clear() and a write with an unknown key can affect any entry.
        return args.isEmpty() || constantKey(args.getFirst()).map(key::equals).orElse(true);
    }

    private static boolean inBlock(Tree call, BlockTree block) {
        // A deferred lambda or nested statement may run after the entry has changed.
        Tree current = call.parent();
        while (current instanceof ExpressionTree && !current.is(Tree.Kind.LAMBDA_EXPRESSION)) {
            current = current.parent();
        }
        return current != null
                && current.parent() == block
                && current.is(
                        Tree.Kind.EXPRESSION_STATEMENT,
                        Tree.Kind.VARIABLE,
                        Tree.Kind.RETURN_STATEMENT);
    }

    private static Optional<Object> constantKey(ExpressionTree key) {
        // SonarJava resolves static constants but leaves local constants to the caller.
        Optional<Object> constant;
        if (key instanceof IdentifierTree identifier
                && identifier.symbol() instanceof Symbol.VariableSymbol variable
                && variable.isLocalVariable()
                && (variable.isFinal() || variable.isEffectivelyFinal())) {
            constant =
                    Optional.ofNullable(variable.declaration())
                            .map(VariableTree::initializer)
                            .flatMap(ExpressionTree::asConstant);
        } else {
            constant = key.asConstant();
        }

        // In "long key = 1", the initializer is an Integer but the map receives a Long.
        Type type = key.symbolType();
        Type boxed = type.isPrimitive() ? type.primitiveWrapperType() : type;
        return constant.filter(value -> boxed != null && boxed.is(value.getClass().getName()));
    }
}
