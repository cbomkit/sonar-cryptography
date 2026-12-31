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

import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.AssignmentExpressionTree;
import org.sonar.plugins.java.api.tree.ExpressionStatementTree;
import org.sonar.plugins.java.api.tree.ExpressionTree;
import org.sonar.plugins.java.api.tree.IdentifierTree;
import org.sonar.plugins.java.api.tree.MemberSelectExpressionTree;
import org.sonar.plugins.java.api.tree.MethodInvocationTree;
import org.sonar.plugins.java.api.tree.MethodTree;
import org.sonar.plugins.java.api.tree.NewArrayTree;
import org.sonar.plugins.java.api.tree.NewClassTree;
import org.sonar.plugins.java.api.tree.ParenthesizedTree;
import org.sonar.plugins.java.api.tree.Tree;
import org.sonar.plugins.java.api.tree.TypeCastTree;
import org.sonar.plugins.java.api.tree.VariableTree;

/** Traces a Java argument to the call that produced it. */
public final class JavaArgumentTrace {
    // Bounds a chain of locals and builder calls; real chains are far shorter.
    private static final int MAX_DEPTH = 64;

    private JavaArgumentTrace() {}

    /** A size rule can take either the array itself or an explicit array.length. */
    @Nullable static ExpressionTree byteArrayForSize(@Nonnull ExpressionTree argument) {
        if (argument instanceof MemberSelectExpressionTree select
                && select.identifier().name().equals("length")
                && select.expression().symbolType().is("byte[]")) {
            return select.expression();
        }
        return argument.symbolType().is("byte[]") ? argument : null;
    }

    /**
     * Find what determines the byte count: a dimension, a string converted to bytes, or a parameter
     * or helper call that can be resolved in another scope.
     */
    @Nullable static ExpressionTree byteArraySizeSource(@Nonnull ExpressionTree array) {
        ExpressionTree current = array;
        for (int depth = 0; depth < MAX_DEPTH; depth++) {
            // Read each alias where it was copied, even if the same local appears again.
            current = skipParenthesesAndCasts(current);
            if (current instanceof MemberSelectExpressionTree field) {
                current = field.identifier();
            }
            if (current instanceof IdentifierTree read) {
                current = arrayValueAt(read);
                if (current == null || current == read) {
                    return current;
                }
                continue;
            }

            // Only a clone preserves its receiver's length. Other calls produce their own bytes.
            if (current instanceof MethodInvocationTree call
                    && call.methodSelect() instanceof MemberSelectExpressionTree select) {
                ExpressionTree receiver = select.expression();
                if (receiver.symbolType().is("byte[]")
                        && select.identifier().name().equals("clone")) {
                    current = receiver;
                    continue;
                }
                if (receiver.symbolType().is("java.lang.String")
                        && select.identifier().name().equals("getBytes")) {
                    return receiver;
                }
            }

            // Both allocations and copies may take their length from another array.
            ExpressionTree length;
            if (current instanceof NewArrayTree allocation && allocation.dimensions().size() == 1) {
                length = allocation.dimensions().getFirst().expression();
            } else if (current instanceof MethodInvocationTree call && isByteArrayCopy(call)) {
                length = call.arguments().get(1);
            } else {
                return current;
            }
            if (length == null) {
                return null;
            }
            current = byteArrayForSize(length);
            if (current == null) {
                return length;
            }
        }
        return null;
    }

    @Nullable private static ExpressionTree arrayValueAt(IdentifierTree read) {
        // Only a final field has a stable initializer outside this method.
        Symbol symbol = read.symbol();
        if (!(symbol.declaration() instanceof VariableTree declaration)
                || !read.symbolType().is("byte[]")) {
            return null;
        }
        if (!symbol.isLocalVariable()) {
            return symbol.isFinal() ? declaration.initializer() : null;
        }

        // Preserve an incoming parameter for the caller hook unless it was reassigned.
        if (isReassigned(symbol)) {
            return JavaLocalAssignment.valueAt(read);
        }
        return declaration.parent() instanceof MethodTree ? read : declaration.initializer();
    }

    private static boolean isByteArrayCopy(MethodInvocationTree call) {
        Symbol.TypeSymbol owner = call.methodSymbol().enclosingClass();
        return owner != null
                && owner.type().is("java.util.Arrays")
                && "copyOf".equals(call.methodSymbol().name())
                && call.arguments().size() == 2
                && call.symbolType().is("byte[]");
    }

    /** Follow each local alias at the point where its value was copied. */
    @Nonnull
    static Optional<NewClassTree> constructor(@Nonnull IdentifierTree read) {
        ExpressionTree current = read;
        for (int depth = 0; depth < MAX_DEPTH; depth++) {
            // A field or an unknown producer cannot establish a local construction.
            current = skipParenthesesAndCasts(current);
            if (current instanceof NewClassTree constructor) {
                return Optional.of(constructor);
            }
            if (!(current instanceof IdentifierTree identifier)
                    || !identifier.symbol().isLocalVariable()) {
                return Optional.empty();
            }

            // Avoid building a control-flow graph for the usual single initializer.
            current =
                    initializer(identifier.symbol())
                            .orElseGet(() -> JavaLocalAssignment.valueAt(identifier));
            if (current == null) {
                return Optional.empty();
            }
        }
        return Optional.empty();
    }

    /**
     * Selects the call that produced an argument, following a builder of the exact {@code type}
     * from its {@code terminal} call back through the declared {@code steps} to the call that
     * created the builder. An argument that is not built is selected as it is, so the same rule
     * also matches a directly constructed object.
     *
     * <p>A local variable is followed to its initializer only if it is never assigned again. Each
     * use of a followed builder variable must call declared steps and may end with the terminal; a
     * step's result, which is the same builder, must not escape. Any other origin, such as a
     * parameter, a field, an undeclared step or a builder passed elsewhere, selects nothing.
     */
    @Nonnull
    public static Function<Tree, Optional<Tree>> builder(
            @Nonnull String type, @Nonnull String terminal, @Nonnull String... steps) {
        final BuilderChain chain = new BuilderChain(type, terminal, Set.of(steps));
        return argument ->
                argument instanceof ExpressionTree expression
                        ? chain.producer(expression)
                        : Optional.empty();
    }

    private record BuilderChain(
            @Nonnull String type, @Nonnull String terminal, @Nonnull Set<String> steps) {

        @Nonnull
        Optional<Tree> producer(@Nonnull ExpressionTree argument) {
            ExpressionTree current = argument;
            boolean built = false;
            for (int depth = 0; depth < MAX_DEPTH; depth++) {
                current = skipParenthesesAndCasts(current);
                if (current instanceof IdentifierTree identifier) {
                    if (isBuilder(identifier) && !hasOnlyDeclaredUses(identifier.symbol())) {
                        return Optional.empty();
                    }
                    final Optional<ExpressionTree> value = initializer(identifier.symbol());
                    if (value.isEmpty()) {
                        return Optional.empty();
                    }
                    current = value.get();
                } else if (current instanceof MethodInvocationTree call && isOnBuilder(call)) {
                    // The outermost call is the terminal; every call below it is a step.
                    final String name = JavaTreeUtils.methodName(call).name();
                    if (built ? !steps.contains(name) : !terminal.equals(name)) {
                        return Optional.empty();
                    }
                    built = true;
                    current = ((MemberSelectExpressionTree) call.methodSelect()).expression();
                } else if (current instanceof NewClassTree
                        || current instanceof MethodInvocationTree) {
                    return Optional.of(current);
                } else {
                    return Optional.empty();
                }
            }
            return Optional.empty();
        }

        private boolean isBuilder(@Nonnull ExpressionTree expression) {
            return expression.symbolType().is(type);
        }

        private boolean isOnBuilder(@Nonnull MethodInvocationTree call) {
            return call.methodSelect() instanceof MemberSelectExpressionTree select
                    && !call.methodSymbol().isStatic()
                    && isBuilder(select.expression());
        }

        private boolean hasOnlyDeclaredUses(@Nonnull Symbol builder) {
            return builder.usages().stream().allMatch(this::isDeclaredUse);
        }

        /** {@code b.step()...;} or {@code b.step()...terminal()}, with nothing else on b. */
        private boolean isDeclaredUse(@Nonnull Tree use) {
            Tree current = JavaTreeUtils.skipEnclosingCastsAndParentheses(use);
            for (int depth = 0; depth < MAX_DEPTH; depth++) {
                if (!(current.parent() instanceof MemberSelectExpressionTree select
                        && select.expression() == current
                        && select.parent() instanceof MethodInvocationTree call
                        && call.methodSelect() == select)) {
                    return false;
                }
                final String name = select.identifier().name();
                if (terminal.equals(name)) {
                    return true;
                }
                if (!steps.contains(name)) {
                    return false;
                }
                current = JavaTreeUtils.skipEnclosingCastsAndParentheses(call);
                if (current.parent() instanceof ExpressionStatementTree) {
                    return true;
                }
            }
            return false;
        }
    }

    @Nonnull
    private static Optional<ExpressionTree> initializer(@Nonnull Symbol symbol) {
        // Parameters, catch and loop variables have no initializer.
        if (!symbol.isVariableSymbol()
                || !symbol.isLocalVariable()
                || !(symbol.declaration() instanceof VariableTree declaration)
                || declaration.initializer() == null
                || isReassigned(symbol)) {
            return Optional.empty();
        }
        return Optional.of(declaration.initializer());
    }

    private static boolean isReassigned(@Nonnull Symbol symbol) {
        return symbol.usages().stream()
                .anyMatch(usage ->
                        JavaTreeUtils.skipEnclosingCastsAndParentheses(usage).parent()
                                        instanceof AssignmentExpressionTree assignment
                                && JavaTreeUtils.extractIdentifierSymbol(assignment.variable())
                                        .filter(symbol::equals)
                                        .isPresent());
    }

    @Nonnull
    static ExpressionTree skipParenthesesAndCasts(@Nonnull ExpressionTree expression) {
        ExpressionTree current = expression;
        while (true) {
            if (current instanceof ParenthesizedTree parenthesized) {
                current = parenthesized.expression();
            } else if (current instanceof TypeCastTree cast) {
                current = cast.expression();
            } else {
                return current;
            }
        }
    }
}
