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

import com.ibm.engine.detection.ResolvedValue;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.GenericTokenType;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.cxx.parser.CxxGrammarImpl;
import org.sonar.cxx.parser.CxxKeyword;
import org.sonar.cxx.parser.CxxPunctuator;
import org.sonar.cxx.squidbridge.api.AstNodeSymbolExtension;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.utils.CxxConstantUtils;

/**
 * Resolves the constant values an expression can have within its file.
 *
 * <p>Literals and constant expressions are evaluated by sonar-cxx's {@link CxxConstantUtils}. A
 * local or global variable has the values it is initialized with and plainly assigned, as the Java
 * and Python adapters resolve them.
 *
 * <p>Nothing else has a value. A variable that may change in another way has none: one that is
 * compound assigned ({@code x += 1}), incremented, or whose address is taken ({@code &x}), and an
 * array whose elements are not {@code const}. Neither has a parameter: values passed by callers are
 * not followed. sonar-cxx reads headers only when the project configures them, so a macro defined
 * in a header that is not read is a name without a symbol and has no value either. Parentheses and
 * casts around a variable are not looked through yet.
 */
final class CxxSemantic {

    /** Bounds the chain of variables assigned from one another that is followed. */
    private static final int MAX_DEPTH = 16;

    private CxxSemantic() {
        // utility class
    }

    @Nonnull
    static <O> List<ResolvedValue<O, AstNode>> resolveValues(
            @Nonnull Class<O> clazz, @Nonnull AstNode expression) {
        return resolve(clazz, expression, new HashSet<>(), 0);
    }

    /**
     * The node a single-child grammar rule wraps, e.g. the identifier of an argument {@code name}.
     */
    @Nonnull
    static AstNode unwrap(@Nonnull AstNode expression) {
        AstNode node = expression;
        while (node.getNumberOfChildren() == 1) {
            node = node.getFirstChild();
        }
        return node;
    }

    @Nonnull
    private static <O> List<ResolvedValue<O, AstNode>> resolve(
            @Nonnull Class<O> clazz,
            @Nonnull AstNode expression,
            @Nonnull Set<Symbol> visited,
            int depth) {
        if (depth > MAX_DEPTH) {
            return List.of();
        }
        final AstNode node = unwrap(expression);
        if (node.is(GenericTokenType.IDENTIFIER)
                && AstNodeSymbolExtension.getSymbol(node) instanceof Symbol.VariableSymbol variable
                && !variable.isUnknown()) {
            return valuesOfVariable(clazz, variable, visited, depth);
        }
        return castValue(clazz, CxxConstantUtils.resolveAsConstant(node))
                .map(value -> List.of(new ResolvedValue<>(value, expression)))
                .orElse(List.of());
    }

    /**
     * The values a variable is initialized with and plainly assigned. A variable reached again
     * through another assignment adds no value.
     */
    @Nonnull
    private static <O> List<ResolvedValue<O, AstNode>> valuesOfVariable(
            @Nonnull Class<O> clazz,
            @Nonnull Symbol.VariableSymbol variable,
            @Nonnull Set<Symbol> visited,
            int depth) {
        if (variable.isParameter()
                || variable.isField()
                || isWritableArray(variable)
                || !visited.add(variable)) {
            return List.of();
        }
        final List<AstNode> assignedValues = new ArrayList<>();
        initializerValue(variable).ifPresent(assignedValues::add);
        for (Symbol.Usage usage : variable.usages()) {
            final AstNode occurrence = usage.node();
            if (occurrence == null) {
                continue;
            }
            if (usage.kind() == Symbol.Usage.UsageKind.READ_WRITE || mayBeChangedAt(occurrence)) {
                return List.of();
            }
            if (usage.kind() == Symbol.Usage.UsageKind.WRITE) {
                final AstNode assignment =
                        occurrence.getFirstAncestor(CxxGrammarImpl.assignmentExpression);
                if (assignment == null) {
                    return List.of();
                }
                assignedValues.add(assignment.getLastChild());
            }
        }

        final Set<ResolvedValue<O, AstNode>> values = new LinkedHashSet<>();
        for (AstNode assignedValue : assignedValues) {
            values.addAll(resolve(clazz, assignedValue, visited, depth + 1));
        }
        return List.copyOf(values);
    }

    /**
     * Whether a variable may be changed at an occurrence that sonar-cxx counts as read: its address
     * is taken, e.g. by a call given {@code &x} to write it, or it is incremented or decremented.
     */
    private static boolean mayBeChangedAt(@Nonnull AstNode occurrence) {
        final AstNode parent = occurrence.getParent();
        final AstNode previous = occurrence.getPreviousSibling();
        final AstNode next = occurrence.getNextSibling();
        if (parent == null) {
            return false;
        }
        if (parent.is(CxxGrammarImpl.unaryExpression) && previous != null) {
            final String operator = previous.getTokenValue();
            return "&".equals(operator) || "++".equals(operator) || "--".equals(operator);
        }
        return parent.is(CxxGrammarImpl.postfixExpression)
                && next != null
                && next.is(CxxPunctuator.INCR, CxxPunctuator.DECR);
    }

    /**
     * Whether a variable is an array whose elements are not {@code const}, which any function it is
     * given to may write.
     */
    private static boolean isWritableArray(@Nonnull Symbol.VariableSymbol variable) {
        final AstNode declaratorId = variable.declaration();
        final AstNode declarator = declaratorId == null ? null : declaratorId.getParent();
        if (declarator == null || !declarator.hasDirectChildren(CxxPunctuator.SQBR_LEFT)) {
            return false;
        }
        final AstNode declaration = declarator.getFirstAncestor(CxxGrammarImpl.simpleDeclaration);
        final AstNode specifiers =
                declaration == null
                        ? null
                        : declaration.getFirstChild(
                                CxxGrammarImpl.declSpecifierSeq, CxxGrammarImpl.declSpecifier);
        return specifiers == null || !specifiers.hasDescendant(CxxKeyword.CONST);
    }

    /**
     * The value of {@code = value} in a variable's declaration. sonar-cxx records the initializer
     * of a declaration, or the assignment of a pointer declaration it reads as an expression
     * ({@code T *x = value;}); in both the value is the last child. A constructor-style
     * initializer, {@code T x(value)}, is not read.
     */
    @Nonnull
    private static Optional<AstNode> initializerValue(@Nonnull Symbol.VariableSymbol variable) {
        final AstNode initializer = variable.initializer();
        if (initializer == null || initializer.getNumberOfChildren() < 2) {
            return Optional.empty();
        }
        final AstNode value = initializer.getLastChild();
        return value.is(CxxPunctuator.BR_RIGHT) ? Optional.empty() : Optional.of(value);
    }

    @Nonnull
    private static <O> Optional<O> castValue(@Nonnull Class<O> clazz, @Nullable Object value) {
        if (value == null) {
            return Optional.empty();
        }
        if (clazz.isInstance(value)) {
            return Optional.of(clazz.cast(value));
        }
        if (clazz == String.class) {
            return Optional.of(clazz.cast(value.toString()));
        }
        return Optional.empty();
    }
}
