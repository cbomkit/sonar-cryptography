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
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.semantic.Type;
import org.sonar.plugins.java.api.tree.AssignmentExpressionTree;
import org.sonar.plugins.java.api.tree.ExpressionTree;
import org.sonar.plugins.java.api.tree.IdentifierTree;
import org.sonar.plugins.java.api.tree.MemberSelectExpressionTree;
import org.sonar.plugins.java.api.tree.MethodInvocationTree;
import org.sonar.plugins.java.api.tree.MethodReferenceTree;
import org.sonar.plugins.java.api.tree.MethodTree;
import org.sonar.plugins.java.api.tree.ParenthesizedTree;
import org.sonar.plugins.java.api.tree.Tree;
import org.sonar.plugins.java.api.tree.TypeCastTree;
import org.sonar.plugins.java.api.tree.TypeTree;
import org.sonar.plugins.java.api.tree.VariableTree;

/**
 * Tree helpers built solely on the public sonar-java API ({@code org.sonar.plugins.java.api}).
 *
 * <p>Internal sonar-java classes ({@code org.sonar.java.*}) are not exported to other plugins'
 * classloaders, so the engine must not reference them.
 */
final class JavaTreeUtils {

    private JavaTreeUtils() {
        // utility class
    }

    /** SonarJava resolves static constants but leaves local initializers to the caller. */
    @Nonnull
    static Optional<Object> constantValue(@Nonnull ExpressionTree expression) {
        if (expression instanceof IdentifierTree identifier
                && identifier.symbol() instanceof Symbol.VariableSymbol variable
                && variable.isLocalVariable()
                && (variable.isFinal() || variable.isEffectivelyFinal())) {
            return Optional.ofNullable(variable.declaration())
                    .map(VariableTree::initializer)
                    .flatMap(ExpressionTree::asConstant);
        }
        return expression.asConstant();
    }

    /** Returns the identifier naming the invoked method, e.g. {@code foo} in {@code a.b.foo()}. */
    @Nonnull
    static IdentifierTree methodName(@Nonnull MethodInvocationTree invocation) {
        final ExpressionTree select = invocation.methodSelect();
        if (select instanceof MemberSelectExpressionTree memberSelect) {
            return memberSelect.identifier();
        }
        return (IdentifierTree) select;
    }

    /** The call made directly on this receiver, ignoring casts and parentheses. */
    @Nullable static MethodInvocationTree invocationOn(@Nonnull Tree receiver) {
        Tree current = skipEnclosingCastsAndParentheses(receiver);
        if (current.parent() instanceof MemberSelectExpressionTree select
                && select.expression() == current
                && select.parent() instanceof MethodInvocationTree invocation
                && invocation.methodSelect() == select) {
            return invocation;
        }
        return null;
    }

    /** {@code Type::new}, but not {@code Type::method}. */
    static boolean isConstructorReference(@Nonnull Tree tree) {
        return tree instanceof MethodReferenceTree reference
                && "new".equals(reference.method().name());
    }

    /** The type a constructor reference names, as an expression or, if generic, as a type. */
    @Nonnull
    static Optional<Type> typeOf(@Nonnull Tree tree) {
        if (tree instanceof ExpressionTree expression) {
            return Optional.of(expression.symbolType());
        }
        return tree instanceof TypeTree type ? Optional.of(type.symbolType()) : Optional.empty();
    }

    /** Returns the closest enclosing method or constructor, or {@code null} if there is none. */
    @Nullable static MethodTree getEnclosingMethod(@Nonnull Tree tree) {
        Tree current = tree.parent();
        while (current != null && !current.is(Tree.Kind.METHOD, Tree.Kind.CONSTRUCTOR)) {
            current = current.parent();
        }
        return (MethodTree) current;
    }

    /**
     * Returns the symbol the expression is assigned to, if its parent is an assignment ({@code x =
     * expr}, {@code this.x = expr}) or a variable declaration ({@code T x = expr}).
     */
    @Nonnull
    static Optional<Symbol> getAssignedSymbol(@Nonnull ExpressionTree expression) {
        // Resolve the destination of a write or the symbol introduced by a declaration.
        final Tree parent = skipEnclosingCastsAndParentheses(expression).parent();
        if (parent instanceof AssignmentExpressionTree assignment
                && parent.is(Tree.Kind.ASSIGNMENT)) {
            return extractIdentifierSymbol(assignment.variable());
        }
        if (parent instanceof VariableTree variable) {
            return Optional.of(variable.simpleName().symbol());
        }
        return Optional.empty();
    }

    /** Casts and parentheses preserve the receiver's identity, including on assignment. */
    @Nonnull
    static Tree skipEnclosingCastsAndParentheses(@Nonnull Tree expression) {
        Tree current = expression;
        Tree parent = current.parent();
        while (parent instanceof ParenthesizedTree || parent instanceof TypeCastTree) {
            current = parent;
            parent = current.parent();
        }
        return current;
    }

    /**
     * Returns the symbol of a plain identifier ({@code x}) or of a field accessed through {@code
     * this} / {@code super} ({@code this.x}), ignoring surrounding parentheses.
     */
    @Nonnull
    static Optional<Symbol> extractIdentifierSymbol(@Nonnull ExpressionTree expression) {
        // Parentheses preserve the identity of the assigned variable.
        final ExpressionTree tree = skipParentheses(expression);
        if (tree instanceof IdentifierTree identifier) {
            return Optional.of(identifier.symbol());
        }
        if (tree instanceof MemberSelectExpressionTree memberSelect
                && isSelectOnThisOrSuper(memberSelect)) {
            return Optional.of(memberSelect.identifier().symbol());
        }
        return Optional.empty();
    }

    /** Strips any number of enclosing parentheses from the expression. */
    @Nonnull
    private static ExpressionTree skipParentheses(@Nonnull ExpressionTree expression) {
        ExpressionTree current = expression;
        while (current instanceof ParenthesizedTree parenthesized) {
            current = parenthesized.expression();
        }
        return current;
    }

    private static boolean isSelectOnThisOrSuper(@Nonnull MemberSelectExpressionTree select) {
        if (select.expression() instanceof IdentifierTree owner) {
            final String name = owner.name();
            return "this".equalsIgnoreCase(name) || "super".equalsIgnoreCase(name);
        }
        return false;
    }
}
