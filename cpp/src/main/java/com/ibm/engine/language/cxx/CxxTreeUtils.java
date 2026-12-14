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

import com.sonar.cxx.sslr.api.AstNode;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.cxx.parser.CxxGrammarImpl;
import org.sonar.cxx.parser.CxxKeyword;
import org.sonar.cxx.parser.CxxPunctuator;
import org.sonar.cxx.squidbridge.api.AstNodeSymbolExtension;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.utils.CxxAstNodeHelper;

/**
 * Tree helpers built on the syntax tree and symbols of sonar-cxx ({@code CxxAstNodeHelper} and
 * {@code AstNodeSymbolExtension}).
 */
final class CxxTreeUtils {

    private CxxTreeUtils() {
        // utility class
    }

    /**
     * Returns the name the invoked function is written with, e.g. {@code f} in {@code ::f()} and
     * {@code ns::f} in {@code ns::f()}.
     */
    @Nonnull
    static Optional<String> methodName(@Nonnull AstNode invocation) {
        final String name = CxxAstNodeHelper.getFunctionCallName(invocation);
        if (name == null) {
            return Optional.empty();
        }
        // A leading :: names the global scope.
        return Optional.of(name.startsWith("::") ? name.substring(2) : name);
    }

    /**
     * Returns whether the invocation calls a member, e.g. {@code obj.f()} or {@code ptr->f()}. Of a
     * chain such as {@code f(a)->g()}, which sonar-cxx reads as one expression, the last call is
     * the one checked.
     */
    static boolean isMemberInvocation(@Nonnull AstNode invocation) {
        final List<AstNode> children = invocation.getChildren();
        int open = children.size() - 1;
        while (open >= 0 && !children.get(open).is(CxxPunctuator.BR_LEFT)) {
            open--;
        }
        return open >= 2 && children.get(open - 2).is(CxxPunctuator.DOT, CxxPunctuator.ARROW);
    }

    /**
     * Returns the closest enclosing function, or the translation unit for a node outside any
     * function.
     */
    @Nullable static AstNode getEnclosingMethod(@Nonnull AstNode tree) {
        final AstNode function = CxxAstNodeHelper.getEnclosingFunction(tree);
        if (function != null) {
            return function;
        }
        return tree.getFirstAncestor(CxxGrammarImpl.translationUnit);
    }

    /**
     * Returns the symbol the expression is assigned to, if its direct parent is an assignment
     * ({@code x = expr}) or the initializer of a declaration ({@code T *x = expr}). An expression
     * stored elsewhere, e.g. in {@code ctx->md = expr}, has none.
     */
    @Nonnull
    static Optional<Symbol> getAssignedSymbol(@Nonnull AstNode expression) {
        // Resolve the destination of a write or the symbol introduced by a declaration.
        final AstNode parent = expression.getParent();
        if (parent == null || parent.getLastChild() != expression) {
            return Optional.empty();
        }
        if (parent.is(CxxGrammarImpl.assignmentExpression)) {
            // sonar-cxx reads T *x = expr as an assignment to a product when T is not declared
            final AstNode declaredPointer =
                    CxxAstNodeHelper.getPointerDeclarationIdentifierOf(parent);
            return extractIdentifierSymbol(
                    declaredPointer != null ? declaredPointer : parent.getFirstChild());
        }
        final AstNode initDeclarator = parent.getParent();
        if (parent.is(CxxGrammarImpl.initializer)
                && initDeclarator != null
                && initDeclarator.is(CxxGrammarImpl.initDeclarator)) {
            final AstNode declaratorId = CxxAstNodeHelper.getDeclaratorId(initDeclarator);
            if (declaratorId != null) {
                return extractIdentifierSymbol(declaratorId);
            }
        }
        return Optional.empty();
    }

    /**
     * Returns the symbol of a plain identifier ({@code x}), ignoring surrounding parentheses and
     * the grammar rules that wrap a single node.
     */
    @Nonnull
    static Optional<Symbol> extractIdentifierSymbol(@Nonnull AstNode expression) {
        // Parentheses preserve the identity of the variable.
        AstNode tree = skipParentheses(expression);
        while (AstNodeSymbolExtension.getSymbol(tree) == null && tree.getNumberOfChildren() == 1) {
            tree = skipParentheses(tree.getFirstChild());
        }
        return Optional.ofNullable(AstNodeSymbolExtension.getSymbol(tree))
                .filter(symbol -> !symbol.isUnknown());
    }

    /**
     * Returns the value a variable is initialized with in its declaration, e.g. {@code x} of {@code
     * T *v = x}. sonar-cxx records the initializer of a declaration, or the assignment of a pointer
     * declaration it reads as an expression; in both, the value is the last child. A
     * constructor-style initializer, {@code T v(x)}, is not read.
     */
    @Nonnull
    static Optional<AstNode> getInitializer(@Nonnull Symbol.VariableSymbol variable) {
        final AstNode initializer = variable.initializer();
        if (initializer == null || initializer.getNumberOfChildren() < 2) {
            return Optional.empty();
        }
        final AstNode value = initializer.getLastChild();
        if (value.is(CxxPunctuator.BR_RIGHT)) {
            return Optional.empty();
        }
        return Optional.of(value);
    }

    /**
     * Returns whether a variable may be changed at an occurrence that sonar-cxx counts as a read:
     * its address is taken, e.g. for a call given {@code &x} to write it, or it is incremented or
     * decremented.
     */
    static boolean isChangedIndirectly(@Nonnull AstNode occurrence) {
        final AstNode parent = occurrence.getParent();
        if (parent == null) {
            return false;
        }
        if (parent.is(CxxGrammarImpl.unaryExpression)) {
            final AstNode operator = occurrence.getPreviousSibling();
            if (operator == null) {
                return false;
            }
            final String value = operator.getTokenValue();
            return "&".equals(value) || "++".equals(value) || "--".equals(value);
        }
        if (parent.is(CxxGrammarImpl.postfixExpression)) {
            final AstNode operator = occurrence.getNextSibling();
            return operator != null && operator.is(CxxPunctuator.INCR, CxxPunctuator.DECR);
        }
        return false;
    }

    /**
     * Returns whether a variable is an array whose elements are not {@code const}, which any
     * function it is given to may write.
     */
    static boolean isWritableArray(@Nonnull Symbol.VariableSymbol variable) {
        final AstNode declaratorId = variable.declaration();
        final AstNode declarator = declaratorId == null ? null : declaratorId.getParent();
        if (declarator == null || !declarator.hasDirectChildren(CxxPunctuator.SQBR_LEFT)) {
            return false;
        }
        final AstNode declaration = declarator.getFirstAncestor(CxxGrammarImpl.simpleDeclaration);
        if (declaration == null) {
            return true;
        }
        final AstNode specifiers =
                declaration.getFirstChild(
                        CxxGrammarImpl.declSpecifierSeq, CxxGrammarImpl.declSpecifier);
        return specifiers == null || !specifiers.hasDescendant(CxxKeyword.CONST);
    }

    /** Strips any number of enclosing parentheses from the expression. */
    @Nonnull
    static AstNode skipParentheses(@Nonnull AstNode expression) {
        AstNode current = expression;
        while (current.is(CxxGrammarImpl.primaryExpression)
                && current.getNumberOfChildren() == 3
                && current.getFirstChild().is(CxxPunctuator.BR_LEFT)
                && current.getLastChild().is(CxxPunctuator.BR_RIGHT)) {
            current = current.getChildren().get(1);
        }
        return current;
    }
}
