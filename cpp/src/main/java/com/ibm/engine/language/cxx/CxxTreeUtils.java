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
import java.util.Collections;
import java.util.IdentityHashMap;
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
import org.sonar.cxx.utils.CxxAstNodeHelper;

/**
 * Tree helpers built on the syntax tree and symbols of sonar-cxx ({@code CxxAstNodeHelper} and
 * {@code AstNodeSymbolExtension}).
 */
final class CxxTreeUtils {

    private static final Set<String> NULL_POINTERS = Set.of("NULL", "0", "nullptr");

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
     * stored elsewhere, e.g. in {@code ctx->md = expr}, has none, and neither has a call whose
     * result is not what is stored, e.g. {@code f()} in {@code x = f()->field}. Parentheses or a
     * cast around the expression are not looked through.
     */
    @Nonnull
    static Optional<Symbol> getAssignedSymbol(@Nonnull AstNode expression) {
        if (CxxAstNodeHelper.isFunctionCall(expression) && !isWholeCall(expression)) {
            return Optional.empty();
        }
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
     * Returns the variable an argument passes to the called function: the variable itself ({@code
     * ctx}) or its address ({@code &c}), ignoring parentheses. Any other expression, such as {@code
     * ctx->md}, {@code *pctx}, {@code &c[1]} or a cast, passes no variable.
     */
    @Nonnull
    static Optional<Symbol.VariableSymbol> extractPassedVariable(@Nonnull AstNode argument) {
        AstNode tree = unwrap(argument);
        if (tree.is(CxxGrammarImpl.unaryExpression)
                && tree.getNumberOfChildren() == 2
                && "&".equals(tree.getFirstChild().getTokenValue())) {
            tree = tree.getLastChild();
        }
        return extractIdentifierSymbol(tree)
                .filter(Symbol.VariableSymbol.class::isInstance)
                .map(Symbol.VariableSymbol.class::cast);
    }

    /**
     * Returns whether a call of a function, not of a member function, is given the handle as the
     * argument at {@code position}, {@code f(handle, ...)} for the first, as C APIs pass the object
     * they operate on.
     */
    static boolean isCallOnHandle(@Nonnull AstNode call, @Nonnull Symbol handle, int position) {
        if (isMemberInvocation(call)) {
            return false;
        }
        final List<AstNode> arguments = CxxAstNodeHelper.getFunctionCallArguments(call);
        return position < arguments.size()
                && extractPassedVariable(arguments.get(position))
                        .filter(variable -> variable == handle)
                        .isPresent();
    }

    /**
     * Returns the call of a function, not of a member function, that is given the result of a call
     * as the argument at {@code position}, e.g. {@code f(...)} for {@code g()} in {@code f(g(), x)}
     * and the first. Only the closest enclosing call is considered, so {@code f(h(g()))} gives
     * {@code g()} to {@code h} alone, and a part of the result, as in {@code f(g()->field)}, is not
     * the result.
     */
    @Nonnull
    static Optional<AstNode> getCallOnHandle(@Nonnull AstNode call, int position) {
        if (!isWholeCall(call)) {
            return Optional.empty();
        }
        AstNode enclosing = call.getFirstAncestor(CxxGrammarImpl.postfixExpression);
        while (enclosing != null && !CxxAstNodeHelper.isFunctionCall(enclosing)) {
            enclosing = enclosing.getFirstAncestor(CxxGrammarImpl.postfixExpression);
        }
        if (enclosing == null || isMemberInvocation(enclosing)) {
            return Optional.empty();
        }
        final List<AstNode> arguments = CxxAstNodeHelper.getFunctionCallArguments(enclosing);
        if (position >= arguments.size() || unwrap(arguments.get(position)) != call) {
            return Optional.empty();
        }
        return Optional.of(enclosing);
    }

    /**
     * Returns whether a node of a function call ends with the call, {@code g(...)}. sonar-cxx reads
     * what follows the call as part of the same node, so in {@code g()->field}, {@code g()[0]} or
     * {@code g()++} the node is not the call's result.
     */
    static boolean isWholeCall(@Nonnull AstNode call) {
        return call.getLastChild() != null && call.getLastChild().is(CxxPunctuator.BR_RIGHT);
    }

    /** Strips parentheses and the grammar rules that wrap a single node without a symbol. */
    @Nonnull
    private static AstNode unwrap(@Nonnull AstNode expression) {
        AstNode tree = skipParentheses(expression);
        while (AstNodeSymbolExtension.getSymbol(tree) == null && tree.getNumberOfChildren() == 1) {
            tree = skipParentheses(tree.getFirstChild());
        }
        return tree;
    }

    /**
     * Returns whether a variable holds at most one object within the scan: it is assigned at most
     * one value other than a null pointer, and a parameter holds the object its caller passes. The
     * calls on a variable assigned a second object, as by {@code ctx = EVP_MD_CTX_new()} repeated
     * after {@code EVP_MD_CTX_free(ctx)}, cannot be told apart by the object they are given.
     */
    static boolean holdsOneObject(@Nonnull Symbol.VariableSymbol variable) {
        final Set<AstNode> values = Collections.newSetFromMap(new IdentityHashMap<>());
        getInitializer(variable).ifPresent(values::add);
        for (Symbol.Usage usage : variable.usages()) {
            final AstNode node = usage.node();
            if (node == null || usage.kind() == Symbol.Usage.UsageKind.READ) {
                continue;
            }
            final AstNode assignment = node.getFirstAncestor(CxxGrammarImpl.assignmentExpression);
            if (usage.kind() != Symbol.Usage.UsageKind.WRITE || assignment == null) {
                return false;
            }
            values.add(assignment.getLastChild());
        }
        final long objects = values.stream().filter(value -> !isNullPointer(value)).count();
        return objects + (variable.isParameter() ? 1 : 0) <= 1;
    }

    /**
     * Returns whether an expression is a null pointer constant: {@code NULL}, {@code 0} or {@code
     * nullptr}.
     */
    private static boolean isNullPointer(@Nonnull AstNode value) {
        final AstNode tree = unwrap(value);
        return tree.hasToken()
                && tree.getToken().equals(tree.getLastToken())
                && NULL_POINTERS.contains(tree.getTokenValue());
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
            // The parenthesized operand is an expression node around a single expression.
            while (current.is(CxxGrammarImpl.expression) && current.getNumberOfChildren() == 1) {
                current = current.getFirstChild();
            }
        }
        return current;
    }
}
