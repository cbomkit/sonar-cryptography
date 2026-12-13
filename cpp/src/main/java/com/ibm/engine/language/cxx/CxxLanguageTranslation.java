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

import com.ibm.engine.detection.IType;
import com.ibm.engine.detection.MatchContext;
import com.ibm.engine.language.ILanguageTranslation;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.GenericTokenType;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.cxx.parser.CxxPunctuator;
import org.sonar.cxx.utils.CxxAstNodeHelper;

/**
 * Describes a C/C++ function call to the detection rules.
 *
 * <p>A C function has no owner, so a call of a function by its unqualified name, {@code f(...)} or
 * {@code ::f(...)}, has the owner {@link #GLOBAL_SCOPE}, which rules name in {@code
 * forObjectTypes}. Names are not looked up: the call is matched by the name it is written with.
 * Calls of member functions ({@code obj.f()}, {@code ptr->f()}) and of qualified names ({@code
 * ns::f()}) have no owner yet, so no rule matches them. In a chain such as {@code f(a).g(b)}, which
 * sonar-cxx reads as one expression, only the last call is described.
 *
 * <p>sonar-cxx does not type expressions, so the type of every argument is unknown, and a rule
 * matches arguments only with {@link com.ibm.engine.detection.MethodMatcher#ANY}.
 */
public final class CxxLanguageTranslation implements ILanguageTranslation<AstNode> {

    /** The owner of a call of a function by its unqualified name. */
    public static final String GLOBAL_SCOPE = "<global>";

    private static final IType GLOBAL_SCOPE_TYPE = GLOBAL_SCOPE::equals;
    private static final IType UNKNOWN_TYPE = typeString -> false;

    /**
     * The name a call is written with, without a leading {@code ::} that names the global scope.
     */
    @Nonnull
    @Override
    public List<String> getMethodNames(
            @Nonnull MatchContext matchContext, @Nonnull AstNode methodInvocation) {
        return calledName(methodInvocation).stream().toList();
    }

    /** {@link #GLOBAL_SCOPE} for a call of a function by its unqualified name, else none. */
    @Nonnull
    @Override
    public Optional<IType> getInvokedObjectTypeString(
            @Nonnull MatchContext matchContext, @Nonnull AstNode methodInvocation) {
        if (callsMember(methodInvocation)) {
            return Optional.empty();
        }
        return calledName(methodInvocation)
                .filter(name -> !name.contains("::"))
                .map(name -> GLOBAL_SCOPE_TYPE);
    }

    @Nonnull
    private static Optional<String> calledName(@Nonnull AstNode methodInvocation) {
        final String name = CxxAstNodeHelper.getFunctionCallName(methodInvocation);
        if (name == null) {
            return Optional.empty();
        }
        return Optional.of(name.startsWith("::") ? name.substring(2) : name);
    }

    /**
     * Whether a call calls a member, {@code obj.f()} or {@code ptr->f()}: the call's parenthesis
     * follows a member access. sonar-cxx reads a chain such as {@code f(a)->g()} as one expression,
     * of which this is the last call.
     */
    private static boolean callsMember(@Nonnull AstNode methodInvocation) {
        final List<AstNode> children = methodInvocation.getChildren();
        int open = children.size() - 1;
        while (open >= 0 && !children.get(open).is(CxxPunctuator.BR_LEFT)) {
            open--;
        }
        return open >= 2 && children.get(open - 2).is(CxxPunctuator.DOT, CxxPunctuator.ARROW);
    }

    @Nonnull
    @Override
    public Optional<IType> getMethodReturnTypeString(
            @Nonnull MatchContext matchContext, @Nonnull AstNode methodInvocation) {
        // the functions called are usually declared in headers the scan does not read
        return Optional.empty();
    }

    @Nonnull
    @Override
    public List<IType> getMethodParameterTypes(
            @Nonnull MatchContext matchContext, @Nonnull AstNode methodInvocation) {
        return CxxAstNodeHelper.getFunctionCallArguments(methodInvocation).stream()
                .map(argument -> UNKNOWN_TYPE)
                .toList();
    }

    @Nonnull
    @Override
    public Optional<String> resolveIdentifierAsString(
            @Nonnull MatchContext matchContext, @Nonnull AstNode identifierTree) {
        if (identifierTree.is(GenericTokenType.IDENTIFIER)) {
            return Optional.of(identifierTree.getTokenValue());
        }
        return Optional.ofNullable(CxxAstNodeHelper.getIdentifierName(identifierTree));
    }

    @Nonnull
    @Override
    public Optional<String> getEnumIdentifierName(
            @Nonnull MatchContext matchContext, @Nonnull AstNode enumIdentifier) {
        // enum constants are resolved to their values with the other constants
        return Optional.empty();
    }

    @Nonnull
    @Override
    public Optional<String> getEnumClassName(
            @Nonnull MatchContext matchContext, @Nonnull AstNode enumClass) {
        return Optional.empty();
    }
}
