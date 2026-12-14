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
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.cxx.utils.CxxAstNodeHelper;

public class CxxLanguageTranslation implements ILanguageTranslation<AstNode> {

    /**
     * The owner of a call of a function by its unqualified name, e.g. {@code f(...)} or {@code
     * ::f(...)}, which rules name in {@code forObjectTypes}.
     */
    public static final String GLOBAL_SCOPE = "<global>";

    @Nonnull
    @Override
    public List<String> getMethodNames(
            @Nonnull MatchContext matchContext, @Nonnull AstNode methodInvocation) {
        if (CxxAstNodeHelper.isFunctionCall(methodInvocation)) {
            return CxxTreeUtils.methodName(methodInvocation).map(List::of).orElse(List.of());
        }
        return List.of();
    }

    @Nonnull
    @Override
    public Optional<IType> getInvokedObjectTypeString(
            @Nonnull MatchContext matchContext, @Nonnull AstNode methodInvocation) {
        if (CxxAstNodeHelper.isFunctionCall(methodInvocation)) {
            // Calls of member functions and of qualified names have no owner yet.
            if (CxxTreeUtils.isMemberInvocation(methodInvocation)) {
                return Optional.empty();
            }
            return CxxTreeUtils.methodName(methodInvocation)
                    .filter(name -> !name.contains("::"))
                    .map(name -> string -> GLOBAL_SCOPE.equals(string));
        }
        return Optional.empty();
    }

    @Nonnull
    @Override
    public Optional<IType> getMethodReturnTypeString(
            @Nonnull MatchContext matchContext, @Nonnull AstNode methodInvocation) {
        // The functions called are usually declared in headers the scan does not read.
        return Optional.empty();
    }

    @Nonnull
    @Override
    public List<IType> getMethodParameterTypes(
            @Nonnull MatchContext matchContext, @Nonnull AstNode methodInvocation) {
        if (!CxxAstNodeHelper.isFunctionCall(methodInvocation)) {
            return Collections.emptyList();
        }
        final List<AstNode> arguments = CxxAstNodeHelper.getFunctionCallArguments(methodInvocation);
        if (arguments.isEmpty()) {
            return Collections.emptyList();
        }

        // sonar-cxx does not type expressions, so rules match arguments with MethodMatcher.ANY.
        return arguments.stream().<IType>map(argument -> string -> false).toList();
    }

    @Nonnull
    @Override
    public Optional<String> resolveIdentifierAsString(
            @Nonnull MatchContext matchContext, @Nonnull AstNode identifier) {
        if (identifier.is(GenericTokenType.IDENTIFIER)) {
            return Optional.of(identifier.getTokenValue());
        }
        return Optional.empty();
    }

    @Nonnull
    @Override
    public Optional<String> getEnumIdentifierName(
            @Nonnull MatchContext matchContext, @Nonnull AstNode enumIdentifier) {
        // Enum constants are resolved to their values with the other constants.
        return Optional.empty();
    }

    @Nonnull
    @Override
    public Optional<String> getEnumClassName(
            @Nonnull MatchContext matchContext, @Nonnull AstNode enumClass) {
        return Optional.empty();
    }
}
