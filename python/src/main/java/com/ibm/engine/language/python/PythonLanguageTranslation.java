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

import com.ibm.engine.detection.IType;
import com.ibm.engine.detection.MatchContext;
import com.ibm.engine.language.ILanguageTranslation;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Argument;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Name;
import org.sonar.plugins.python.api.tree.QualifiedExpression;
import org.sonar.plugins.python.api.tree.RegularArgument;
import org.sonar.plugins.python.api.tree.Tree;

public class PythonLanguageTranslation implements ILanguageTranslation<Tree> {

    static final String CONSTRUCTOR_NAME = "<init>";

    @Nonnull
    private static final IType UNPACKED_ARGUMENT =
            type -> type.equals("__PYTHON_VARARGS__") || type.equals("__PYTHON_KWARGS__");

    @Nonnull
    @Override
    public List<String> getMethodNames(
            @Nonnull MatchContext matchContext, @Nonnull Tree methodInvocation) {
        if (methodInvocation instanceof CallExpression callExpression) {
            // Module functions can be imported under a local alias.
            if (matchContext.objectShouldMatchExactTypes()) {
                Optional<String> imported =
                        PythonExpressionResolver.getQualifiedName(callExpression);
                if (imported.isPresent()) {
                    String name = imported.get();
                    return List.of(name.substring(name.lastIndexOf('.') + 1));
                }
                if (callExpression.callee() instanceof QualifiedExpression member) {
                    return List.of(member.name().name());
                }
            }
            Symbol methodInvocationSymbol = callExpression.calleeSymbol();
            if (methodInvocationSymbol != null) {
                return List.of(methodInvocationSymbol.name());
            } else if (callExpression.callee()
                    instanceof Name nameTree) { // Rare case when the symbol is not defined,
                // sometimes for imported classes
                return List.of(nameTree.name());
            } else if (callExpression.callee() instanceof QualifiedExpression member
                    && receiverType(member).isPresent()) {
                return List.of(member.name().name());
            }
        }
        return List.of();
    }

    @Nonnull
    @Override
    public Optional<IType> getInvokedObjectTypeString(
            @Nonnull MatchContext matchContext, @Nonnull Tree methodInvocation) {
        // This method should return the type of the *invoked object* (or qualifier): for a method
        // invocation `X25519PrivateKey.generate()`, it should return
        // `cryptography.hazmat.primitives.asymmetric.X25519PrivateKey`, and for
        // `global_var.bit_count()`, it should return the type of `global_var`.
        if (methodInvocation instanceof CallExpression callExpression) {
            if (matchContext.objectShouldMatchExactTypes()) {
                // An unresolved receiver must not satisfy every concrete module rule.
                // Explicit ANY rules are checked against the traced receiver instead.
                Optional<String> module =
                        PythonExpressionResolver.getReceiverModule(callExpression);
                // For an instance method, a rule may name the constructor itself (e.g.
                // pynetdicom.AE), rather than the module that exports it.
                return Optional.of(type ->
                        module.filter(type::equals).isPresent()
                                || (callExpression.callee() instanceof QualifiedExpression member
                                        && receiverType(member).filter(type::equals).isPresent()));
            }
            // We will call `resolveTreeType`, that will return an IType accepting the function name
            // "type" (like `cryptography.hazmat.primitives.asymmetric.dsa.DSAPublicNumbers`) as
            // well as the "invoked object type" (`cryptography.hazmat.primitives.asymmetric.dsa`)
            // used in the rule's `forObjectTypes`
            if (callExpression.callee() instanceof QualifiedExpression qualifiedExpression) {
                Optional<String> type = receiverType(qualifiedExpression);
                if (type.isPresent()) {
                    return Optional.of(type.get()::equals);
                }
                return PythonSemantic.resolveTreeType(qualifiedExpression.name());
            } else if (callExpression.callee() instanceof Name functionName) {
                return PythonSemantic.resolveTreeType(functionName);
            }
        }
        return Optional.empty();
    }

    // The result of factory() has the factory's qualified name, whether inline or assigned.
    @Nonnull
    private static Optional<String> receiverType(@Nonnull QualifiedExpression member) {
        return PythonExpressionResolver.traceVariable(member.qualifier())
                .filter(CallExpression.class::isInstance)
                .flatMap(PythonExpressionResolver::getQualifiedName);
    }

    @Nonnull
    @Override
    public Optional<IType> getMethodReturnTypeString(
            @Nonnull MatchContext matchContext, @Nonnull Tree methodInvocation) {
        // TODO: This does not take the subscriptionIndex into account, so it will return an IType
        // accepting the type of all
        return PythonSemantic.resolveTreeType(methodInvocation);
    }

    @Nonnull
    @Override
    public List<IType> getMethodParameterTypes(
            @Nonnull MatchContext matchContext, @Nonnull Tree methodInvocation) {
        if (methodInvocation instanceof CallExpression callExpression) {
            List<Argument> arguments = callExpression.arguments();
            if (!arguments.isEmpty()) {
                // Count ALL argument types including *args and **kwargs to prevent false matches
                // when rules specify .withoutParameters()
                return arguments.stream()
                        .map(argument ->
                                argument instanceof RegularArgument regular
                                        ? PythonSemantic.resolveTreeType(regular.expression())
                                        : Optional.of(UNPACKED_ARGUMENT))
                        .flatMap(Optional::stream)
                        .toList();
            }
        }
        return Collections.emptyList();
    }

    @Nonnull
    @Override
    public Optional<String> resolveIdentifierAsString(
            @Nonnull MatchContext matchContext, @Nonnull Tree identifier) {
        if (identifier instanceof Name identifierTree) {
            return Optional.of(identifierTree.name());
        }
        return Optional.empty();
    }

    @Nonnull
    @Override
    public Optional<String> getEnumIdentifierName(
            @Nonnull MatchContext matchContext, @Nonnull Tree enumIdentifier) {
        // TODO: Implement enums in the Python case?
        return Optional.empty();
    }

    @Nonnull
    @Override
    public Optional<String> getEnumClassName(
            @Nonnull MatchContext matchContext, @Nonnull Tree enumClass) {
        // TODO: Implement enums in the Python case?
        return Optional.empty();
    }
}
