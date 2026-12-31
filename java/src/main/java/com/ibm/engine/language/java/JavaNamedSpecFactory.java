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

import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.factory.IValueFactory;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.ExpressionTree;
import org.sonar.plugins.java.api.tree.IdentifierTree;
import org.sonar.plugins.java.api.tree.MemberSelectExpressionTree;
import org.sonar.plugins.java.api.tree.NewClassTree;
import org.sonar.plugins.java.api.tree.Tree;
import org.sonar.plugins.java.api.tree.VariableTree;

/**
 * Reads the name of a specification object, such as {@code NamedParameterSpec}, only if it is
 * certain at the call. The object is a constant of its own class or is constructed from a constant
 * name. A local variable counts if a single assignment reaches the call, a field if it is final.
 * Anything else, such as a method parameter or a configuration lookup, detects nothing.
 */
public final class JavaNamedSpecFactory implements IValueFactory<Tree> {
    @Nonnull private final String type;
    @Nonnull private final IValueFactory<Tree> factory;

    public JavaNamedSpecFactory(@Nonnull String type, @Nonnull IValueFactory<Tree> factory) {
        this.type = type;
        this.factory = factory;
    }

    @Nonnull
    @Override
    public Optional<IValue<Tree>> apply(@Nonnull ResolvedValue<Object, Tree> value) {
        return factory.apply(value);
    }

    @Nonnull
    Optional<ResolvedValue<Object, Tree>> resolve(@Nonnull ExpressionTree argument) {
        final ExpressionTree spec = origin(argument);
        if (spec instanceof NewClassTree constructor) {
            if (!constructor.symbolType().is(type) || constructor.arguments().size() != 1) {
                return Optional.empty();
            }
            final ExpressionTree name = origin(constructor.arguments().get(0));
            return name.asConstant(String.class).map(value -> new ResolvedValue<>(value, name));
        }
        return identifier(spec)
                .filter(constant -> isOwnConstant(constant.symbol()))
                .map(constant -> new ResolvedValue<>(constant.name(), spec));
    }

    @Nonnull
    private static ExpressionTree origin(@Nonnull ExpressionTree expression) {
        final ExpressionTree origin = JavaArgumentTrace.origin(expression).orElse(expression);
        // The initializer of a final field is its only value.
        return identifier(origin)
                .map(IdentifierTree::symbol)
                .filter(symbol -> symbol.isVariableSymbol() && symbol.isFinal())
                .filter(symbol -> !symbol.isLocalVariable())
                .map(Symbol::declaration)
                .filter(VariableTree.class::isInstance)
                .map(field -> ((VariableTree) field).initializer())
                .map(JavaArgumentTrace::skipParenthesesAndCasts)
                .orElse(origin);
    }

    private boolean isOwnConstant(@Nonnull Symbol symbol) {
        final Symbol owner = symbol.owner();
        return symbol.isVariableSymbol()
                && symbol.isStatic()
                && symbol.isFinal()
                && owner != null
                && owner.type().is(type);
    }

    @Nonnull
    private static Optional<IdentifierTree> identifier(@Nonnull ExpressionTree expression) {
        if (expression instanceof IdentifierTree identifier) {
            return Optional.of(identifier);
        }
        return expression instanceof MemberSelectExpressionTree select
                ? Optional.of(select.identifier())
                : Optional.empty();
    }
}
