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
package com.ibm.engine.language.python;

import com.ibm.engine.model.IAction;
import com.ibm.engine.model.factory.IActionFactory;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.ListLiteral;
import org.sonar.plugins.python.api.tree.Name;
import org.sonar.plugins.python.api.tree.QualifiedExpression;
import org.sonar.plugins.python.api.tree.RegularArgument;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.plugins.python.api.tree.Tuple;
import org.sonar.plugins.python.api.tree.UnpackingExpression;

/** The result of a matched Python call as seen by one consumer of that result. */
public record PythonObject(@Nonnull CallExpression producer, @Nonnull Tree useSite) {
    /** Select a zero-based slot only when the whole tuple or list has the declared shape. */
    @Nonnull
    public static Function<Tree, Optional<Tree>> sequenceElement(int index, int length) {
        if (index < 0 || index >= length) {
            throw new IllegalArgumentException("Sequence index must be within the declared length");
        }
        return argument -> {
            if (!(argument instanceof Expression expression)) {
                return Optional.empty();
            }
            Expression source = PythonExpressionResolver.traceVariable(expression).orElse(null);
            List<Expression> elements;
            if (source instanceof Tuple tuple) {
                elements = tuple.elements();
            } else if (source instanceof ListLiteral list
                    && !PythonObjectWrites.listChanged(list, expression)) {
                elements = list.elements().expressions();
            } else {
                return Optional.empty();
            }
            return elements.size() == length
                            && elements.stream().noneMatch(UnpackingExpression.class::isInstance)
                    ? Optional.of(elements.get(index))
                    : Optional.empty();
        };
    }

    /** Adapt a rule's object interpretation to the normal action factory contract. */
    @Nonnull
    public static IActionFactory<Tree> action(
            @Nonnull Function<PythonObject, Optional<IAction<Tree>>> factory) {
        return new IActionFactory<>() {
            @Override
            public Optional<IAction<Tree>> apply(Tree expression) {
                return apply(expression, expression);
            }

            @Override
            public Optional<IAction<Tree>> apply(Tree expression, Tree useSite) {
                return expression instanceof CallExpression call
                        ? factory.apply(new PythonObject(call, useSite))
                        : Optional.empty();
            }
        };
    }

    /** Read a constant argument at construction, before any subsequent writes to the object. */
    @Nonnull
    public Optional<Object> argument(@Nonnull String name, int position) {
        if (producer.arguments().stream().anyMatch(arg -> !(arg instanceof RegularArgument))) {
            return Optional.empty();
        }
        return PythonNamedArgumentBinder.findArgumentByKeyword(name, position, producer.arguments())
                .map(RegularArgument.class::cast)
                .map(RegularArgument::expression)
                .flatMap(PythonObject::constant);
    }

    /** A conditional, conflicting or unresolved write makes this attribute unknown. */
    @Nonnull
    public Optional<Object> attribute(@Nonnull String name) {
        return PythonObjectWrites.attribute(producer, useSite, name);
    }

    @Nonnull
    static Optional<Object> constant(@Nonnull Expression value) {
        return PythonExpressionResolver.traceVariable(value)
                .flatMap(source -> {
                    if (source instanceof Name || source instanceof QualifiedExpression) {
                        return PythonExpressionResolver.getQualifiedName(source)
                                .map(Object.class::cast);
                    }
                    return PythonSemantic.resolveStringLiteral(source)
                            .map(Object.class::cast)
                            .or(() -> PythonInteger.evaluate(source).map(Object.class::cast));
                });
    }
}
