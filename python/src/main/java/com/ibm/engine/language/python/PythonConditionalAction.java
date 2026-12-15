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

import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.Parameter;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Predicate;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.Tree;

/** A value action guarded by the rule's bound Python arguments. */
public final class PythonConditionalAction extends ValueActionFactory<Tree> {
    private final Predicate<Arguments> condition;

    public PythonConditionalAction(@Nonnull String value, @Nonnull Predicate<Arguments> condition) {
        super(value);
        this.condition = condition;
    }

    boolean matches(
            @Nonnull DetectionRule<Tree> rule,
            @Nonnull CallExpression call,
            @Nonnull Map<Integer, Tree> bindings) {
        // An unbound argument (including *args or **kwargs) could change a default.
        if (bindings.size() != call.arguments().size()) {
            return false;
        }
        Arguments arguments = new Arguments();
        for (Parameter<Tree> parameter : rule.parameters()) {
            if (bindings.get(parameter.getIndex()) instanceof Expression expression) {
                parameter
                        .getKeywordName()
                        .ifPresent(name ->
                                arguments.values.put(
                                        name, PythonExpressionResolver.traceVariable(expression)));
            }
        }
        return condition.test(arguments);
    }

    /** An unresolved argument is supplied, but is neither a literal nor a known None. */
    public static final class Arguments {
        private final Map<String, Optional<Expression>> values = new HashMap<>();

        private Arguments() {}

        public boolean isOmitted(@Nonnull String name) {
            return !values.containsKey(name);
        }

        public boolean isNone(@Nonnull String name) {
            return values.getOrDefault(name, Optional.empty())
                    .filter(value -> value.is(Tree.Kind.NONE))
                    .isPresent();
        }

        public boolean isSequence(@Nonnull String name) {
            return values.getOrDefault(name, Optional.empty())
                    .filter(value -> value.is(Tree.Kind.LIST_LITERAL, Tree.Kind.TUPLE))
                    .isPresent();
        }

        @Nonnull
        public Optional<String> string(@Nonnull String name) {
            return values.getOrDefault(name, Optional.empty())
                    .flatMap(PythonSemantic::resolveStringLiteral);
        }
    }
}
