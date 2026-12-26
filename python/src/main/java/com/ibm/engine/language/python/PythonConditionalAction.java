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
import org.sonar.plugins.python.api.tree.StringLiteral;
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
                        .ifPresent(name -> arguments.values.put(name, expression));
            }
        }
        return condition.test(arguments);
    }

    /** An unresolved argument is supplied, but is neither a literal nor a known None. */
    public static final class Arguments {
        private final Map<String, Expression> values = new HashMap<>();

        private Arguments() {}

        public boolean isOmitted(@Nonnull String name) {
            return !values.containsKey(name);
        }

        public boolean isNone(@Nonnull String name) {
            return source(name).filter(value -> value.is(Tree.Kind.NONE)).isPresent();
        }

        /** Allow dynamic strings, but reject known non-string elements before a string join. */
        public boolean isStringSequence(@Nonnull String name) {
            return Optional.ofNullable(values.get(name))
                    .flatMap(PythonArgumentTrace::sequenceElements)
                    .filter(elements -> elements.stream().allMatch(Arguments::couldBeString))
                    .isPresent();
        }

        private static boolean couldBeString(@Nonnull Expression element) {
            Expression source = PythonExpressionResolver.traceVariable(element).orElse(element);
            return source instanceof StringLiteral literal
                    ? PythonSemantic.isTextLiteral(literal)
                    : source.type().canBeOrExtend("str");
        }

        @Nonnull
        public Optional<String> string(@Nonnull String name) {
            return source(name).flatMap(PythonSemantic::resolveStringLiteral);
        }

        @Nonnull
        private Optional<Expression> source(@Nonnull String name) {
            return Optional.ofNullable(values.get(name))
                    .flatMap(PythonExpressionResolver::traceVariable);
        }
    }
}
