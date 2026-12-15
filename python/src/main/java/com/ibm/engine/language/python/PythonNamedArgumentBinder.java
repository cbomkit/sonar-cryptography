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

import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.language.IArgumentBinder;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.Parameter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.python.api.tree.Argument;
import org.sonar.plugins.python.api.tree.BinaryExpression;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.FunctionDef;
import org.sonar.plugins.python.api.tree.Name;
import org.sonar.plugins.python.api.tree.QualifiedExpression;
import org.sonar.plugins.python.api.tree.RegularArgument;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.plugins.python.api.tree.UnaryExpression;

public final class PythonNamedArgumentBinder implements IArgumentBinder<Tree> {

    @Nonnull
    @Override
    public Optional<Map<Integer, Tree>> bind(
            @Nonnull DetectionRule<Tree> rule, @Nonnull Tree call) {
        if (!(call instanceof CallExpression expression)) {
            return Optional.empty();
        }
        List<Argument> arguments = expression.arguments();
        if (arguments.stream().anyMatch(arg -> !(arg instanceof RegularArgument))) {
            // A rule with only optional parameters can still report the call.
            return rule.parameters().stream().allMatch(Parameter::isKeywordOptional)
                    ? Optional.of(Map.of())
                    : Optional.empty();
        }

        Map<Integer, Tree> bindings = new HashMap<>();
        Set<Integer> usedArguments = new HashSet<>();
        for (Parameter<Tree> parameter : rule.parameters()) {
            int argumentIndex;
            if (parameter.getKeywordName().isPresent()) {
                argumentIndex =
                        findArgumentIndex(
                                parameter.getKeywordName().get(), parameter.getIndex(), arguments);
            } else {
                argumentIndex = parameter.getIndex();
                if (argumentIndex >= arguments.size()
                        || keywordName(arguments.get(argumentIndex)) != null) {
                    return Optional.empty();
                }
            }

            if (argumentIndex < 0 || !usedArguments.add(argumentIndex)) {
                if (parameter.isKeywordOptional()) {
                    continue;
                }
                return Optional.empty();
            }

            Expression argument = ((RegularArgument) arguments.get(argumentIndex)).expression();
            if (!matchesType(rule, parameter, argument)) {
                if (parameter.isKeywordOptional()) {
                    continue;
                }
                return Optional.empty();
            }
            bindings.put(parameter.getIndex(), argument);
        }
        return Optional.of(Map.copyOf(bindings));
    }

    private static boolean matchesType(
            @Nonnull DetectionRule<Tree> rule,
            @Nonnull Parameter<Tree> parameter,
            @Nonnull Expression argument) {
        String type = parameter.getParameterType();
        if (type.equals(MethodMatcher.ANY)) {
            return true;
        }
        if (rule.shouldMatchExactTypes()) {
            if (parameter.isKeywordOptional() && PythonSslContext.handles(parameter)) {
                // Validate the context at resolution. A factory may return an SSLContext and
                // the (context, hostname) pair may be a list despite its tuple annotation.
                return true;
            }
            if (type.contains(".")) {
                // A wildcard type cannot disambiguate overloads selected by a key's module.
                return PythonExpressionResolver.traceVariable(argument)
                        .filter(CallExpression.class::isInstance)
                        .map(CallExpression.class::cast)
                        .flatMap(PythonExpressionResolver::getReceiverModule)
                        .filter(type::equals)
                        .isPresent();
            }
            if (type.equals("int")) {
                // A qualified name or an operand's type is not the type of the result.
                // Validate known literals here and leave computation to the integer evaluator.
                Expression source = PythonExpressionResolver.traceVariable(argument).orElse(null);
                if (source == null
                        || source instanceof QualifiedExpression
                        || source instanceof Name
                        || source instanceof CallExpression
                        || source instanceof BinaryExpression
                        || source instanceof UnaryExpression) {
                    return true;
                }
                return PythonSemantic.resolveTreeType(source)
                        .map(actual -> actual.is(type))
                        .orElse(true);
            }
        }
        return PythonSemantic.resolveTreeType(argument).map(actual -> actual.is(type)).orElse(true);
    }

    @Nonnull
    static Optional<Argument> extractArgumentFromMethodCaller(
            @Nonnull FunctionDef function, @Nonnull CallExpression call, @Nonnull String name) {
        var parameterList = function.parameters();
        if (parameterList == null
                || call.arguments().stream().anyMatch(arg -> !(arg instanceof RegularArgument))) {
            return Optional.empty();
        }
        var parameters = parameterList.nonTuple();
        if (parameters.size() != parameterList.all().size()) {
            return Optional.empty();
        }
        List<String> names = new ArrayList<>(parameters.size());
        int positionalLimit = parameters.size();
        for (var parameter : parameters) {
            Name parameterName = parameter.name();
            if (parameterName == null && parameter.firstToken().value().equals("*")) {
                positionalLimit = names.size();
                continue;
            }
            if (parameterName == null || parameter.starToken() != null) {
                return Optional.empty();
            }
            names.add(parameterName.name());
        }
        Set<String> unbound = new HashSet<>(names);
        Argument result = null;
        int position = 0;
        for (Argument argument : call.arguments()) {
            String keyword = keywordName(argument);
            if (keyword == null) {
                if (position >= positionalLimit) {
                    return Optional.empty();
                }
                keyword = names.get(position++);
            }
            // Reject unknown and duplicate arguments instead of reading a neighbour.
            if (!unbound.remove(keyword)) {
                return Optional.empty();
            }
            if (keyword.equals(name)) {
                result = argument;
            }
        }
        return Optional.ofNullable(result);
    }

    /**
     * Checks the call as written, before value resolution. An unresolved name is still an explicit
     * argument. With {@code *args} or {@code **kwargs} we cannot prove omission.
     */
    public static boolean isOmittedOrNone(
            @Nonnull Tree tree, @Nonnull String name, int positionalIndex) {
        if (!(tree instanceof CallExpression call)
                || call.arguments().stream().anyMatch(arg -> !(arg instanceof RegularArgument))) {
            return false;
        }
        return findArgumentByKeyword(name, positionalIndex, call.arguments())
                .map(argument -> ((RegularArgument) argument).expression().is(Tree.Kind.NONE))
                .orElse(true);
    }

    /** An explicitly supplied argument still selects the overload when its value is unknown. */
    public static boolean hasArgument(
            @Nonnull Tree tree, @Nonnull String name, int positionalIndex) {
        return tree instanceof CallExpression call
                && findArgumentByKeyword(name, positionalIndex, call.arguments()).isPresent();
    }

    /** Finds the explicit keyword or its positional argument, even when its value is unknown. */
    @Nonnull
    static Optional<Argument> findArgumentByKeyword(
            @Nonnull String name, int positionalIndex, @Nonnull List<Argument> arguments) {
        int index = findArgumentIndex(name, positionalIndex, arguments);
        return index < 0 ? Optional.empty() : Optional.of(arguments.get(index));
    }

    private static int findArgumentIndex(
            @Nonnull String name, int positionalIndex, @Nonnull List<Argument> arguments) {
        for (int i = 0; i < arguments.size(); i++) {
            if (name.equals(keywordName(arguments.get(i)))) {
                return i;
            }
        }
        if (positionalIndex < arguments.size()
                && arguments.get(positionalIndex) instanceof RegularArgument regularArgument
                && regularArgument.keywordArgument() == null) {
            return positionalIndex;
        }
        return -1;
    }

    @Nullable private static String keywordName(@Nonnull Argument argument) {
        Name keyword =
                argument instanceof RegularArgument regular ? regular.keywordArgument() : null;
        return keyword == null ? null : keyword.name();
    }
}
