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

import static com.ibm.engine.language.python.PythonExpressionResolver.definitionAt;
import static com.ibm.engine.language.python.PythonExpressionResolver.definitions;
import static com.ibm.engine.language.python.PythonExpressionResolver.inEnclosingBlock;
import static com.ibm.engine.language.python.PythonExpressionResolver.precedes;
import static com.ibm.engine.language.python.PythonExpressionResolver.skipEnclosingParentheses;
import static com.ibm.engine.language.python.PythonExpressionResolver.traceVariable;

import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.factory.IValueFactory;
import com.ibm.engine.model.factory.ProtocolFactory;
import com.ibm.engine.rule.DetectableParameter;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Queue;
import java.util.Set;
import java.util.function.Function;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.symbols.Usage;
import org.sonar.plugins.python.api.tree.AnnotatedAssignment;
import org.sonar.plugins.python.api.tree.AssignmentStatement;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.CompoundAssignmentStatement;
import org.sonar.plugins.python.api.tree.ConditionalExpression;
import org.sonar.plugins.python.api.tree.DelStatement;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.ExpressionList;
import org.sonar.plugins.python.api.tree.ListLiteral;
import org.sonar.plugins.python.api.tree.Name;
import org.sonar.plugins.python.api.tree.QualifiedExpression;
import org.sonar.plugins.python.api.tree.SliceExpression;
import org.sonar.plugins.python.api.tree.SubscriptionExpression;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.plugins.python.api.tree.Tuple;
import org.sonar.plugins.python.api.tree.UnpackingExpression;

/** Traces a Python argument to the producer and its settings at the consuming call. */
public final class PythonArgumentTrace {
    // A synthetic receiver operation that cannot collide with a real Python method.
    private static final String SET_ATTRIBUTE = "<setattr>";

    private PythonArgumentTrace() {}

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
            return sequenceElements(expression)
                    .filter(elements -> elements.size() == length)
                    .map(elements -> elements.get(index));
        };
    }

    /** The elements of an intact list or tuple, including an explicitly empty one. */
    @Nonnull
    static Optional<List<Expression>> sequenceElements(@Nonnull Expression expression) {
        Expression source = traceVariable(expression).orElse(null);
        List<Expression> elements;
        if (source instanceof Tuple tuple) {
            elements = tuple.elements();
        } else if (source instanceof ListLiteral list && !listChanged(list, expression)) {
            elements = list.elements().expressions();
        } else {
            return Optional.empty();
        }
        return elements.stream().anyMatch(UnpackingExpression.class::isInstance)
                ? Optional.empty()
                : Optional.of(elements);
    }

    /**
     * A receiver rule for {@code object.name = value}. The enclosing producer rule identifies the
     * object; the parameter names the field and its factory interprets the resolved constant.
     */
    @Nonnull
    public static IDetectionRule<Tree> attribute(
            @Nonnull String name,
            @Nonnull IValueFactory<Tree> factory,
            @Nonnull DetectionContext context) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes(MethodMatcher.ANY)
                .forMethods(SET_ATTRIBUTE)
                .withNamedMethodParameter(name, MethodMatcher.ANY)
                .shouldBeDetectedAs(factory)
                .buildForContext(context)
                .withoutDependingDetectionRules();
    }

    @Nonnull
    static Optional<DetectableParameter<Tree>> attributeParameter(
            @Nonnull IDetectionRule<Tree> rule) {
        if (rule instanceof DetectionRule<Tree> detection
                && detection.matchers().getMethodNamesSerializable().contains(SET_ATTRIBUTE)
                && detection.parameters().size() == 1
                && detection.parameters().getFirst() instanceof DetectableParameter<Tree> parameter
                && parameter.getKeywordName().isPresent()) {
            return Optional.of(parameter);
        }
        return Optional.empty();
    }

    /** Only imported names with an established identity, strings and integers are constants. */
    @Nonnull
    static Optional<Object> constant(
            @Nonnull Expression source, @Nonnull IValueFactory<Tree> factory) {
        if (source instanceof Name || source instanceof QualifiedExpression) {
            return PythonExpressionResolver.getQualifiedName(source).map(Object.class::cast);
        }
        // A string spelling a protocol constant is not a reference to that constant.
        if (factory instanceof ProtocolFactory<?>) {
            return Optional.empty();
        }
        return PythonSemantic.resolveStringLiteral(source)
                .map(Object.class::cast)
                .or(() -> PythonInteger.evaluate(source).map(Object.class::cast));
    }

    @Nonnull
    static Optional<Object> resolveAttribute(
            @Nonnull CallExpression producer,
            @Nonnull Tree use,
            @Nonnull DetectableParameter<Tree> attribute) {
        String name = attribute.getKeywordName().orElseThrow();
        Object result = null;
        for (Name reference : references(producer, use)) {
            Expression receiver = skipEnclosingParentheses(reference);
            if (!(receiver.parent() instanceof QualifiedExpression member)
                    || member.qualifier() != receiver
                    || !member.name().name().equals(name)) {
                continue;
            }
            Write write = writeTo(member);
            if (write == null || !precedes(write.statement(), use)) {
                continue;
            }
            // A possible alias can invalidate a value, but only a proven alias can establish one.
            if (write.value() == null
                    || !inEnclosingBlock(write.statement(), use)
                    || traceVariable(reference).orElse(null) != producer) {
                return Optional.empty();
            }
            Object next =
                    traceVariable(write.value())
                            .flatMap(value -> constant(value, attribute.getiValueFactory()))
                            .orElse(null);
            if (next == null || (result != null && !result.equals(next))) {
                return Optional.empty();
            }
            result = next;
        }
        return Optional.ofNullable(result);
    }

    private static boolean listChanged(@Nonnull ListLiteral list, @Nonnull Expression use) {
        for (Name reference : references(list, use)) {
            Expression receiver = skipEnclosingParentheses(reference);
            Tree parent = receiver.parent();
            if (parent instanceof SubscriptionExpression item && item.object() == receiver
                    || parent instanceof SliceExpression slice && slice.object() == receiver) {
                Write write = writeTo((Expression) parent);
                if (write != null && precedes(write.statement(), use)) {
                    return true;
                }
            }
            if (parent instanceof QualifiedExpression method
                    && method.parent() instanceof CallExpression call
                    && call.callee() == method) {
                return true;
            }
        }
        return false;
    }

    /** A write without a single right-hand value invalidates any earlier value. */
    private record Write(@Nonnull Tree statement, @Nullable Expression value) {}

    @Nullable private static Write writeTo(@Nonnull Expression expression) {
        Expression target = skipEnclosingParentheses(expression);
        Tree parent = target.parent();
        if (parent instanceof ExpressionList targets
                && targets.parent() instanceof AssignmentStatement assignment) {
            return new Write(
                    assignment, targets.commas().isEmpty() ? assignment.assignedValue() : null);
        }
        if (parent instanceof AnnotatedAssignment annotated
                && annotated.variable() == target
                && annotated.assignedValue() != null) {
            return new Write(annotated, annotated.assignedValue());
        }
        if (parent instanceof DelStatement
                || parent instanceof CompoundAssignmentStatement compound
                        && compound.lhsExpression() == target) {
            return new Write(parent, null);
        }
        return null;
    }

    @Nonnull
    private static List<Name> references(@Nonnull Expression source, @Nonnull Tree use) {
        List<Name> references = new ArrayList<>();
        // Track assignment targets, not just symbols. A later binding of the same name
        // starts a different lifetime, including for writes through a list alias.
        Set<Name> visited = new HashSet<>();
        Queue<Name> aliases = new ArrayDeque<>();
        addAliases(source, aliases);
        while (!aliases.isEmpty()) {
            Name alias = aliases.remove();
            Symbol symbol = alias.symbol();
            if (symbol == null || !visited.add(alias)) {
                continue;
            }
            List<Usage> writes = definitions(symbol);
            for (Usage usage : symbol.usages()) {
                if (usage.kind() == Usage.Kind.OTHER
                        && usage.tree() instanceof Name name
                        && precedes(alias, name)
                        && precedes(name, use)) {
                    Usage binding = definitionAt(writes, name);
                    if (binding != null && binding.tree() != alias) {
                        continue;
                    }
                    references.add(name);
                    addAliases(name, aliases);
                }
            }
        }
        return references;
    }

    private static void addAliases(@Nonnull Expression expression, @Nonnull Queue<Name> aliases) {
        Expression value = skipEnclosingParentheses(expression);
        while (value.parent() instanceof ConditionalExpression choice) {
            value = skipEnclosingParentheses(choice);
        }
        if (value.parent() instanceof AssignmentStatement assignment
                && assignment.assignedValue() == value) {
            for (ExpressionList targets : assignment.lhsExpressions()) {
                for (Expression target : targets.expressions()) {
                    addName(target, aliases);
                }
            }
        } else if (value.parent() instanceof AnnotatedAssignment annotated
                && annotated.assignedValue() == value) {
            addName(annotated.variable(), aliases);
        }
    }

    private static void addName(@Nonnull Expression target, @Nonnull Queue<Name> aliases) {
        if (target instanceof Name name) {
            aliases.add(name);
        }
    }
}
