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

import static com.ibm.engine.language.python.PythonExpressionResolver.inEnclosingBlock;
import static com.ibm.engine.language.python.PythonExpressionResolver.precedes;
import static com.ibm.engine.language.python.PythonExpressionResolver.skipEnclosingParentheses;
import static com.ibm.engine.language.python.PythonExpressionResolver.traceVariable;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Queue;
import java.util.Set;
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

/** Inspect only uses of the produced object and its local aliases, up to the consuming call. */
final class PythonObjectWrites {
    private PythonObjectWrites() {}

    @Nonnull
    static Optional<Object> attribute(
            @Nonnull CallExpression producer, @Nonnull Tree use, @Nonnull String name) {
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
            Object next = PythonObject.constant(write.value()).orElse(null);
            if (next == null || (result != null && !result.equals(next))) {
                return Optional.empty();
            }
            result = next;
        }
        return Optional.ofNullable(result);
    }

    static boolean listChanged(@Nonnull ListLiteral list, @Nonnull Expression use) {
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
        Set<Symbol> visited = new HashSet<>();
        Queue<Symbol> aliases = new ArrayDeque<>();
        addAliases(source, aliases);
        while (!aliases.isEmpty()) {
            Symbol symbol = aliases.remove();
            if (!visited.add(symbol)) {
                continue;
            }
            for (Usage usage : symbol.usages()) {
                if (usage.kind() == Usage.Kind.OTHER
                        && usage.tree() instanceof Name name
                        && precedes(source, name)
                        && precedes(name, use)) {
                    references.add(name);
                    addAliases(name, aliases);
                }
            }
        }
        return references;
    }

    private static void addAliases(@Nonnull Expression expression, @Nonnull Queue<Symbol> aliases) {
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

    private static void addName(@Nonnull Expression target, @Nonnull Queue<Symbol> aliases) {
        if (target instanceof Name name && name.symbol() != null) {
            aliases.add(name.symbol());
        }
    }
}
