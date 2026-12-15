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

import static com.ibm.engine.language.python.PythonExpressionResolver.getQualifiedName;
import static com.ibm.engine.language.python.PythonExpressionResolver.precedes;
import static com.ibm.engine.language.python.PythonExpressionResolver.traceVariable;

import com.ibm.engine.model.factory.ProtocolFactory;
import com.ibm.engine.rule.DetectableParameter;
import com.ibm.engine.rule.Parameter;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.symbols.Usage;
import org.sonar.plugins.python.api.tree.AnnotatedAssignment;
import org.sonar.plugins.python.api.tree.AssignmentStatement;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.ExpressionList;
import org.sonar.plugins.python.api.tree.ListLiteral;
import org.sonar.plugins.python.api.tree.Name;
import org.sonar.plugins.python.api.tree.QualifiedExpression;
import org.sonar.plugins.python.api.tree.RegularArgument;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.plugins.python.api.tree.Tuple;

/** Resolve a Python ssl context at its use site, including any unambiguous version settings. */
final class PythonSslContext {
    private static final String TYPE = "ssl.SSLContext";

    private static final Set<String> VERSIONS =
            Set.of("TLSv1", "TLSv1_1", "TLSv1_2", "TLSv1_3", "SSLv2", "SSLv3");

    private PythonSslContext() {}

    static boolean handles(@Nonnull Parameter<Tree> parameter) {
        return parameter instanceof DetectableParameter<Tree> detectable
                && detectable.getiValueFactory() instanceof ProtocolFactory<?>
                && (TYPE.equals(parameter.getParameterType())
                        || "tuple".equals(parameter.getParameterType()));
    }

    /** A (context, hostname) pair can also be supplied as a two-element list. */
    @Nonnull
    private static Optional<Expression> fromPair(@Nonnull Expression source) {
        List<Expression> pair =
                switch (source) {
                    case Tuple tuple -> tuple.elements();
                    case ListLiteral list -> list.elements().expressions();
                    default -> List.of();
                };
        return pair.size() == 2 ? Optional.of(pair.getFirst()) : Optional.empty();
    }

    @Nonnull
    static Optional<String> protocol(
            @Nonnull String type, @Nonnull Expression source, @Nonnull Expression argument) {
        Expression context = "tuple".equals(type) ? fromPair(source).orElse(null) : argument;
        if (context == null) {
            return Optional.empty();
        }
        Expression origin = context == argument ? source : traceVariable(context).orElse(null);
        if (!(origin instanceof CallExpression call)) {
            return Optional.empty();
        }
        String factory = getQualifiedName(call).orElse("");
        if (!TYPE.equals(factory) && !"ssl.create_default_context".equals(factory)) {
            return Optional.empty();
        }
        Optional<String> version =
                TYPE.equals(factory) ? constructorVersion(call) : Optional.empty();
        if (version.isEmpty() && context instanceof Name name && name.symbol() != null) {
            version = pinnedVersion(name.symbol(), argument);
        }
        return Optional.of(version.orElse("TLS"));
    }

    @Nonnull
    private static Optional<String> constructorVersion(@Nonnull CallExpression call) {
        return PythonNamedArgumentBinder.findArgumentByKeyword("protocol", 0, call.arguments())
                .filter(RegularArgument.class::isInstance)
                .map(RegularArgument.class::cast)
                .map(RegularArgument::expression)
                .flatMap(expression -> version(expression, "ssl.PROTOCOL_"));
    }

    @Nonnull
    private static Optional<String> version(@Nonnull Expression value, @Nonnull String prefix) {
        return getQualifiedName(value)
                .filter(name -> name.startsWith(prefix))
                .map(name -> name.substring(prefix.length()))
                .filter(VERSIONS::contains)
                .map(name -> name.replace('_', '.'));
    }

    /** A lower bound alone still allows newer versions. Don't guess across branches or aliases. */
    @Nonnull
    private static Optional<String> pinnedVersion(@Nonnull Symbol context, @Nonnull Tree argument) {
        boolean minimum = false;
        boolean maximum = false;
        String pinned = null;
        for (Usage usage : context.usages()) {
            Tree use = usage.tree();
            if (usage.isBindingUsage() || !precedes(use, argument)) {
                continue;
            }
            Tree parent = use.parent();
            if (parent instanceof AssignmentStatement || parent instanceof AnnotatedAssignment) {
                // alias = ctx: writes through the other name are invisible on this symbol.
                return Optional.empty();
            }
            if (!(parent instanceof QualifiedExpression attribute)
                    || attribute.qualifier() != use) {
                continue;
            }
            String bound = attribute.name().name();
            if (!"minimum_version".equals(bound) && !"maximum_version".equals(bound)) {
                continue;
            }
            Tree statement = assignmentOf(attribute);
            if (statement == null) {
                continue;
            }
            if (!encloses(statement.parent(), argument)) {
                return Optional.empty();
            }
            Expression value =
                    statement instanceof AssignmentStatement assignment
                            ? assignment.assignedValue()
                            : ((AnnotatedAssignment) statement).assignedValue();
            if (value == null) {
                continue;
            }
            String member = version(value, "ssl.TLSVersion.").orElse(null);
            if (member == null || (pinned != null && !pinned.equals(member))) {
                return Optional.empty();
            }
            pinned = member;
            minimum |= "minimum_version".equals(bound);
            maximum |= "maximum_version".equals(bound);
        }
        return minimum && maximum ? Optional.ofNullable(pinned) : Optional.empty();
    }

    /** Both targets in {@code ctx.minimum_version = ctx.maximum_version = v} are writes. */
    @Nullable private static Tree assignmentOf(@Nonnull QualifiedExpression attribute) {
        Tree parent = attribute.parent();
        if (parent instanceof ExpressionList targets
                && targets.parent() instanceof AssignmentStatement assignment
                && assignment.lhsExpressions().contains(targets)) {
            return assignment;
        }
        return parent instanceof AnnotatedAssignment annotated && annotated.variable() == attribute
                ? annotated
                : null;
    }

    private static boolean encloses(@Nullable Tree block, @Nonnull Tree argument) {
        for (Tree parent = argument.parent(); parent != null; parent = parent.parent()) {
            if (parent == block) {
                return true;
            }
        }
        return false;
    }
}
