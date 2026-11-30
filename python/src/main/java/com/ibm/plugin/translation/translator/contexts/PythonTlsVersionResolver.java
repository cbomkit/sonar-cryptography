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
package com.ibm.plugin.translation.translator.contexts;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.symbols.Usage;
import org.sonar.plugins.python.api.tree.AssignmentStatement;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.ListLiteral;
import org.sonar.plugins.python.api.tree.Name;
import org.sonar.plugins.python.api.tree.ParenthesizedExpression;
import org.sonar.plugins.python.api.tree.QualifiedExpression;
import org.sonar.plugins.python.api.tree.RegularArgument;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.plugins.python.api.tree.Tuple;

/**
 * Reads the protocol version a standard library {@code ssl.SSLContext} is restricted to, starting
 * from the expression that hands the context to a library ({@code ssl_context=ctx} or {@code
 * tls_args=(ctx, host)}).
 *
 * <p>A version is only stated where the context cannot negotiate any other:
 *
 * <ul>
 *   <li>a version specific protocol constant, {@code ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)} (or
 *       {@code PROTOCOL_SSLv3}, which is SSL and not TLS);
 *   <li>otherwise {@code ctx.minimum_version} and {@code ctx.maximum_version} both set, before the
 *       call and unconditionally, to the same {@code ssl.TLSVersion} member.
 * </ul>
 *
 * <p>A {@code minimum_version} alone is not a version: a context limited to "TLS 1.2 or newer"
 * negotiates TLS 1.3 with any current peer, and reporting 1.2 would state something the code does
 * not. Nothing else is read either. {@code create_default_context()}, {@code PROTOCOL_TLS_SERVER},
 * a computed value, a conditional assignment, contradicting assignments or a reassigned context
 * variable leave the version unknown.
 */
final class PythonTlsVersionResolver {

    private static final Set<String> TLS_VERSIONS =
            Set.of("TLSv1", "TLSv1_1", "TLSv1_2", "TLSv1_3");
    private static final Set<String> SSL_VERSIONS = Set.of("SSLv2", "SSLv3");
    private static final String PROTOCOL_PREFIX = "PROTOCOL_";
    private static final String SSL_CONTEXT = "ssl.SSLContext";

    /** Literals, which have no {@code wrap_socket} and so are never an {@code SSLContext}. */
    private static final Set<Tree.Kind> NOT_A_CONTEXT =
            Set.of(
                    Tree.Kind.NONE,
                    Tree.Kind.STRING_LITERAL,
                    Tree.Kind.NUMERIC_LITERAL,
                    Tree.Kind.LIST_LITERAL,
                    Tree.Kind.DICTIONARY_LITERAL,
                    Tree.Kind.SET_LITERAL,
                    Tree.Kind.TUPLE);

    private PythonTlsVersionResolver() {}

    /**
     * The version in the form {@code TLSv1.2} (or {@code SSLv3}), or empty when the code does not
     * state exactly one.
     */
    @Nonnull
    static Optional<String> resolve(@Nonnull Tree argument) {
        final Located located = locate(argument);
        final Optional<String> fromConstructor = fromConstructor(located.context());
        if (fromConstructor.isPresent() || located.symbol() == null) {
            return fromConstructor.map(PythonTlsVersionResolver::format);
        }
        return fromVersionBounds(Objects.requireNonNull(located.symbol()), argument)
                .map(PythonTlsVersionResolver::format);
    }

    /**
     * Whether what is handed over as the context certainly is not one: a literal ({@code
     * ssl_context=["random", "object"]}, {@code tls_args=(None, host)}) has no {@code wrap_socket},
     * and pynetdicom fails on it rather than opening a TLS connection.
     */
    static boolean isCertainlyNoContext(@Nonnull Tree argument) {
        final Tree context = locate(argument).context();
        return context != null && NOT_A_CONTEXT.stream().anyMatch(context::is);
    }

    /** The expression the context comes from, and the last name it was reached through. */
    private record Located(@Nullable Tree context, @Nullable Symbol symbol) {}

    @Nonnull
    private static Located locate(@Nonnull Tree argument) {
        Tree context = argument;
        Symbol contextSymbol = null;
        // `tls_args=args`, `args = (ctx, host)`, `ctx = ssl.SSLContext(...)`: at most two names
        for (int depth = 0; depth < 3; depth++) {
            context = firstElement(context);
            if (!(context instanceof Name name) || name.symbol() == null) {
                break;
            }
            contextSymbol = name.symbol();
            context = assignedValue(Objects.requireNonNull(contextSymbol));
            if (!(context instanceof Tuple
                    || context instanceof ListLiteral
                    || context instanceof Name)) {
                break;
            }
        }
        return new Located(context, contextSymbol);
    }

    /** The context in {@code (ctx, host)} or {@code [ctx, host]}, otherwise the tree itself. */
    @Nullable private static Tree firstElement(@Nullable Tree tree) {
        if (tree instanceof ParenthesizedExpression parenthesized) {
            return firstElement(parenthesized.expression());
        }
        if (tree instanceof Tuple tuple && !tuple.elements().isEmpty()) {
            return tuple.elements().get(0);
        }
        if (tree instanceof ListLiteral list && !list.elements().expressions().isEmpty()) {
            return list.elements().expressions().get(0);
        }
        return tree;
    }

    @Nullable private static Expression assignedValue(@Nonnull Symbol symbol) {
        final List<Usage> bindings =
                symbol.usages().stream().filter(Usage::isBindingUsage).toList();
        if (bindings.size() != 1) {
            return null;
        }
        final AssignmentStatement assignment = assignmentOf(bindings.get(0).tree());
        return assignment == null ? null : assignment.assignedValue();
    }

    /** The assignment whose left hand side is exactly this tree, if there is one. */
    @Nullable private static AssignmentStatement assignmentOf(@Nonnull Tree target) {
        Tree parent = target.parent();
        if (parent != null && parent.is(Tree.Kind.EXPRESSION_LIST)) {
            parent = parent.parent();
        }
        if (parent instanceof AssignmentStatement assignment
                && assignment.lhsExpressions().size() == 1
                && assignment.lhsExpressions().get(0).expressions().size() == 1
                && assignment.lhsExpressions().get(0).expressions().get(0) == target) {
            return assignment;
        }
        return null;
    }

    /** {@code TLSv1_2} for {@code ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)}. */
    @Nonnull
    private static Optional<String> fromConstructor(@Nullable Tree context) {
        if (!(context instanceof CallExpression call)
                || call.calleeSymbol() == null
                || !SSL_CONTEXT.equals(
                        Objects.requireNonNull(call.calleeSymbol()).fullyQualifiedName())) {
            return Optional.empty();
        }
        return call.arguments().stream()
                .filter(RegularArgument.class::isInstance)
                .map(RegularArgument.class::cast)
                .filter(
                        a ->
                                a.keywordArgument() == null
                                        || "protocol"
                                                .equals(
                                                        Objects.requireNonNull(a.keywordArgument())
                                                                .name()))
                .findFirst()
                .map(a -> lastName(a.expression()))
                .filter(n -> n.startsWith(PROTOCOL_PREFIX))
                .map(n -> n.substring(PROTOCOL_PREFIX.length()))
                .filter(n -> TLS_VERSIONS.contains(n) || SSL_VERSIONS.contains(n));
    }

    /** {@code TLSv1_3} when {@code minimum_version} and {@code maximum_version} are both it. */
    @Nonnull
    private static Optional<String> fromVersionBounds(
            @Nonnull Symbol context, @Nonnull Tree argument) {
        // a rebound name may hold another object than the one the version was set on
        if (context.usages().stream().filter(Usage::isBindingUsage).count() > 1) {
            return Optional.empty();
        }
        final Optional<String> minimum = bound(context, "minimum_version", argument);
        final Optional<String> maximum = bound(context, "maximum_version", argument);
        return minimum.isPresent() && minimum.equals(maximum) ? minimum : Optional.empty();
    }

    /**
     * The single {@code ssl.TLSVersion} member the attribute is set to before the call, or empty
     * when it is not set, set conditionally, set to something unreadable or set to two values.
     */
    @Nonnull
    private static Optional<String> bound(
            @Nonnull Symbol context, @Nonnull String attributeName, @Nonnull Tree argument) {
        final int callLine = argument.firstToken().line();
        final List<String> assigned =
                context.usages().stream()
                        .map(usage -> usage.tree().parent())
                        .filter(
                                parent ->
                                        parent instanceof QualifiedExpression attribute
                                                && attributeName.equals(attribute.name().name()))
                        .filter(attribute -> attribute.firstToken().line() < callLine)
                        .map(PythonTlsVersionResolver::assignmentOf)
                        .filter(Objects::nonNull)
                        .map(
                                assignment ->
                                        alwaysRunsBefore(assignment, argument)
                                                ? versionMember(assignment.assignedValue())
                                                : "")
                        .distinct()
                        .toList();
        // an unreadable value is "" and, like a second distinct one, leaves the bound unknown
        return assigned.size() == 1
                ? Optional.of(assigned.get(0)).filter(TLS_VERSIONS::contains)
                : Optional.empty();
    }

    /**
     * Whether the statement sits in a block that also encloses the call. One inside an {@code if},
     * {@code try} or another function may not have run, so it says nothing certain.
     */
    private static boolean alwaysRunsBefore(@Nonnull Tree statement, @Nonnull Tree call) {
        for (Tree ancestor = call.parent(); ancestor != null; ancestor = ancestor.parent()) {
            if (ancestor == statement.parent()) {
                return true;
            }
        }
        return false;
    }

    /** {@code TLSv1_2} for {@code ssl.TLSVersion.TLSv1_2}, otherwise the empty string. */
    @Nonnull
    private static String versionMember(@Nonnull Expression value) {
        return value instanceof QualifiedExpression member
                        && "TLSVersion".equals(lastName(member.qualifier()))
                ? member.name().name()
                : "";
    }

    @Nonnull
    private static String lastName(@Nullable Tree expression) {
        if (expression instanceof Name name) {
            return name.name();
        }
        if (expression instanceof QualifiedExpression qualified) {
            return qualified.name().name();
        }
        return "";
    }

    @Nonnull
    private static String format(@Nonnull String member) {
        return member.replace('_', '.');
    }
}
