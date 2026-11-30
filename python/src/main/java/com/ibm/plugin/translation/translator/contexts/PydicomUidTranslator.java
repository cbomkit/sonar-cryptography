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

import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.rule.IBundle;
import com.ibm.mapper.IContextTranslation;
import com.ibm.mapper.mapper.pyca.PycaDigestMapper;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.python.api.symbols.Usage;
import org.sonar.plugins.python.api.tree.Argument;
import org.sonar.plugins.python.api.tree.AssignmentStatement;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.Name;
import org.sonar.plugins.python.api.tree.RegularArgument;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * Translates the hash of pydicom's {@code generate_uid(prefix, entropy_srcs)}.
 *
 * <p>The engine only reports the algorithm when {@code entropy_srcs} certainly holds a list. The
 * second condition of the hash is checked here, where the call is at hand: with {@code prefix=None}
 * pydicom returns a {@code 2.25.} UUID and hashes nothing. The hash is only stated when {@code
 * prefix} is left to its default or certainly is a string; a {@code None}, a parameter or an
 * attribute of unknown type reports nothing.
 */
public final class PydicomUidTranslator implements IContextTranslation<Tree> {

    private static final String PREFIX = "prefix";

    @Nonnull
    @Override
    public Optional<INode> translate(
            @Nonnull IBundle bundleIdentifier,
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {
        if (!(value instanceof Algorithm<Tree> algorithm)
                || !prefixIsCertainlyAString(algorithm.getLocation())) {
            return Optional.empty();
        }
        return new PycaDigestMapper()
                .parse(algorithm.asString(), detectionLocation)
                .map(
                        hash -> {
                            hash.put(new Digest(detectionLocation));
                            return hash;
                        });
    }

    /** {@code entropySources} is the expression bound to {@code entropy_srcs}. */
    private static boolean prefixIsCertainlyAString(@Nonnull Tree entropySources) {
        final CallExpression call = enclosingCall(entropySources);
        if (call == null) {
            return false;
        }
        final Expression prefix = prefixArgument(call.arguments(), entropySources);
        return prefix == null || isCertainlyString(prefix);
    }

    /**
     * A string-typed expression, or a name bound exactly once, to one: a module constant such as
     * {@code ORG_ROOT = "1.2.826.0.1.3680043.10.543."} has no inferred type inside a function.
     */
    private static boolean isCertainlyString(@Nonnull Expression expression) {
        if (expression.type().canOnlyBe("str")) {
            return true;
        }
        if (!(expression instanceof Name name) || name.symbol() == null) {
            return false;
        }
        final List<Usage> bindings =
                Objects.requireNonNull(name.symbol()).usages().stream()
                        .filter(Usage::isBindingUsage)
                        .toList();
        if (bindings.size() != 1 || bindings.get(0).kind() != Usage.Kind.ASSIGNMENT_LHS) {
            return false;
        }
        Tree parent = bindings.get(0).tree().parent();
        if (parent != null && parent.is(Tree.Kind.EXPRESSION_LIST)) {
            parent = parent.parent();
        }
        return parent instanceof AssignmentStatement assignment
                && assignment.lhsExpressions().size() == 1
                && assignment.lhsExpressions().get(0).expressions().size() == 1
                && assignment.assignedValue().type().canOnlyBe("str");
    }

    @Nullable private static CallExpression enclosingCall(@Nonnull Tree argument) {
        for (Tree tree = argument.parent(); tree != null; tree = tree.parent()) {
            if (tree instanceof CallExpression call) {
                return call;
            }
        }
        return null;
    }

    /** The argument bound to {@code prefix}: by keyword, else the first positional one. */
    @Nullable private static Expression prefixArgument(
            @Nonnull List<Argument> arguments, @Nonnull Tree entropySources) {
        for (Argument argument : arguments) {
            if (argument instanceof RegularArgument regular
                    && regular.keywordArgument() != null
                    && PREFIX.equals(Objects.requireNonNull(regular.keywordArgument()).name())) {
                return regular.expression();
            }
        }
        if (!arguments.isEmpty()
                && arguments.get(0) instanceof RegularArgument first
                && first.keywordArgument() == null
                && first.expression() != entropySources) {
            return first.expression();
        }
        return null;
    }
}
