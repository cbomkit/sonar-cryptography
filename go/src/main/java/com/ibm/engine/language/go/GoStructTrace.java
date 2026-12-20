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
package com.ibm.engine.language.go;

import com.ibm.engine.language.go.tree.CompositeLiteralWithBlockTree;
import com.ibm.engine.language.go.tree.IdentifierWithBlockTree;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.go.symbols.Symbol;
import org.sonar.go.utils.ExpressionUtils;
import org.sonar.go.utils.VariableHelper;
import org.sonar.plugins.go.api.BlockTree;
import org.sonar.plugins.go.api.CompositeLiteralTree;
import org.sonar.plugins.go.api.FunctionInvocationTree;
import org.sonar.plugins.go.api.IdentifierTree;
import org.sonar.plugins.go.api.LoopTree;
import org.sonar.plugins.go.api.MemberSelectTree;
import org.sonar.plugins.go.api.StarExpressionTree;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.UnaryExpressionTree;

/** Replays local struct writes up to a use or the end of a block. Only pointers share storage. */
final class GoStructTrace {
    @Nonnull private final Map<Symbol, Reference> bindings = new HashMap<>();

    /** A struct variable keeps its address when assigned a new value. */
    private static final class Storage {
        @Nullable private CompositeLiteralTree literal;
        @Nonnull private Map<String, Tree> fields = new HashMap<>();

        private void assign(@Nullable Storage source) {
            literal = source == null ? null : source.literal;
            // Replacing a whole struct ends the previous literal's writes at this address.
            fields = source == null ? new HashMap<>() : new HashMap<>(source.fields);
        }
    }

    /** A definite reference has one target. A possible alias can only invalidate its targets. */
    private record Reference(boolean pointer, boolean definite, @Nonnull Set<Storage> targets) {
        private static final Reference UNKNOWN = new Reference(false, false, Set.of());

        private Reference(@Nonnull Storage storage) {
            this(false, true, Set.of(storage));
        }

        @Nullable private Storage single() {
            return definite ? targets.iterator().next() : null;
        }

        @Nonnull
        private Reference copy() {
            if (pointer) {
                return this;
            }
            if (!definite) {
                return UNKNOWN;
            }
            Storage snapshot = new Storage();
            snapshot.assign(single());
            return new Reference(snapshot);
        }

        @Nonnull
        private Reference merge(@Nonnull Reference other) {
            Set<Storage> possible = new HashSet<>(targets);
            possible.addAll(other.targets);
            return new Reference(true, false, possible);
        }

        private void writeField(@Nonnull String name, @Nullable Tree value) {
            for (Storage storage : targets) {
                if (definite && value != null) {
                    storage.fields.put(name, value);
                } else {
                    storage.fields.remove(name);
                }
            }
        }
    }

    @Nonnull
    static Optional<Tree> resolve(
            @Nonnull IdentifierWithBlockTree use, @Nonnull List<Tree> preceding) {
        GoStructTrace trace = new GoStructTrace();
        for (Tree statement : preceding) {
            trace.visitStatement(statement);
        }
        Storage value = trace.reference(use.identifierTree()).single();
        if (value == null || value.literal == null) {
            return Optional.empty();
        }
        return Optional.of(
                new CompositeLiteralWithBlockTree(
                        value.literal,
                        List.of(use.identifierTree()),
                        use.blockTree(),
                        value.fields));
    }

    /**
     * A local's original field map follows writes until replacement. Calls see immutable copies.
     */
    record Fields(Map<String, Tree> atBlockEnd, Set<Map<String, Tree>> atCalls) {
        Fields(Map<String, Tree> atBlockEnd) {
            this(atBlockEnd, new LinkedHashSet<>());
        }
    }

    @Nonnull
    static Map<CompositeLiteralTree, Fields> fieldsIn(@Nonnull BlockTree block) {
        GoStructTrace trace = new GoStructTrace();
        Map<CompositeLiteralTree, Fields> fields = new IdentityHashMap<>();
        for (Tree statement : block.statementOrExpressions()) {
            // Arguments are evaluated before assigning the results of a call.
            if (!fields.isEmpty()) {
                trace.captureArguments(statement, fields);
            }
            var assignment = trace.visitStatement(statement);
            if (assignment == null) {
                continue;
            }
            for (Tree target : assignment.targets()) {
                Storage storage = trace.reference(target).single();
                if (storage != null && storage.literal != null) {
                    fields.computeIfAbsent(storage.literal, ignored -> new Fields(storage.fields));
                }
            }
        }
        return fields;
    }

    private void captureArguments(Tree tree, Map<CompositeLiteralTree, Fields> fields) {
        if (tree instanceof BlockTree) {
            return;
        }
        if (tree instanceof FunctionInvocationTree call && call.arguments() != null) {
            String owner = packageOf(call.memberSelect());
            if (owner != null) {
                call.arguments().forEach(argument -> captureArgument(argument, owner, fields));
            }
        }
        tree.children().forEach(child -> captureArguments(child, fields));
    }

    /** A call into the struct's own package consumes it. Logging it elsewhere does not. */
    private void captureArgument(
            Tree argument, String owner, Map<CompositeLiteralTree, Fields> fields) {
        Storage storage = reference(argument).single();
        if (storage == null
                || storage.literal == null
                || !owner.equals(packageOf(storage.literal.type()))) {
            return;
        }
        Fields local = fields.get(storage.literal);
        if (local != null) {
            local.atCalls().add(Map.copyOf(storage.fields));
        }
    }

    @Nullable private static String packageOf(Tree tree) {
        if (tree instanceof MemberSelectTree member
                && member.expression() instanceof IdentifierTree owner
                && owner.packageName() != null
                && !owner.packageName().isEmpty()
                && !"UNKNOWN".equals(owner.packageName())) {
            return owner.packageName();
        }
        return null;
    }

    @Nullable private GoArgumentTrace.Assignment visitStatement(@Nonnull Tree statement) {
        var assignment = visit(statement, true);
        // A nested write can invalidate a setting but cannot establish a definite value.
        statement.descendants().forEach(child -> visit(child, false));
        return assignment;
    }

    @Nullable private GoArgumentTrace.Assignment visit(@Nonnull Tree statement, boolean definite) {
        var assignment = GoArgumentTrace.assignmentOf(statement);
        if (assignment != null) {
            assign(assignment.targets(), assignment.values(), definite);
        } else if (statement instanceof LoopTree loop) {
            for (var variable : VariableHelper.getRangeVariables(loop)) {
                bind(variable.identifier(), Reference.UNKNOWN, false);
            }
        }
        return assignment;
    }

    private void assign(
            @Nonnull List<? extends Tree> targets, @Nonnull List<Tree> values, boolean definite) {
        // Go evaluates all operands before storing any of the results of a parallel assignment.
        List<Runnable> writes = new ArrayList<>();
        for (int i = 0; i < targets.size(); i++) {
            Tree target = ExpressionUtils.skipParentheses(targets.get(i));
            Tree value = targets.size() == values.size() ? values.get(i) : null;
            if (target instanceof MemberSelectTree field) {
                Reference owner = reference(field.expression());
                writes.add(
                        () -> owner.writeField(field.identifier().name(), definite ? value : null));
            } else if (target instanceof IdentifierTree id) {
                Reference source = value == null ? Reference.UNKNOWN : reference(value).copy();
                writes.add(() -> bind(id, source, definite));
            } else if (target instanceof StarExpressionTree star) {
                Reference owner = reference(star.operand());
                Storage source =
                        definite && owner.definite() && value != null
                                ? reference(value).copy().single()
                                : null;
                writes.add(() -> owner.targets().forEach(storage -> storage.assign(source)));
            }
        }
        writes.forEach(Runnable::run);
    }

    private void bind(@Nonnull IdentifierTree id, @Nonnull Reference source, boolean definite) {
        Symbol symbol = id.symbol();
        if (symbol == null) {
            return;
        }
        Reference previous = bindings.getOrDefault(symbol, Reference.UNKNOWN);
        if (source.pointer() || previous.pointer()) {
            bindings.put(symbol, definite ? source : previous.merge(source));
        } else if (previous.definite()) {
            previous.single().assign(definite ? source.single() : null);
        } else if (definite && source.definite()) {
            bindings.put(symbol, source);
        }
    }

    @Nonnull
    private Reference reference(@Nonnull Tree expression) {
        Tree value = ExpressionUtils.skipParentheses(expression);
        if (value instanceof IdentifierTree id) {
            return bindings.getOrDefault(id.symbol(), Reference.UNKNOWN);
        }
        if (value instanceof CompositeLiteralTree literal) {
            Storage storage = new Storage();
            storage.literal = literal;
            storage.fields.putAll(CompositeLiteralWithBlockTree.literalFields(literal));
            return new Reference(storage);
        }
        if (value instanceof UnaryExpressionTree unary
                && unary.operator() == UnaryExpressionTree.Operator.ADDRESS_OF) {
            Tree operand = ExpressionUtils.skipParentheses(unary.operand());
            if (operand instanceof IdentifierTree id && id.symbol() != null) {
                bindings.computeIfAbsent(id.symbol(), ignored -> new Reference(new Storage()));
            }
            Reference target = reference(operand);
            return new Reference(true, target.definite(), target.targets());
        }
        if (value instanceof StarExpressionTree star) {
            Reference target = reference(star.operand());
            return new Reference(false, target.definite(), target.targets());
        }
        return Reference.UNKNOWN;
    }
}
