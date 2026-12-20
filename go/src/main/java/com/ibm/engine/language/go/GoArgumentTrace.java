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
import com.ibm.engine.language.go.tree.FunctionInvocationWIthIdentifiersTree;
import com.ibm.engine.language.go.tree.IdentifierWithBlockTree;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.IDetectionRule;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.go.symbols.Symbol;
import org.sonar.go.utils.ExpressionUtils;
import org.sonar.go.utils.VariableHelper;
import org.sonar.plugins.go.api.AssignmentExpressionTree;
import org.sonar.plugins.go.api.BlockTree;
import org.sonar.plugins.go.api.CompositeLiteralTree;
import org.sonar.plugins.go.api.ExpressionStatementTree;
import org.sonar.plugins.go.api.FunctionInvocationTree;
import org.sonar.plugins.go.api.IdentifierTree;
import org.sonar.plugins.go.api.LoopTree;
import org.sonar.plugins.go.api.MemberSelectTree;
import org.sonar.plugins.go.api.StarExpressionTree;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.UnaryExpressionTree;
import org.sonar.plugins.go.api.VariableDeclarationTree;

/** Resolves a depending argument to its producer in the enclosing Go block. */
final class GoArgumentTrace {
    // Only a pointer dereference can revisit statements. Bound cyclic or deeply indirect input.
    private static final int MAX_POINTER_HOPS = 32;

    private GoArgumentTrace() {}

    @Nonnull
    static Tree wrap(@Nonnull Tree expression, @Nonnull BlockTree block) {
        return wrap(unwrap(expression), block, List.of());
    }

    @Nonnull
    private static Tree wrap(
            @Nonnull Tree value, @Nonnull BlockTree block, @Nonnull List<IdentifierTree> assigned) {
        return switch (value) {
            case IdentifierTree id -> new IdentifierWithBlockTree(id, block);
            case FunctionInvocationTree call ->
                    new FunctionInvocationWIthIdentifiersTree(call, assigned, block);
            case CompositeLiteralTree literal ->
                    new CompositeLiteralWithBlockTree(literal, assigned, block);
            default -> value;
        };
    }

    @Nonnull
    static Optional<Tree> resolve(
            @Nonnull IdentifierWithBlockTree use,
            @Nullable Symbol target,
            @Nonnull IDetectionRule<Tree> rule) {
        if (target == null || target != use.identifierTree().symbol()) {
            return Optional.empty();
        }
        List<Tree> statements = preceding(use.identifierTree(), use.blockTree());
        if (rule instanceof DetectionRule<Tree> detection
                && detection
                        .matchers()
                        .getMethodNamesSerializable()
                        .contains(GoLanguageTranslation.CONSTRUCTOR)) {
            return GoStructTrace.resolve(use, statements);
        }
        return producer(target, statements, use.blockTree());
    }

    /** Inline results have no variable, and a reassigned variable can have several producers. */
    static final class ReceiverSymbol extends Symbol {
        @Nonnull private final Tree producer;

        ReceiverSymbol(@Nonnull Tree producer) {
            super("UNKNOWN");
            this.producer = producer;
        }
    }

    /** Only the declared argument may receive the traced object. */
    static boolean receives(
            @Nonnull FunctionInvocationWIthIdentifiersTree call,
            int index,
            @Nullable Symbol receiver) {
        var arguments = call.arguments();
        if (!(receiver instanceof ReceiverSymbol source)
                || arguments == null
                || index >= arguments.size()) {
            return false;
        }
        Tree argument = ExpressionUtils.skipParentheses(arguments.get(index));
        if (argument instanceof UnaryExpressionTree unary
                && unary.operator() == UnaryExpressionTree.Operator.ADDRESS_OF) {
            argument = ExpressionUtils.skipParentheses(unary.operand());
        }
        if (source.producer instanceof CompositeLiteralWithBlockTree literal) {
            return argument == literal.compositeLiteralTree()
                    || (argument instanceof IdentifierTree id
                            && GoStructTrace.isReceiver(
                                    literal.compositeLiteralTree(),
                                    id,
                                    preceding(id, call.blockTree())));
        }
        if (source.producer instanceof FunctionInvocationWIthIdentifiersTree factory) {
            if (argument instanceof IdentifierTree id && id.symbol() != null) {
                var producer =
                        producer(id.symbol(), preceding(id, call.blockTree()), call.blockTree());
                return producer.orElse(null) instanceof FunctionInvocationWIthIdentifiersTree result
                        && result.invocation() == factory.invocation();
            }
            return argument == factory.invocation();
        }
        return false;
    }

    /** A field reads its right-hand side at the write, even when the struct is used much later. */
    @Nonnull
    static Optional<Tree> fieldValue(@Nonnull Tree expression, @Nonnull BlockTree block) {
        Tree value = ExpressionUtils.skipParentheses(expression);
        while (value instanceof IdentifierTree id) {
            Tree assigned = assignmentBefore(id, block);
            if (assigned == null) {
                return Optional.empty();
            }
            value = ExpressionUtils.skipParentheses(assigned);
        }
        return Optional.of(value);
    }

    @Nullable private static Tree assignmentBefore(@Nonnull IdentifierTree id, @Nonnull BlockTree block) {
        Symbol target = id.symbol();
        if (target == null) {
            return null;
        }
        for (Tree statement : preceding(id, block).reversed()) {
            Write write = writeTo(statement, target);
            if (write != null) {
                return write.value();
            }
            if (hasNestedWrite(statement, target)) {
                return null;
            }
        }
        // An enclosing constant may have a single initializer outside this block.
        Tree outer = target.getSafeValue();
        return outer != null
                        && outer.textRange().end().compareTo(block.textRange().start()) <= 0
                        && outer.textRange().end().compareTo(id.textRange().start()) <= 0
                ? outer
                : null;
    }

    @Nonnull
    private static List<Tree> preceding(@Nonnull IdentifierTree use, @Nonnull BlockTree block) {
        List<Tree> statements = block.statementOrExpressions();
        int readBefore = statements.size();
        var useSite = use.textRange().start();
        while (readBefore > 0
                && statements.get(readBefore - 1).textRange().end().compareTo(useSite) > 0) {
            readBefore--;
        }
        return statements.subList(0, readBefore);
    }

    /**
     * Walk backwards through value copies at their assignment sites. A pointer copies an address
     * instead: for {@code p := &key}, the value of key is read at {@code *p}, not at {@code &key}.
     */
    @Nonnull
    private static Optional<Tree> producer(
            @Nonnull Symbol target, @Nonnull List<Tree> statements, @Nonnull BlockTree block) {
        int readBefore = statements.size();
        int cursor = readBefore;
        int pointerHops = 0;
        while (cursor > 0) {
            Tree statement = statements.get(--cursor);
            Write write = writeTo(statement, target);
            if (write == null) {
                if (hasNestedWrite(statement, target)) {
                    // A branch or loop may have replaced the earlier value.
                    return Optional.empty();
                }
                continue;
            }
            Tree rhs = ExpressionUtils.skipParentheses(write.value());
            Tree value = unwrap(rhs);
            if (!(value instanceof IdentifierTree alias)) {
                return Optional.of(wrap(value, block, write.assigned()));
            }
            if (rhs instanceof StarExpressionTree) {
                // A snapshot such as copy := *p must ignore writes after the copy.
                readBefore = cursor;
            } else if (takesVariableAddress(rhs)) {
                if (++pointerHops > MAX_POINTER_HOPS) {
                    return Optional.empty();
                }
                // Revisit intervening writes, now tracking the pointee instead of the pointer.
                cursor = readBefore;
            }
            target = alias.symbol();
            if (target == null) {
                return Optional.empty();
            }
        }
        return Optional.empty();
    }

    private static boolean takesVariableAddress(@Nonnull Tree expression) {
        return expression instanceof UnaryExpressionTree unary
                && unary.operator() == UnaryExpressionTree.Operator.ADDRESS_OF
                && ExpressionUtils.skipParentheses(unary.operand()) instanceof IdentifierTree;
    }

    private static boolean hasNestedWrite(@Nonnull Tree statement, @Nonnull Symbol target) {
        if (statement instanceof LoopTree loop
                && VariableHelper.getRangeVariables(loop).stream()
                        .anyMatch(variable -> variable.identifier().symbol() == target)) {
            return true;
        }
        return statement.descendants().anyMatch(child -> writeTo(child, target) != null);
    }

    // Keep the assignment target for receiver rules. By-reference calls only return an error.
    private record Write(@Nonnull Tree value, @Nonnull List<IdentifierTree> assigned) {}

    /** Compound assignments and increments write a new value that we cannot evaluate. */
    record Assignment(@Nonnull List<? extends Tree> targets, @Nonnull List<Tree> values) {}

    @Nullable static Assignment assignmentOf(@Nonnull Tree statement) {
        if (statement instanceof VariableDeclarationTree declaration) {
            return new Assignment(declaration.identifiers(), declaration.initializers());
        }
        if (statement instanceof AssignmentExpressionTree assignment) {
            return new Assignment(
                    ExpressionUtils.expressions(assignment.leftHandSide()),
                    assignment.operator() == AssignmentExpressionTree.Operator.EQUAL
                            ? ExpressionUtils.expressions(assignment.statementOrExpression())
                            : List.of());
        }
        if (statement instanceof UnaryExpressionTree unary
                && (unary.operator() == UnaryExpressionTree.Operator.INCREMENT
                        || unary.operator() == UnaryExpressionTree.Operator.DECREMENT)) {
            return new Assignment(List.of(unary.operand()), List.of());
        }
        return null;
    }

    @Nullable private static Write writeTo(@Nonnull Tree statement, @Nonnull Symbol target) {
        Assignment assignment = assignmentOf(statement);
        if (assignment != null) {
            // Keep unresolved writes as barriers rather than falling back to an older value.
            return assignedValue(
                    assignment.targets(),
                    assignment.values().isEmpty() ? List.of(statement) : assignment.values(),
                    target);
        }
        if (statement instanceof ExpressionStatementTree expression
                && initializesByReference(expression.expression(), target)) {
            return new Write(expression.expression(), List.of());
        }
        return null;
    }

    @Nullable private static Write assignedValue(
            @Nonnull List<? extends Tree> targets,
            @Nonnull List<Tree> values,
            @Nonnull Symbol target) {
        for (int i = targets.size() - 1; i >= 0; i--) {
            Tree lhs = parameterOwner(ExpressionUtils.skipParentheses(targets.get(i)));
            if (lhs instanceof IdentifierTree id && id.symbol() == target) {
                // A single multi-result call supplies every target; otherwise pair by index.
                if (values.size() == 1) {
                    return new Write(values.getFirst(), List.of(id));
                }
                return values.size() == targets.size()
                        ? new Write(values.get(i), List.of(id))
                        : null;
            }
        }
        for (Tree value : values) {
            if (initializesByReference(value, target)) {
                return new Write(value, List.of());
            }
        }
        return null;
    }

    /** These calls return an error and write their result through the first argument. */
    private static boolean initializesByReference(@Nonnull Tree value, @Nonnull Symbol target) {
        if (!(ExpressionUtils.skipParentheses(value) instanceof FunctionInvocationTree call)
                || !(call.memberSelect() instanceof MemberSelectTree method)
                || call.arguments() == null
                || call.arguments().isEmpty()) {
            return false;
        }
        boolean parameters = ExpressionUtils.isOfType(method, "crypto/dsa", "GenerateParameters");
        if (!parameters && !ExpressionUtils.isOfType(method, "crypto/dsa", "GenerateKey")) {
            return false;
        }
        Tree output = unwrap(call.arguments().getFirst());
        Tree owner = parameters ? parameterOwner(output) : output;
        return owner instanceof IdentifierTree id && id.symbol() == target;
    }

    /**
     * Both {@code key.Parameters = *params} and {@code GenerateParameters(&key.Parameters, ...)}
     * initialize the parameters of this key.
     */
    @Nonnull
    private static Tree parameterOwner(@Nonnull Tree expression) {
        if (expression instanceof MemberSelectTree field
                && "Parameters".equals(field.identifier().name())) {
            return unwrap(field.expression());
        }
        return expression;
    }

    /** Follow pointer expressions and the public half of a key, preserving package references. */
    @Nonnull
    private static Tree unwrap(@Nonnull Tree expression) {
        Tree value = ExpressionUtils.skipParentheses(expression);
        while (true) {
            if (value instanceof UnaryExpressionTree unary
                    && unary.operator() == UnaryExpressionTree.Operator.ADDRESS_OF) {
                value = ExpressionUtils.skipParentheses(unary.operand());
            } else if (value instanceof StarExpressionTree star) {
                value = ExpressionUtils.skipParentheses(star.operand());
            } else if (value instanceof MemberSelectTree member
                    && "PublicKey".equals(member.identifier().name())) {
                value = ExpressionUtils.skipParentheses(member.expression());
            } else {
                return value;
            }
        }
    }
}
