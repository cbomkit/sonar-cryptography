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

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.symbols.Usage;
import org.sonar.plugins.python.api.tree.AliasedName;
import org.sonar.plugins.python.api.tree.AnnotatedAssignment;
import org.sonar.plugins.python.api.tree.ArgList;
import org.sonar.plugins.python.api.tree.AssignmentStatement;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.DelStatement;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.ExpressionList;
import org.sonar.plugins.python.api.tree.FunctionDef;
import org.sonar.plugins.python.api.tree.ImportFrom;
import org.sonar.plugins.python.api.tree.ImportName;
import org.sonar.plugins.python.api.tree.ListLiteral;
import org.sonar.plugins.python.api.tree.Name;
import org.sonar.plugins.python.api.tree.NoneExpression;
import org.sonar.plugins.python.api.tree.Parameter;
import org.sonar.plugins.python.api.tree.ParameterList;
import org.sonar.plugins.python.api.tree.ParenthesizedExpression;
import org.sonar.plugins.python.api.tree.QualifiedExpression;
import org.sonar.plugins.python.api.tree.RegularArgument;
import org.sonar.plugins.python.api.tree.Statement;
import org.sonar.plugins.python.api.tree.Token;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * Traces Python expressions and identifies their modules and receivers.
 *
 * <p>For {@code cipher = AES.new(key, mode)}, the engine's {@link
 * com.ibm.engine.detection.TraceSymbol} carries the symbol for {@code cipher} forward to the {@code
 * encrypt} rule. This resolver works backwards from {@code cipher.encrypt(data)} to find the call
 * that created {@code cipher}. Two assignments can share the same symbol, so the engine needs both
 * checks before it can attach the action to the constructor.
 */
final class PythonExpressionResolver {
    // A wrapper can call itself. Bound the entire chain, including aliases and parentheses.
    private static final int MAX_TRACE_DEPTH = 32;

    private PythonExpressionResolver() {}

    /**
     * Follows a name back to the expression that supplied its value. For example, given {@code
     * digest = SHA256.new(data)} and {@code alias = digest}, tracing {@code alias} returns the call
     * {@code SHA256.new(data)}. The caller decides how to interpret that expression.
     */
    @Nonnull
    static Optional<Expression> traceVariable(@Nonnull Expression expression) {
        Expression current = expression;
        for (int depth = 0; depth < MAX_TRACE_DEPTH; depth++) {
            if (current instanceof ParenthesizedExpression parens) {
                current = parens.expression();
                continue;
            }
            if (!(current instanceof Name name)) {
                return Optional.of(current);
            }

            Symbol symbol = name.symbol();
            if (symbol == null) {
                // Preserve the original expression without inventing a module for it.
                return Optional.of(name);
            }

            Usage definition = definitionAt(definitions(symbol), name);
            if (definition == null) {
                return Optional.empty();
            }
            if (definition.kind() == Usage.Kind.IMPORT) {
                // Keep the symbol: it carries the fully qualified name even for an import alias.
                return Optional.of(name);
            }

            Optional<Expression> source =
                    switch (definition.kind()) {
                        case ASSIGNMENT_LHS -> getAssignedValue(definition, name);
                        case PARAMETER -> getArgumentFromSingleCaller(definition, name);
                        default -> Optional.empty();
                    };
            if (source.isEmpty()) {
                return Optional.empty();
            }
            current = source.get();
        }
        return Optional.empty();
    }

    /** Sonar records a deleted name as OTHER, just like a read. It ends a binding instead. */
    @Nonnull
    static List<Usage> definitions(@Nonnull Symbol symbol) {
        return symbol.usages().stream()
                .filter(usage ->
                        usage.kind() != Usage.Kind.OTHER
                                || usage.tree() instanceof Name name
                                        && skipEnclosingParentheses(name).parent()
                                                instanceof DelStatement)
                .toList();
    }

    /**
     * Find the last binding before this read, irrespective of the order Sonar reports usages.
     * Select the write before trying to resolve it: an unknown or conditional overwrite must never
     * expose an earlier value.
     */
    @Nullable static Usage definitionAt(@Nonnull List<Usage> writes, @Nonnull Name use) {
        if (writes.size() == 1) {
            return writes.getFirst();
        }

        Tree scope = scopeOf(use);
        Usage latest = null;
        for (Usage write : writes) {
            // Source order does not tell us when a closure runs.
            if (scopeOf(write.tree()) != scope || write.kind() == Usage.Kind.GLOBAL_DECLARATION) {
                return null;
            }
            Tree statement = bindingStatement(write);
            if (!precedes(statement, use)) {
                // A later write in the same loop may precede the read on the next iteration.
                if (sharesLoop(write.tree(), use, scope)) {
                    return null;
                }
                continue;
            }
            if (latest == null || precedes(latest.tree(), write.tree())) {
                latest = write;
            }
        }
        if (latest == null) {
            return null;
        }
        // An uncertain alias can invalidate an attribute but cannot establish its value.
        return switch (latest.kind()) {
            case ASSIGNMENT_LHS -> inEnclosingBlock(bindingStatement(latest), use) ? latest : null;
            case PARAMETER, IMPORT -> latest;
            default -> null;
        };
    }

    /** The old binding is still visible while evaluating the right-hand side of x = f(x). */
    @Nonnull
    private static Tree bindingStatement(@Nonnull Usage write) {
        Tree parent = write.tree().parent();
        if (parent instanceof ExpressionList targets
                && targets.parent() instanceof AssignmentStatement assignment) {
            return assignment;
        }
        return parent instanceof AnnotatedAssignment ? parent : write.tree();
    }

    @Nonnull
    private static Tree scopeOf(@Nonnull Tree tree) {
        Tree current = tree;
        while (current.parent() != null
                && !current.is(
                        Tree.Kind.FUNCDEF,
                        Tree.Kind.LAMBDA,
                        Tree.Kind.CLASSDEF,
                        Tree.Kind.GENERATOR_EXPR)) {
            current = current.parent();
        }
        return current;
    }

    private static boolean sharesLoop(@Nonnull Tree write, @Nonnull Name use, @Nonnull Tree scope) {
        for (Tree ancestor = use.parent();
                ancestor != null && ancestor != scope;
                ancestor = ancestor.parent()) {
            if (ancestor.is(Tree.Kind.FOR_STMT, Tree.Kind.WHILE_STMT)
                    && isAncestor(ancestor, write)) {
                return true;
            }
        }
        return false;
    }

    @Nonnull
    private static Optional<Expression> getAssignedValue(
            @Nonnull Usage definition, @Nonnull Name use) {
        Expression value =
                definition.tree() instanceof Name target ? singleAssignedValue(target) : null;

        // A later assignment cannot explain an earlier read, including the `x` in `x = f(x)`.
        return value != null && precedes(value, use) && inEnclosingBlock(value.parent(), use)
                ? Optional.of(value)
                : Optional.empty();
    }

    /** In {@code a, b = derive()}, the full result cannot be attributed to either target. */
    @Nullable static Expression singleAssignedValue(@Nonnull Expression target) {
        Tree parent = target.parent();
        if (parent instanceof AnnotatedAssignment annotated && annotated.variable() == target) {
            return annotated.assignedValue();
        }
        if (parent instanceof ExpressionList targets
                && targets.expressions().size() == 1
                && targets.commas().isEmpty()
                && targets.parent() instanceof AssignmentStatement assignment) {
            return assignment.assignedValue();
        }
        return null;
    }

    /** A definition inside a branch does not establish a value after the branch. */
    static boolean inEnclosingBlock(@Nonnull Tree statement, @Nonnull Tree use) {
        return isAncestor(statement.parent(), use);
    }

    private static boolean isAncestor(@Nullable Tree ancestor, @Nonnull Tree tree) {
        for (Tree current = tree.parent(); current != null; current = current.parent()) {
            if (current == ancestor) {
                return true;
            }
        }
        return false;
    }

    static boolean precedes(@Nonnull Tree value, @Nonnull Tree use) {
        Token end = value.lastToken();
        Token start = use.firstToken();
        return end.line() < start.line()
                || (end.line() == start.line() && end.column() < start.column());
    }

    /**
     * For {@code def derive(pin, rounds)}, a single call {@code derive(rounds=1000, pin=42)}
     * supplies {@code 1000} for {@code rounds}. With multiple callers, choosing one would attach
     * its value to every use of the wrapper.
     */
    @Nonnull
    private static Optional<Expression> getArgumentFromSingleCaller(
            @Nonnull Usage definition, @Nonnull Name parameterName) {
        if (!(definition.tree().parent() instanceof Parameter parameter)
                || !(parameter.parent() instanceof ParameterList parameters)
                || !(parameters.parent() instanceof FunctionDef function)) {
            return Optional.empty();
        }

        // A decorator can change which arguments reach the original function.
        Symbol functionSymbol = function.name().symbol();
        if (functionSymbol == null || !function.decorators().isEmpty()) {
            return Optional.empty();
        }

        // Require a direct call `derive(...)`, not a reference such as `register(derive)`.
        Usage caller = getOnlyUsageExcluding(functionSymbol, Usage.Kind.FUNC_DECLARATION);
        if (caller == null
                || !(caller.tree().parent() instanceof CallExpression call)
                || call.callee() != caller.tree()) {
            return Optional.empty();
        }
        return PythonNamedArgumentBinder.extractArgumentFromMethodCaller(
                        function, call, parameterName.name())
                .map(RegularArgument.class::cast)
                .map(RegularArgument::expression);
    }

    /** Returns the sole remaining usage, or null if there are none or more than one. */
    @Nullable private static Usage getOnlyUsageExcluding(
            @Nonnull Symbol symbol, @Nonnull Usage.Kind ignoredKind) {
        Usage match = null;
        for (Usage usage : symbol.usages()) {
            if (usage.kind() == ignoredKind) {
                continue;
            }
            if (match != null) {
                return null;
            }
            match = usage;
        }
        return match;
    }

    @Nonnull
    static Expression skipEnclosingParentheses(@Nonnull Expression expression) {
        while (expression.parent() instanceof ParenthesizedExpression parens) {
            expression = parens;
        }
        return expression;
    }

    /** A generated key reaches C(key), but not a call that merely takes it as data. */
    @Nonnull
    static Optional<CallExpression> cipherForKey(
            @Nonnull CallExpression source, @Nonnull Expression use) {
        return argumentOf(use, "key")
                .filter(call -> {
                    String generator = getQualifiedName(source).orElse("");
                    return getQualifiedName(call)
                            .map(type -> generator.equals(type + ".generate_key"))
                            .orElse(false);
                });
    }

    @Nonnull
    static Optional<CallExpression> multiFernetFor(@Nonnull Expression instance) {
        if (instance.parent() instanceof ExpressionList elements
                && elements.parent() instanceof ListLiteral list) {
            return argumentOf(list, "fernets")
                    .filter(call ->
                            "cryptography.fernet.MultiFernet"
                                    .equals(getQualifiedName(call).orElse(null)));
        }
        return Optional.empty();
    }

    @Nonnull
    private static Optional<CallExpression> argumentOf(
            @Nonnull Expression use, @Nonnull String parameter) {
        Expression value = skipEnclosingParentheses(use);
        if (value.parent() instanceof RegularArgument argument
                && argument.expression() == value
                && argument.parent() instanceof ArgList args
                && args.parent() instanceof CallExpression call
                && PythonNamedArgumentBinder.findArgumentByKeyword(parameter, 0, call.arguments())
                                .orElse(null)
                        == argument) {
            return Optional.of(call);
        }
        return Optional.empty();
    }

    /**
     * Uses the symbol's qualified name. For example, after {@code from Crypto.Hash import SHA256 as
     * D}, {@code D} resolves to {@code Crypto.Hash.SHA256}.
     */
    @Nonnull
    static Optional<String> getQualifiedName(@Nonnull Expression expression) {
        Symbol symbol = null;
        if (expression instanceof Name name) {
            symbol = name.symbol();
        } else if (expression instanceof QualifiedExpression qualified) {
            symbol = qualified.symbol();
        } else if (expression instanceof CallExpression call) {
            symbol = call.calleeSymbol();
        }
        return Optional.ofNullable(symbol).map(Symbol::fullyQualifiedName);
    }

    /**
     * The qualified name of the called function, also when Sonar cannot name it because it is
     * reached through an attribute or a parameter. For {@code cls.binding.generate_parameters()}
     * with {@code binding = dh} in the class body, this is {@code ...asymmetric.dh
     * .generate_parameters}.
     */
    @Nonnull
    static Optional<String> getCalleeName(
            @Nonnull CallExpression call, @Nonnull PythonFileFacts facts) {
        // Sonar names `Key.binding.f` after the class even when `binding` holds a module.
        if (call.callee() instanceof QualifiedExpression member) {
            Optional<String> name = resolveReference(member, facts, 0);
            if (name.isPresent()) {
                return name;
            }
        }
        return getQualifiedName(call).or(() -> resolveReference(call.callee(), facts, 0));
    }

    /**
     * Like {@link #traceVariable}, and also follows a class attribute to its value. For {@code
     * self.params} with {@code self.params = dh.generate_parameters()} in {@code __init__}, this is
     * the call.
     */
    @Nonnull
    static Optional<Expression> traceValue(
            @Nonnull Expression expression, @Nonnull PythonFileFacts facts) {
        Expression current = expression;
        for (int depth = 0; depth < MAX_TRACE_DEPTH; depth++) {
            Optional<Expression> source = traceVariable(current);
            if (source.orElse(null) instanceof QualifiedExpression member) {
                Optional<Expression> value = PythonClassAttributes.valueOf(member, facts);
                if (value.isPresent()) {
                    current = value.get();
                    continue;
                }
            }
            return source;
        }
        return Optional.empty();
    }

    /**
     * Names the module, class or function that an expression refers to, through aliases, class
     * attributes and the argument of a single caller. A value that can vary at run time, such as an
     * attribute written twice or a parameter with two callers, has no name.
     */
    @Nonnull
    private static Optional<String> resolveReference(
            @Nonnull Expression expression, @Nonnull PythonFileFacts facts, int depth) {
        if (depth >= MAX_TRACE_DEPTH) {
            return Optional.empty();
        }
        Expression source = traceValue(expression, facts).orElse(null);
        if (source == null) {
            return expression instanceof Name name ? importIgnoringNone(name) : Optional.empty();
        }
        if (source instanceof Name name) {
            // Tracing stops at an import, whose symbol carries the qualified name.
            return getQualifiedName(name).or(() -> fromWildcardImport(name, facts));
        }
        if (!(source instanceof QualifiedExpression member)) {
            return Optional.empty();
        }
        String attribute = "." + member.name().name();
        if (member.qualifier() instanceof QualifiedExpression owner) {
            Optional<Expression> value = PythonClassAttributes.valueOf(owner, facts);
            if (value.isPresent()) {
                return resolveReference(value.get(), facts, depth + 1)
                        .map(name -> name + attribute);
            }
        }
        return getQualifiedName(member)
                .or(() ->
                        resolveReference(member.qualifier(), facts, depth + 1)
                                .map(name -> name + attribute));
    }

    /**
     * For {@code try: from m import ec} with {@code except ImportError: ec = None}, a call on
     * {@code ec} only succeeds when it holds the import, so the fallback cannot reach another
     * module.
     */
    @Nonnull
    private static Optional<String> importIgnoringNone(@Nonnull Name name) {
        Symbol symbol = name.symbol();
        if (symbol == null) {
            return Optional.empty();
        }
        Usage imported = null;
        for (Usage usage : symbol.usages()) {
            if (!usage.isBindingUsage()) {
                continue;
            }
            if (usage.kind() == Usage.Kind.IMPORT && imported == null) {
                imported = usage;
            } else if (usage.kind() != Usage.Kind.ASSIGNMENT_LHS
                    || !(usage.tree() instanceof Name target)
                    || !(singleAssignedValue(target) instanceof NoneExpression)) {
                return Optional.empty();
            }
        }
        return imported == null ? Optional.empty() : importedName(imported.tree());
    }

    /** The qualified name that an import binds, as {@code a.b.c} for {@code from a.b import c}. */
    @Nonnull
    private static Optional<String> importedName(@Nonnull Tree binding) {
        Tree tree = binding.parent();
        while (tree != null && !(tree instanceof AliasedName)) {
            tree = tree instanceof Statement ? null : tree.parent();
        }
        if (!(tree instanceof AliasedName aliased)) {
            return Optional.empty();
        }
        List<Name> names = aliased.dottedName().names();
        if (aliased.parent() instanceof ImportName) {
            // `import a.b.c` binds `a`, while `import a.b.c as d` binds `a.b.c`.
            return Optional.of(aliased.alias() == null ? names.getFirst().name() : dotted(names));
        }
        if (aliased.parent() instanceof ImportFrom statement
                && statement.module() != null
                && statement.dottedPrefixForModule().isEmpty()) {
            return Optional.of(dotted(statement.module().names()) + "." + dotted(names));
        }
        return Optional.empty();
    }

    @Nonnull
    static String dotted(@Nonnull List<Name> names) {
        return names.stream().map(Name::name).collect(Collectors.joining("."));
    }

    /**
     * Sonar gives no symbol to a name that an unresolved {@code from module import *} supplies.
     * With a single such import in the file, the name can only come from it or nowhere.
     */
    @Nonnull
    private static Optional<String> fromWildcardImport(
            @Nonnull Name name, @Nonnull PythonFileFacts facts) {
        if (name.symbol() != null) {
            return Optional.empty();
        }
        return facts.wildcardModule().map(module -> module + "." + name.name());
    }

    /**
     * For {@code AES.new(...)}, use the module of the call itself. For an instance method such as
     * {@code cipher.encrypt(...)}, Sonar may only know the module of the call that created {@code
     * cipher}.
     */
    @Nonnull
    static Optional<String> getReceiverModule(
            @Nonnull CallExpression call, @Nonnull PythonFileFacts facts) {
        Optional<String> module = getCalleeModule(call, facts);
        if (module.isPresent() || !(call.callee() instanceof QualifiedExpression member)) {
            return module;
        }

        Expression receiver = traceVariable(member.qualifier()).orElse(null);
        return receiver instanceof CallExpression constructor
                ? getCalleeModule(constructor, facts)
                : Optional.empty();
    }

    @Nonnull
    static Optional<String> getCalleeModule(
            @Nonnull CallExpression call, @Nonnull PythonFileFacts facts) {
        return getCalleeName(call, facts)
                .filter(name -> name.contains("."))
                .map(name -> name.substring(0, name.lastIndexOf('.')));
    }
}
