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

import java.lang.ref.WeakReference;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.symbols.Usage;
import org.sonar.plugins.python.api.tree.AliasedName;
import org.sonar.plugins.python.api.tree.BaseTreeVisitor;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.ClassDef;
import org.sonar.plugins.python.api.tree.ComprehensionExpression;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.FileInput;
import org.sonar.plugins.python.api.tree.FunctionDef;
import org.sonar.plugins.python.api.tree.ImportFrom;
import org.sonar.plugins.python.api.tree.LambdaExpression;
import org.sonar.plugins.python.api.tree.Name;
import org.sonar.plugins.python.api.tree.NoneExpression;
import org.sonar.plugins.python.api.tree.NumericLiteral;
import org.sonar.plugins.python.api.tree.QualifiedExpression;
import org.sonar.plugins.python.api.tree.StringLiteral;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * Facts about a whole file that decide whether an attribute or a wildcard import can be trusted.
 * They hold names and weak references only, so caching them by file keeps no syntax tree alive.
 */
final class PythonFileFacts {
    private static final Map<FileInput, PythonFileFacts> CACHE =
            Collections.synchronizedMap(new WeakHashMap<>());

    // A tree outside a file, such as a detached fragment, offers no facts to rely on.
    private static final PythonFileFacts UNKNOWN = new PythonFileFacts(new Scanner(), true);

    // Every write to an attribute, through any object: `obj.name = value`, `del obj.name`,
    // `obj.name += 1`, `for obj.name in ...`, and every binding in a class body.
    @Nonnull private final Map<String, Integer> attributeWrites;
    // Names that a class body binds to anything that can be an instance method: every binding
    // except a `def` decorated only with @staticmethod or @classmethod.
    @Nonnull private final Set<String> methodNames;
    // How often each simple name is bound in any scope of the file.
    @Nonnull private final Map<String, Integer> bindings;
    // Code that can read or write attributes without naming them, such as setattr(), __dict__,
    // exec(), sys.modules or an attribute hook.
    private final boolean dynamic;
    @Nullable private final String wildcardModule;

    // An attribute's value depends only on this file, and calls repeat it once per rule.
    @Nonnull
    private final Map<String, Optional<WeakReference<Expression>>> attributeValues =
            new ConcurrentHashMap<>();

    private PythonFileFacts(@Nonnull Scanner scanner, boolean dynamic) {
        this.attributeWrites = Map.copyOf(scanner.attributeWrites);
        this.methodNames = Set.copyOf(scanner.methodNames);
        this.bindings = Map.copyOf(scanner.bindings);
        this.dynamic = dynamic || scanner.dynamic;
        this.wildcardModule = scanner.wildcardCount == 1 ? scanner.wildcardModule : null;
    }

    @Nonnull
    static PythonFileFacts of(@Nonnull Tree tree) {
        Tree root = tree;
        while (root.parent() != null) {
            root = root.parent();
        }
        if (!(root instanceof FileInput file)) {
            return UNKNOWN;
        }
        PythonFileFacts facts = CACHE.get(file);
        if (facts == null) {
            // Scan outside the lock; a concurrent scan of the same file yields the same facts.
            Scanner scanner = new Scanner();
            file.accept(scanner);
            facts = new PythonFileFacts(scanner, false);
            PythonFileFacts existing = CACHE.putIfAbsent(file, facts);
            facts = existing == null ? facts : existing;
        }
        return facts;
    }

    /** How often the file writes an attribute of this name, through any object. */
    int attributeWrites(@Nonnull String attribute) {
        return attributeWrites.getOrDefault(attribute, 0);
    }

    /** Names that some class in the file binds to a function. */
    @Nonnull
    Set<String> methodNames() {
        return methodNames;
    }

    int bindings(@Nonnull String name) {
        return bindings.getOrDefault(name, 0);
    }

    /** Whether the file can read or write attributes without naming them. */
    boolean dynamic() {
        return dynamic;
    }

    /** The module of the only {@code from module import *} in the file, if it is absolute. */
    @Nonnull
    Optional<String> wildcardModule() {
        return Optional.ofNullable(wildcardModule);
    }

    @Nonnull
    Optional<Expression> attributeValue(
            @Nonnull String key, @Nonnull Supplier<Optional<Expression>> resolve) {
        if (this == UNKNOWN) {
            return Optional.empty();
        }
        // The value is in the same tree as the read that asks for it, so it is still reachable.
        Optional<WeakReference<Expression>> cached = attributeValues.get(key);
        if (cached != null) {
            return cached.map(WeakReference::get);
        }
        Optional<Expression> value = resolve.get();
        attributeValues.putIfAbsent(key, value.map(WeakReference::new));
        return value;
    }

    private static final class Scanner extends BaseTreeVisitor {
        // Names that reach attributes or a module's names indirectly, wherever they appear,
        // including as an attribute such as `object.__setattr__` or `sys.modules`.
        private static final Set<String> DYNAMIC_NAMES =
                Set.of(
                        "setattr",
                        "delattr",
                        "__import__",
                        "__dict__",
                        "__setattr__",
                        "__delattr__",
                        "__getattr__",
                        "__getattribute__",
                        "__class__",
                        "__bases__",
                        "__mro__",
                        "__func__",
                        "__self__",
                        "__wrapped__",
                        "__builtins__",
                        "modules");
        // Builtins that reach attributes or names indirectly, but whose names objects also use
        // for ordinary methods, such as `model.eval()`.
        private static final Set<String> DYNAMIC_BUILTINS =
                Set.of("vars", "exec", "eval", "compile", "locals", "globals");

        private final Map<String, Integer> attributeWrites = new HashMap<>();
        private final Set<String> methodNames = new HashSet<>();
        private final Map<String, Integer> bindings = new HashMap<>();
        private final Set<Symbol> counted = Collections.newSetFromMap(new IdentityHashMap<>());
        private int wildcardCount;
        @Nullable private String wildcardModule;
        private boolean dynamic;

        @Override
        public void visitQualifiedExpression(@Nonnull QualifiedExpression member) {
            String attribute = member.name().name();
            if (PythonClassAttributes.isTarget(member)) {
                attributeWrites.merge(attribute, 1, Integer::sum);
            }
            // `builtins.exec(...)` is the builtin, while `model.eval()` is an ordinary method.
            if (DYNAMIC_BUILTINS.contains(attribute)
                    && member.qualifier() instanceof Name module
                    && module.name().equals("builtins")) {
                dynamic = true;
            }
            super.visitQualifiedExpression(member);
        }

        /** Counts each symbol's bindings once, in whatever scope and statement binds it. */
        @Override
        public void visitName(@Nonnull Name name) {
            boolean attribute =
                    name.parent() instanceof QualifiedExpression member && member.name() == name;
            if (DYNAMIC_NAMES.contains(name.name())
                    || !attribute && DYNAMIC_BUILTINS.contains(name.name())) {
                dynamic = true;
            }
            Symbol symbol = name.symbol();
            if (symbol != null && counted.add(symbol)) {
                for (Usage usage : symbol.usages()) {
                    if (usage.isBindingUsage()) {
                        bindings.merge(symbol.name(), 1, Integer::sum);
                    }
                }
            }
            super.visitName(name);
        }

        @Override
        public void visitStringLiteral(@Nonnull StringLiteral literal) {
            // `getattr(obj, "__class__")` reaches what the name would.
            String value = literal.trimmedQuotesValue();
            if (DYNAMIC_NAMES.contains(value) && value.startsWith("__")) {
                dynamic = true;
            }
            super.visitStringLiteral(literal);
        }

        /**
         * Every binding in a class body, by {@code def}, assignment, import, loop or any other
         * statement, writes an attribute of the class. Its methods are its own {@code def}s, unless
         * decorated as static or class methods, and any name bound to a value that could be a
         * function, as in {@code alias = method}.
         */
        @Override
        public void visitClassDef(@Nonnull ClassDef type) {
            for (Symbol field : type.classFields()) {
                for (Usage usage : field.usages()) {
                    if (!usage.isBindingUsage() || !inBodyOf(usage.tree(), type)) {
                        continue;
                    }
                    attributeWrites.merge(field.name(), 1, Integer::sum);
                    if (usage.kind() == Usage.Kind.FUNC_DECLARATION
                            ? !receiverless(usage.tree())
                            : !(usage.tree() instanceof Name target) || mayHoldFunction(target)) {
                        methodNames.add(field.name());
                    }
                }
            }
            super.visitClassDef(type);
        }

        /**
         * A module, a constant or a class created by a call cannot bind {@code self}. Any other
         * value, including another name, may be a function.
         */
        private static boolean mayHoldFunction(@Nonnull Name target) {
            Expression value = PythonExpressionResolver.singleAssignedValue(target);
            if (value == null) {
                // An import binds a module or a class from one; a loop or `with` binds anything.
                return !(target.parent() instanceof AliasedName);
            }
            if (value instanceof Name name) {
                Symbol symbol = name.symbol();
                return symbol == null
                        || symbol.usages().stream()
                                .noneMatch(usage -> usage.kind() == Usage.Kind.IMPORT);
            }
            return !(value instanceof QualifiedExpression
                    || value instanceof StringLiteral
                    || value instanceof NumericLiteral
                    || value instanceof NoneExpression
                    || value instanceof CallExpression);
        }

        /** A static or class method has no {@code self} that another object could stand for. */
        private static boolean receiverless(@Nonnull Tree name) {
            if (!(name.parent() instanceof FunctionDef function)
                    || function.decorators().size() != 1) {
                return false;
            }
            Expression decorator = function.decorators().getFirst().expression();
            return decorator instanceof Name named
                    && (named.name().equals("staticmethod") || named.name().equals("classmethod"));
        }

        /** Whether the binding is in the class body itself, not in a method or nested class. */
        private static boolean inBodyOf(@Nonnull Tree binding, @Nonnull ClassDef type) {
            Tree tree = binding.parent();
            // A `def` statement is the function's own node, inside the body.
            if (tree instanceof FunctionDef || tree instanceof ClassDef) {
                tree = tree.parent();
            }
            for (; tree != null; tree = tree.parent()) {
                if (tree == type) {
                    return true;
                }
                if (tree instanceof FunctionDef
                        || tree instanceof ClassDef
                        || tree instanceof LambdaExpression
                        || tree instanceof ComprehensionExpression) {
                    return false;
                }
            }
            return false;
        }

        @Override
        public void visitImportFrom(@Nonnull ImportFrom statement) {
            if (statement.isWildcardImport()) {
                wildcardCount++;
                // A relative module cannot be named, so it leaves every name unresolved.
                wildcardModule =
                        statement.module() == null || !statement.dottedPrefixForModule().isEmpty()
                                ? null
                                : PythonExpressionResolver.dotted(statement.module().names());
            }
            super.visitImportFrom(statement);
        }
    }
}
