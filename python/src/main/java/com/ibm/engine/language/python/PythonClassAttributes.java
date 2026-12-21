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

import static com.ibm.engine.language.python.PythonExpressionResolver.singleAssignedValue;
import static com.ibm.engine.language.python.PythonExpressionResolver.skipEnclosingParentheses;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.symbols.Usage;
import org.sonar.plugins.python.api.tree.AnnotatedAssignment;
import org.sonar.plugins.python.api.tree.AnyParameter;
import org.sonar.plugins.python.api.tree.ArgList;
import org.sonar.plugins.python.api.tree.Argument;
import org.sonar.plugins.python.api.tree.AssignmentStatement;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.ClassDef;
import org.sonar.plugins.python.api.tree.CompoundAssignmentStatement;
import org.sonar.plugins.python.api.tree.ComprehensionFor;
import org.sonar.plugins.python.api.tree.Decorator;
import org.sonar.plugins.python.api.tree.DelStatement;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.ExpressionList;
import org.sonar.plugins.python.api.tree.ForStatement;
import org.sonar.plugins.python.api.tree.FunctionDef;
import org.sonar.plugins.python.api.tree.ListLiteral;
import org.sonar.plugins.python.api.tree.Name;
import org.sonar.plugins.python.api.tree.Parameter;
import org.sonar.plugins.python.api.tree.ParameterList;
import org.sonar.plugins.python.api.tree.ParenthesizedExpression;
import org.sonar.plugins.python.api.tree.QualifiedExpression;
import org.sonar.plugins.python.api.tree.RegularArgument;
import org.sonar.plugins.python.api.tree.Statement;
import org.sonar.plugins.python.api.tree.StatementList;
import org.sonar.plugins.python.api.tree.SubscriptionExpression;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.plugins.python.api.tree.Tuple;
import org.sonar.plugins.python.api.tree.TypeAnnotation;
import org.sonar.plugins.python.api.tree.UnpackingExpression;
import org.sonar.plugins.python.api.tree.WithItem;

/**
 * Reads a class attribute through {@code cls}, {@code self} or the class name. For {@code
 * cls.binding.generate_private_key()} with {@code binding = ec} in the class body, the attribute is
 * {@code ec}.
 *
 * <p>Python lets almost any code replace an attribute, so a value is accepted only when the file
 * leaves no room for that:
 *
 * <ul>
 *   <li>the whole file writes the attribute exactly once, by any object and in any way, and that
 *       write is a plain assignment in the body of the class or a base, or, for {@code self}, to
 *       {@code self.name} in one of their methods;
 *   <li>the file has no reflective access such as {@code setattr}, {@code __dict__}, {@code exec}
 *       or an attribute hook;
 *   <li>the class and every class it inherits from or is inherited by in this file is sealed: it
 *       has no decorator, keyword such as {@code metaclass=} or base from elsewhere, its name is
 *       bound once in the whole file, and it is only instantiated, subclassed, annotated, checked
 *       with {@code isinstance} or used to read an attribute that is not a method.
 * </ul>
 *
 * Subclasses and writes in other files are not visible.
 */
final class PythonClassAttributes {
    // Decorators that keep the method's first parameter bound to the instance.
    private static final Set<String> INSTANCE_DECORATORS =
            Set.of("property", "cached_property", "abstractmethod");
    // Methods that Python binds to the class without a decorator.
    private static final Set<String> IMPLICIT_CLASS_METHODS =
            Set.of("__new__", "__init_subclass__", "__class_getitem__");
    // Methods that run code when the class or a subclass is created.
    private static final Set<String> CLASS_CREATION_HOOKS =
            Set.of("__init_subclass__", "__set_name__", "__class_getitem__", "__prepare__");
    // Bases that neither define attributes nor change how a class body is evaluated.
    private static final Set<String> INERT_BASES =
            Set.of("object", "abc.ABC", "typing.Generic", "typing.Protocol");
    // Functions that inspect a class without subclassing it or changing its attributes.
    private static final Set<String> INSPECTING_FUNCTIONS = Set.of("isinstance", "issubclass");

    private PythonClassAttributes() {}

    private enum Access {
        CLASS,
        INSTANCE
    }

    private record Receiver(@Nonnull ClassDef owner, @Nonnull Access access) {}

    @Nonnull
    static Optional<Expression> valueOf(
            @Nonnull QualifiedExpression member, @Nonnull PythonFileFacts facts) {
        if (!(member.qualifier() instanceof Name qualifier)) {
            return Optional.empty();
        }
        Receiver receiver = receiver(qualifier);
        String owner = receiver == null ? null : className(receiver.owner());
        if (owner == null) {
            return Optional.empty();
        }
        // The value depends on the class and how it is reached, not on the particular read.
        String key = owner + "#" + receiver.access() + "#" + member.name().name();
        return facts.attributeValue(key, () -> resolve(member.name().name(), receiver, facts));
    }

    @Nonnull
    private static Optional<Expression> resolve(
            @Nonnull String attribute, @Nonnull Receiver receiver, @Nonnull PythonFileFacts facts) {
        if (facts.dynamic() || facts.attributeWrites(attribute) != 1) {
            return Optional.empty();
        }
        Set<ClassDef> family = family(receiver.owner(), facts);
        if (family == null) {
            return Optional.empty();
        }
        // The file's only write supplies the value only if this class inherits it.
        for (ClassDef type : lineage(receiver.owner())) {
            for (Expression write : writes(type, attribute)) {
                Expression value = acceptedValue(write, receiver.access(), type);
                if (value != null) {
                    return Optional.of(value);
                }
            }
        }
        return Optional.empty();
    }

    @Nullable static String className(@Nonnull ClassDef type) {
        Symbol symbol = type.name().symbol();
        return symbol == null ? null : symbol.fullyQualifiedName();
    }

    @Nullable private static Receiver receiver(@Nonnull Name qualifier) {
        ClassDef type = classDefOf(qualifier);
        if (type != null) {
            return new Receiver(type, Access.CLASS);
        }
        Usage binding = singleBinding(qualifier.symbol());
        if (binding == null
                || binding.kind() != Usage.Kind.PARAMETER
                || !(binding.tree().parent() instanceof Parameter parameter)
                || parameter.starToken() != null
                || !(parameter.parent() instanceof ParameterList parameters)) {
            return null;
        }
        List<AnyParameter> all = parameters.all();
        if (all.isEmpty() || all.getFirst() != parameter) {
            return null;
        }
        return methodReceiver(parameters);
    }

    /** The receiver bound to the first parameter of a method declared in a class body. */
    @Nullable private static Receiver methodReceiver(@Nonnull ParameterList parameters) {
        if (!(parameters.parent() instanceof FunctionDef method)
                || !(method.parent() instanceof StatementList body)
                || !(body.parent() instanceof ClassDef owner)) {
            return null;
        }
        Access access = access(method);
        return access == null ? null : new Receiver(owner, access);
    }

    /** What the first parameter of a method is bound to, if it is the class or the instance. */
    @Nullable private static Access access(@Nonnull FunctionDef method) {
        boolean classMethod = IMPLICIT_CLASS_METHODS.contains(method.name().name());
        for (Decorator decorator : method.decorators()) {
            String name = decoratorName(decorator);
            if ("classmethod".equals(name)) {
                classMethod = true;
            } else if (name == null || !INSTANCE_DECORATORS.contains(name)) {
                // A static method has no receiver, and an unknown decorator may replace it.
                return null;
            }
        }
        return classMethod ? Access.CLASS : Access.INSTANCE;
    }

    @Nullable private static String decoratorName(@Nonnull Decorator decorator) {
        Expression expression = decorator.expression();
        if (expression instanceof Name name) {
            return name.name();
        }
        return expression instanceof QualifiedExpression member ? member.name().name() : null;
    }

    @Nullable private static Usage singleBinding(@Nullable Symbol symbol) {
        if (symbol == null) {
            return null;
        }
        List<Usage> bindings = symbol.usages().stream().filter(Usage::isBindingUsage).toList();
        return bindings.size() == 1 ? bindings.getFirst() : null;
    }

    /** The class declared in this file that the name or attribute refers to. */
    @Nullable private static ClassDef classDefOf(@Nonnull Expression expression) {
        Symbol symbol = null;
        if (expression instanceof Name name) {
            symbol = name.symbol();
        } else if (expression instanceof QualifiedExpression member) {
            symbol = member.symbol();
        }
        Usage binding = singleBinding(symbol);
        return binding != null
                        && binding.kind() == Usage.Kind.CLASS_DECLARATION
                        && binding.tree().parent() instanceof ClassDef type
                ? type
                : null;
    }

    /**
     * The class with all its bases and subclasses in this file, including the other bases of those
     * subclasses, or null if one of them is not sealed.
     */
    @Nullable private static Set<ClassDef> family(@Nonnull ClassDef owner, @Nonnull PythonFileFacts facts) {
        Set<ClassDef> family = Collections.newSetFromMap(new IdentityHashMap<>());
        Deque<ClassDef> pending = new ArrayDeque<>(List.of(owner));
        while (!pending.isEmpty()) {
            ClassDef type = pending.pop();
            if (!family.add(type)) {
                continue;
            }
            List<ClassDef> bases = sealedBases(type, facts);
            if (bases == null) {
                return null;
            }
            pending.addAll(bases);
            for (Usage usage : type.name().symbol().usages()) {
                if (usage.kind() == Usage.Kind.CLASS_DECLARATION) {
                    continue;
                }
                if (!(usage.tree() instanceof Name name)) {
                    return null;
                }
                Expression use = useOf(name);
                ClassDef subclass = listingAsBase(use);
                if (subclass != null) {
                    pending.push(subclass);
                } else if (!inert(use, type, facts)) {
                    return null;
                }
            }
        }
        return family;
    }

    /**
     * The bases of a sealed class, all of them declared in this file, or null if the class has a
     * decorator, a keyword such as {@code metaclass=}, a base from elsewhere, a hook that runs when
     * it is subclassed, a name bound more than once or a method rebound in its body.
     */
    @Nullable private static List<ClassDef> sealedBases(
            @Nonnull ClassDef type, @Nonnull PythonFileFacts facts) {
        if (!type.decorators().isEmpty() || !uniquelyNamed(type, facts) || !plainBody(type)) {
            return null;
        }
        ArgList arguments = type.args();
        if (arguments == null) {
            return List.of();
        }
        List<ClassDef> bases = new ArrayList<>();
        for (Argument argument : arguments.arguments()) {
            if (!(argument instanceof RegularArgument regular)
                    || regular.keywordArgument() != null) {
                return null;
            }
            Expression base = regular.expression();
            if (base instanceof SubscriptionExpression generic) {
                base = generic.object();
            }
            ClassDef declared = classDefOf(base);
            if (declared != null) {
                bases.add(declared);
            } else if (!INERT_BASES.contains(
                    PythonExpressionResolver.getQualifiedName(base).orElse(""))) {
                return null;
            }
        }
        return bases;
    }

    /**
     * A class whose name is bound once in the whole file and never written as an attribute, as in
     * {@code module.Key = Other}, so every use of the name in the file refers to this class.
     */
    private static boolean uniquelyNamed(@Nonnull ClassDef type, @Nonnull PythonFileFacts facts) {
        Symbol symbol = type.name().symbol();
        String name = type.name().name();
        return symbol != null
                && symbol.fullyQualifiedName() != null
                && singleBinding(symbol) != null
                && facts.bindings(name) == 1
                && facts.attributeWrites(name) == 0;
    }

    /** A body whose methods are each defined once, by {@code def}, and run no creation hook. */
    private static boolean plainBody(@Nonnull ClassDef type) {
        for (Symbol field : type.classFields()) {
            boolean method = false;
            int bindings = 0;
            for (Usage usage : field.usages()) {
                if (usage.isBindingUsage()) {
                    bindings++;
                    method |= usage.kind() == Usage.Kind.FUNC_DECLARATION;
                }
            }
            if (method && (bindings != 1 || CLASS_CREATION_HOOKS.contains(field.name()))) {
                return false;
            }
        }
        return true;
    }

    /** The class and its bases, nearest first. */
    @Nonnull
    private static List<ClassDef> lineage(@Nonnull ClassDef owner) {
        Set<ClassDef> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        List<ClassDef> lineage = new ArrayList<>();
        Deque<ClassDef> pending = new ArrayDeque<>(List.of(owner));
        while (!pending.isEmpty()) {
            ClassDef type = pending.removeFirst();
            if (!seen.add(type)) {
                continue;
            }
            lineage.add(type);
            ArgList arguments = type.args();
            if (arguments == null) {
                continue;
            }
            for (Argument argument : arguments.arguments()) {
                if (argument instanceof RegularArgument regular) {
                    ClassDef base = classDefOf(regular.expression());
                    if (base != null) {
                        pending.addLast(base);
                    }
                }
            }
        }
        return lineage;
    }

    /** {@code Outer.Inner} is a use of {@code Inner} as a whole. */
    @Nonnull
    private static Expression useOf(@Nonnull Name name) {
        Expression use =
                name.parent() instanceof QualifiedExpression member && member.name() == name
                        ? member
                        : name;
        use = skipEnclosingParentheses(use);
        if (use.parent() instanceof SubscriptionExpression generic && generic.object() == use) {
            use = skipEnclosingParentheses(generic);
        }
        return use;
    }

    /** The class whose bases list this use, as {@code Base} in {@code class Sub(Base)}. */
    @Nullable private static ClassDef listingAsBase(@Nonnull Expression use) {
        return use.parent() instanceof RegularArgument argument
                        && argument.keywordArgument() == null
                        && argument.parent() instanceof ArgList arguments
                        && arguments.parent() instanceof ClassDef subclass
                ? subclass
                : null;
    }

    /**
     * A use that can neither subclass the class nor let its methods or the class object reach other
     * code: a call that creates an instance, a type annotation, an {@code isinstance} check, or a
     * read of an attribute that no class in the file defines as a method.
     */
    private static boolean inert(
            @Nonnull Expression use, @Nonnull ClassDef type, @Nonnull PythonFileFacts facts) {
        Tree parent = use.parent();
        if (parent instanceof QualifiedExpression member && member.qualifier() == use) {
            // Through the class, a method is a plain function that can run on any object.
            return !facts.methodNames().contains(member.name().name())
                    || calledWithOwnReceiver(member, type);
        }
        if (parent instanceof CallExpression call && call.callee() == use) {
            return true;
        }
        for (Tree tree = parent;
                tree != null && !(tree instanceof Statement);
                tree = tree.parent()) {
            if (tree instanceof TypeAnnotation) {
                return true;
            }
        }
        Tree argument = parent instanceof Tuple tuple ? tuple.parent() : parent;
        if (!(argument instanceof RegularArgument regular)
                || regular.keywordArgument() != null
                || !(regular.parent() instanceof ArgList arguments)) {
            return false;
        }
        // The class is the second argument: `isinstance(obj, Key)` or `issubclass(Sub, Key)`.
        return arguments.parent() instanceof CallExpression call
                && call.callee() instanceof Name function
                && INSPECTING_FUNCTIONS.contains(function.name())
                && arguments.arguments().indexOf(regular) == 1;
    }

    /**
     * {@code Base.__init__(self)} called from a method of the class or a subclass still runs on an
     * object of that class, so it cannot reach an object of another class.
     */
    private static boolean calledWithOwnReceiver(
            @Nonnull QualifiedExpression method, @Nonnull ClassDef type) {
        Name object = firstArgument(method);
        if (object == null || classDefOf(object) != null) {
            return false;
        }
        Receiver caller = receiver(object);
        return caller != null
                && caller.access() == Access.INSTANCE
                && lineage(caller.owner()).contains(type);
    }

    /** The name passed first, positionally, when the method is called at once. */
    @Nullable private static Name firstArgument(@Nonnull QualifiedExpression method) {
        if (!(method.parent() instanceof CallExpression call)
                || call.callee() != method
                || call.arguments().isEmpty()
                || !(call.arguments().getFirst() instanceof RegularArgument first)
                || first.keywordArgument() != null) {
            return null;
        }
        return first.expression() instanceof Name object ? object : null;
    }

    /** Every write to the attribute in the class body or through the class's own fields. */
    @Nonnull
    private static List<Expression> writes(@Nonnull ClassDef type, @Nonnull String attribute) {
        List<Symbol> symbols = new ArrayList<>();
        for (Symbol field : type.classFields()) {
            if (field.name().equals(attribute)) {
                symbols.add(field);
            }
        }
        for (Symbol field : type.instanceFields()) {
            if (field.name().equals(attribute)) {
                symbols.add(field);
            }
        }

        Set<Tree> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        List<Expression> writes = new ArrayList<>();
        for (Symbol symbol : symbols) {
            for (Usage usage : symbol.usages()) {
                if (!(usage.tree() instanceof Name name) || !seen.add(name)) {
                    continue;
                }
                Expression target =
                        name.parent() instanceof QualifiedExpression member && member.name() == name
                                ? member
                                : name;
                if (usage.isBindingUsage() || isTarget(target)) {
                    writes.add(target);
                }
            }
        }
        return writes;
    }

    /** A plain assignment in the body of {@code type}, or to {@code self} in one of its methods. */
    @Nullable private static Expression acceptedValue(
            @Nonnull Expression target, @Nonnull Access access, @Nonnull ClassDef type) {
        if (target instanceof Name name) {
            // An annotated class attribute is a field in dataclasses, NamedTuple and similar.
            return name.parent() instanceof ExpressionList targets
                            && targets.parent() instanceof AssignmentStatement assignment
                            && assignment.parent() instanceof StatementList body
                            && body.parent() == type
                    ? singleAssignedValue(name)
                    : null;
        }
        if (access == Access.INSTANCE
                && target instanceof QualifiedExpression member
                && member.qualifier() instanceof Name qualifier) {
            Receiver writer = receiver(qualifier);
            return writer != null && writer.owner() == type && writer.access() == Access.INSTANCE
                    ? singleAssignedValue(member)
                    : null;
        }
        return null;
    }

    /** Whether the expression is assigned, deleted or bound by a loop or {@code with}. */
    static boolean isTarget(@Nonnull Expression expression) {
        Expression current = skipEnclosingParentheses(expression);
        while (true) {
            Tree parent = current.parent();
            if (parent instanceof Tuple
                    || parent instanceof UnpackingExpression
                    || parent instanceof ParenthesizedExpression) {
                current = (Expression) parent;
            } else if (parent instanceof ExpressionList list) {
                if (list.parent() instanceof AssignmentStatement assignment) {
                    return assignment.lhsExpressions().contains(list);
                }
                current = list.parent() instanceof ListLiteral literal ? literal : list;
            } else if (parent instanceof AnnotatedAssignment annotated) {
                return annotated.variable() == current;
            } else if (parent instanceof CompoundAssignmentStatement compound) {
                return compound.lhsExpression() == current;
            } else if (parent instanceof ForStatement loop) {
                return !loop.testExpressions().contains(current);
            } else if (parent instanceof WithItem item) {
                return item.test() != current;
            } else if (parent instanceof ComprehensionFor clause) {
                return clause.iterable() != current;
            } else {
                return parent instanceof DelStatement;
            }
        }
    }
}
