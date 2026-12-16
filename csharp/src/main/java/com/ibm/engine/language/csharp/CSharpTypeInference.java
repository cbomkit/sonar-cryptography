/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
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
package com.ibm.engine.language.csharp;

import com.ibm.engine.language.csharp.tree.CSharpArrayCreationTree;
import com.ibm.engine.language.csharp.tree.CSharpBinaryExpressionTree;
import com.ibm.engine.language.csharp.tree.CSharpIdentifierTree;
import com.ibm.engine.language.csharp.tree.CSharpLiteralTree;
import com.ibm.engine.language.csharp.tree.CSharpMemberAccessTree;
import com.ibm.engine.language.csharp.tree.CSharpObjectCreationTree;
import com.ibm.engine.language.csharp.tree.CSharpScope;
import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.engine.language.csharp.tree.CSharpVariable;
import com.ibm.engine.rule.Parameter;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Infers a syntactic C# type name for an expression tree, purely from the shapes {@code
 * CSharpTreeConverter} produces — no semantic/compiler type information is available.
 *
 * <p>Used by {@code CSharpLanguageTranslation#getMethodParameterTypes} to let {@link
 * com.ibm.engine.detection.MethodMatcher} reject an argument whose type is <em>known and
 * incompatible</em> with a rule's declared parameter type (guard G3 in {@code
 * CSharpDetectionEngine}), while never blocking a match when the type simply cannot be determined —
 * consistent with "no value is better than a wrong one": an unknown type must never cause a false
 * negative, only a known-wrong type may.
 */
final class CSharpTypeInference {

    private CSharpTypeInference() {
        // utility
    }

    /**
     * Whether a value of (syntactic) type {@code actual} definitely cannot be passed where {@code
     * expected} is declared.
     *
     * <p>This is the strict counterpart of {@link #isAssignable}, used by {@link
     * CSharpNamedArgumentBinder} to pick the right argument for a declared parameter. The two
     * differ on purpose. {@code isAssignable} feeds {@link com.ibm.engine.detection.MethodMatcher},
     * where a wrong rejection loses the whole detection, so it stays permissive. Here a wrong
     * rejection only means one parameter of an already-detected call is left uncaptured, while a
     * wrong acceptance would attach a value to the wrong parameter — the exact false positive this
     * rule set is built to avoid — so this side may be stricter.
     *
     * <p>Only the active rule can distinguish library types. If a name belongs to a different
     * parameter of this rule, leave it for that parameter. An undeclared name could be a subtype or
     * an alias, so it cannot rule out a positional match.
     */
    static boolean isDefinitelyIncompatible(
            @Nonnull String actual,
            @Nonnull String expected,
            @Nonnull List<Parameter<CSharpTree>> parameters) {
        String a = normalize(actual);
        String e = normalize(expected);
        if (a.equals(e) || sameCategory(a, e)) {
            return false;
        }
        return isPrimitiveCategory(a)
                || parameters.stream().anyMatch(p -> a.equals(normalize(p.getParameterType())));
    }

    private static boolean isPrimitiveCategory(@Nonnull String t) {
        return isIntLike(t) || isStringLike(t) || isByteSpanLike(t) || isBoolLike(t);
    }

    /**
     * Whether a value of (syntactic) type {@code actual} is <em>positively known</em> to fit a
     * parameter declared as {@code expected}.
     *
     * <p>This is the third of three strictness levels and the narrowest. {@link #isAssignable}
     * answers "might this fit" and is permissive, {@link #isDefinitelyIncompatible} answers "can
     * this be ruled out", and this one answers "can this be relied upon". It is used only where
     * {@link CSharpNamedArgumentBinder} searches the whole call for the argument that supplies a
     * parameter: there a permissive answer would make every argument a candidate and the uniqueness
     * test that guards the search meaningless.
     */
    static boolean isDefinitelyAssignable(@Nonnull String actual, @Nonnull String expected) {
        String a = normalize(actual);
        String e = normalize(expected);
        return a.equals(e) || sameCategory(a, e);
    }

    /** Whether both type names fall into the same recognized primitive category. */
    private static boolean sameCategory(@Nonnull String a, @Nonnull String e) {
        if (isIntLike(a)) {
            return isIntLike(e);
        }
        if (isStringLike(a)) {
            return isStringLike(e);
        }
        if (isByteSpanLike(a)) {
            return isByteSpanLike(e);
        }
        return isBoolLike(a) && isBoolLike(e);
    }

    @Nullable static String infer(@Nullable CSharpTree tree) {
        if (tree == null) {
            return null;
        }
        if (tree instanceof CSharpLiteralTree literal) {
            return switch (literal.getKind()) {
                case INTEGER -> "int";
                case REAL -> "double";
                case STRING -> "string";
                case BOOLEAN -> "bool";
                case CHARACTER -> "char";
                case NULL -> null;
            };
        }
        if (tree instanceof CSharpArrayCreationTree array) {
            String elementType = array.getElementType();
            return elementType != null ? elementType + "[]" : null;
        }
        if (tree instanceof CSharpObjectCreationTree creation) {
            return creation.getTypeName();
        }
        if (tree instanceof CSharpMemberAccessTree memberAccess) {
            return memberAccess.getRootType();
        }
        if (tree instanceof CSharpBinaryExpressionTree binary) {
            if ("|".equals(binary.getOperator())) {
                // A flags combination has the type of its members, not the underlying integer.
                String left = infer(binary.getLeft());
                return left != null ? left : infer(binary.getRight());
            }
            return "int"; // only integer arithmetic is folded today
        }
        if (tree instanceof CSharpIdentifierTree identifier) {
            return inferFromScope(identifier);
        }
        return null;
    }

    @Nullable private static String inferFromScope(@Nonnull CSharpIdentifierTree identifier) {
        CSharpScope scope = identifier.getScope();
        if (scope == null) {
            return null;
        }
        CSharpVariable variable = scope.lookup(identifier.getName());
        if (variable == null) {
            return null;
        }
        if (variable.declaredType() != null) {
            return variable.declaredType();
        }
        return infer(variable.initializer());
    }

    /**
     * Whether a value of (syntactic) type {@code actual} may be passed where {@code expected} is
     * declared. Deliberately permissive: only rejects combinations that are unambiguously
     * incompatible in C# (e.g. {@code string} where {@code int} is expected); anything not
     * recognized is treated as compatible, since a false rejection would silently drop a detection
     * (a worse outcome than the rare false acceptance of an unusual conversion).
     */
    static boolean isAssignable(@Nonnull String actual, @Nonnull String expected) {
        String a = normalize(actual);
        String e = normalize(expected);
        return !isPrimitiveCategory(a) || !isPrimitiveCategory(e) || sameCategory(a, e);
    }

    @Nonnull
    private static String normalize(@Nonnull String type) {
        String t = type.trim();
        int lt = t.indexOf('<');
        if (lt > 0) {
            t = t.substring(0, lt);
        }
        return t;
    }

    private static boolean isIntLike(@Nonnull String t) {
        return switch (t) {
            case "int",
                    "Int32",
                    "long",
                    "Int64",
                    "short",
                    "Int16",
                    "byte",
                    "Byte",
                    "uint",
                    "UInt32" ->
                    true;
            default -> false;
        };
    }

    private static boolean isStringLike(@Nonnull String t) {
        return t.equals("string") || t.equals("String");
    }

    private static boolean isBoolLike(@Nonnull String t) {
        return t.equals("bool") || t.equals("Boolean");
    }

    private static boolean isByteSpanLike(@Nonnull String t) {
        return t.equals("byte[]")
                || t.equals("Byte[]")
                || t.equals("Span")
                || t.equals("ReadOnlySpan")
                || t.equals("Memory")
                || t.equals("ReadOnlyMemory");
    }
}
